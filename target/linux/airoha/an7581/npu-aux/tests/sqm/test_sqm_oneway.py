#!/usr/bin/env python3
"""Measure independently scheduled default-service Wi-Fi datagrams during a CT upload."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import select
import socket
import struct
import threading
import time

from test_ifc_live import check, endpoint, remote
from test_ifc_policy import NAT, WAN, bindings
from test_ifc_udp_policy import classify
from test_sqm_datagrams import (SO_TIMESTAMP, first_arrival, inspect, probe_service, receive_delay,
                                snapshot, wait_for_idle_game_table)
from test_sqm_dual_access import socket_upload, uplink_window
import test_sqm_flight as flight
from test_sqm_load import CLIENTS, client_address, latency, profile, streams


def summarize(sent, arrivals, waits, start, end):
    scheduled = {seq: stamp for seq, stamp in sent.items() if start <= stamp < end}
    received = scheduled.keys() & arrivals.keys()
    samples = [(scheduled[seq], arrivals[seq]) for seq in received]
    pending = [(scheduled[seq], scheduled[seq] + waits[seq]) for seq in received]
    return dict(sent=len(scheduled), missing=sorted(scheduled.keys() - received),
                path_ms=latency(samples, start, end, diagnostic=True),
                socket_wait_ms=latency(pending, start, end, diagnostic=True))


def pump(client, server, peers, stop):
    address = server.getsockname()
    prefix = bytes.fromhex('7500730073') + struct.pack('!H', client.getsockname()[1])
    records = {side: ({}, {}, {}) for side in ('up', 'down')}
    copies = []

    def packet(side, seq):
        return prefix + struct.pack('!BI', side == 'down', seq) + bytes(84)

    deadline = time.monotonic()
    seq = 0
    while not stop.is_set():
        now = time.monotonic()
        if now >= deadline:
            check(now - deadline < .05, 'missed probe deadline')
            for side, channel in (('up', client), ('down', server)):
                if side == 'down' and not peers:
                    continue
                data = packet(side, seq)
                records[side][0][seq] = time.monotonic()
                channel.sendto(data, address if side == 'up' else peers[0])
            seq += 1
            deadline += .004 if seq < 200 else .05
        for channel in select.select([client, server], [], [], max(0, deadline - time.monotonic()))[0]:
            data, control, flags, peer = channel.recvmsg(256, 128)
            wall = time.time()
            stamp = time.monotonic()
            delay = receive_delay(control, wall)
            side = 'up' if channel is server else 'down'
            sent, arrivals, waits = records[side]
            index = int.from_bytes(data[8:12], 'big')
            check(not flags and index in sent and data == packet(side, index), 'invalid probe')
            if side == 'up':
                if not peers:
                    peers.append(peer)
                check(peer[0] == NAT and peer == peers[0], 'unexpected NAT peer')
            else:
                check(peer == address, 'unexpected WAN peer')
            check(stamp - delay >= sent[index], 'receive timestamp precedes send')
            if first_arrival(arrivals, index, stamp - delay, side, copies):
                waits[index] = delay
    return records, copies


def complete(result):
    target = 300 if 'phases' in result else 140
    if 'phases' in result and (len(result['phases']) != 3 or any(
            set(phase['probes']) != {'up', 'down'} or
            any(not 99 <= row['sent'] <= 101 or row['missing'] for row in phase['probes'].values())
            for phase in result['phases'])):
        return False
    return (set(result['probes']) == {'up', 'down'} and not result['copies'] and
            all(abs(row['sent'] - target) <= 1 and not row['missing'] for row in result['probes'].values()))


def queue_window(before, after):
    queues = uplink_window(before, after)
    check(all(row['tx'] < 2**31 and row['drop'] < 2**31 for row in queues.values()) and queues[7]['tx'],
          'queue counters reset or inactive during upload')
    return queues


def phase_stats(records, report, start, count):
    phases = []
    for index, mbps in enumerate(report['phase_mbps']):
        begin = start + 5 * index
        probes = {side: summarize(*data, begin, begin + 5) for side, data in records.items()}
        rows = [r for r in report['trace'] if 5000 * index <= r['ms'] < 5000 * (index + 1)]
        if 'downloads' in report:
            idle = index == 1 or (index == 2 and 'resumed_mbps' not in report)
            active = count - (len(report['downloads']) if idle else 0)
        else:
            active = count if index == 1 else 1
        phases.append(dict(active=active, mbps=mbps, probes=probes,
                           flight=flight.summarize(rows)))
    return phases


def mixed_paths(samples, report, back, origin, load, software, reply_only=False, resume=False,
                downloads=1):
    local, public = [r['start']['connected'] for r in (report, back)]
    check(len(samples) == 6 and len(local) == len(public) >= 2, 'incomplete mixed samples')
    check(0 < downloads < len(local), 'mixed stream count')
    history = []
    for i, lines in enumerate(samples):
        rows = [bindings(lines, src['local_port'], dst['remote_port'], load, origin)
                for src, dst in zip(local, public)]
        print(json.dumps(dict(sample=i, bulk=rows)), flush=True)
        check(sum(map(len, rows)) == len(lines), 'extra mixed bindings')
        for j, pair in enumerate(rows):
            switched = j >= len(rows) - downloads and i >= 2 and (not resume or i < 4)
            want = {'up', 'down'} if switched or not software else {'up'}
            if switched and reply_only:
                want = {'down'}
            # Only idle sockets may lose their FOE bindings after 10 s.
            if switched and i >= 4 and not pair:
                continue
            check(set(pair) == want, ('mixed directions', i, j, pair))
            for side, row in pair.items():
                expected = (1, 1, 127) if side == 'up' else (3, 0, 64)
                check((row['pse'], row['qid'], row['meter']) == expected, (i, j, side, row))
                if i and side in history[-1][j]:
                    check(history[-1][j][side] == row, ('mixed binding changed', i, j, side))
        history.append(rows)
    return history


def run(uploader, port, *, experiment=None, receive_kib=None, batch=False, count=4, trace=False, step=False,
        software_reply=False, reverse=None, download_kib=None, reply_only=False, resume=False,
        downloads=1):
    offsets = (3, 4, 8, 9, 13, 14) if step else (1, 4, 6)
    trace = trace or step
    before = profile()
    side = 'receive' if receive_kib is not None else 'default'
    lan, origin = client_address('en0'), client_address(uploader)
    dest, load = port + 1000, port - 42000
    _, games, bulk = snapshot(dest, load)
    check(not games and not bulk, 'test ports in use')
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'expected default CT profile')
    peers, stop = [], threading.Event()
    with endpoint('en0', lan, port) as client, endpoint('en4', WAN, dest) as server, \
            classify(port, 2124, 1, server=dest, lan=lan) as confirm, ThreadPoolExecutor(1) as pool:
        probe_service(client, server, 'default')
        for channel in (client, server):
            channel.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMP, 1)
        job = pool.submit(pump, client, server, peers, stop)

        def binding(state):
            if job.done():
                job.result()
                raise RuntimeError('probe stopped early')
            check(peers, 'no NAT mapping')
            return inspect(lan, port, dest, peers[0], before[1], False, state)

        try:
            time.sleep(2)
            initial = snapshot(dest, load)
            pair = binding(initial)
            check(pair and not initial[2], 'expected protected game pair before upload')
            confirm()
            samples = []
            with (experiment or nullcontext()) as observe:
                # Writing a QDMA channel clears its counters, even on restore.
                baseline = snapshot(dest, load)[0] if experiment is not None else initial[0]
                with socket_upload(uploader, origin, load, side, receive_kib, count,
                                   monitor=flight.measure if trace else None, step=step,
                                   reverse=reverse, download_kib=download_kib,
                                   resume=resume, downloads=downloads) as (start, running, report, back):
                    for offset in offsets:
                        time.sleep(max(0, start + offset - time.monotonic()))
                        state = snapshot(dest, load)
                        check(binding(state) == pair and running(), 'game binding changed or upload ended')
                        if offset >= 4 or step:
                            samples.append(state[2])
                        if observe:
                            observe(start, offset)
                queues = queue_window(baseline, snapshot(dest, load)[0])
            if reverse is not None:
                mixed_paths(samples, report, back, origin, load, software_reply, reply_only, resume, downloads)
            else:
                middle = samples[2:4] if step else samples
                first, last = [streams(rows, report, back, origin, load, uploader == 'en0', count,
                                       software_reply=software_reply) for rows in middle]
                check(first == last, 'bulk binding changed')
            if step and reverse is None:
                src = report['start']['connected'][0]['local_port']
                nat = back['start']['connected'][0]['remote_port']
                check(all(bindings(rows, src, nat, load, origin) == first[src] for rows in samples),
                      'primary binding changed between phases')
            time.sleep(2)
        finally:
            stop.set()
        records, copies = job.result()
    stats = {side: summarize(*record, start, start + (15 if step else 7)) for side, record in records.items()}
    result = dict(upload=uploader, streams=count, mbps=report['end']['sum_received']['bits_per_second'] / 1e6,
                  probes=stats, copies=copies, queues=queues)
    if receive_kib is not None:
        result['receive_kib'] = receive_kib
    if trace:
        result['flight'] = flight.summarize(report['trace'])
    if step:
        result['phases'] = phase_stats(records, report, start, count)
    if reverse is not None:
        if downloads == 1:
            result['download'] = report['download']
        result['downloads'] = report['downloads']
        result['reverse'] = reverse
        if resume:
            result['resumed_mbps'] = report['resumed_mbps']
    if experiment is not None or receive_kib is not None or trace:
        result['retransmit_packets'] = report['retransmit_packets']
        result['tcp'] = [dict(seconds=offset, rcvbuf=[row['rcvbuf'] for row in group],
                              scales=[row['scales'] for row in group],
                              send_window=[row['send_window'] for row in group])
                         for offset, group in zip(offsets, report['tcp_samples'])]
    print(json.dumps(result), flush=True)
    wait_for_idle_game_table(before[1])
    check(profile() == before, 'CT recovery')
    if not batch:
        check(complete(result), 'incomplete or duplicate probe delivery')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('uploader', choices=CLIENTS)
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--receive-kib', type=int, choices=(8, 10, 12))
    args = parser.parse_args()
    run(args.uploader, args.port, receive_kib=args.receive_kib)
