#!/usr/bin/env python3
"""Exercise repeated TCP reversals on the CT lab's Wi-Fi client and WAN peer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import re
import select
import socket
import subprocess
import threading
import time

from test_ifc_live import check, endpoint, remote
from test_ifc_policy import IP_BOUND_IF, NAT, WAN, bindings
from test_ifc_tcp import socket_counts, tcp_state
from test_ifc_udp_policy import classify
from test_sqm_datagrams import SO_TIMESTAMP, inspect, probe_service, snapshot, wait_for_idle_game_table
from test_sqm_dual_access import simultaneous
from test_sqm_load import client_address, profile
from test_sqm_oneway import pump, queue_window, summarize


SPAN = 4


def channels(stack, lan, load):
    def channel(interface, address, port):
        sock = stack.enter_context(socket.socket())
        sock.settimeout(4)
        sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))
        return sock

    listener = channel('en4', WAN, load)
    clients = [channel('en0', lan, 0) for _ in range(4)]
    accepted = simultaneous(listener, clients, stack)
    pairs = []
    for i, client in enumerate(clients):
        server, _ = accepted[i]
        server.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
        client.setblocking(False)
        server.setblocking(False)
        pairs.append((client, server))
    return pairs


def transfer(start, plan, index, down, sender, receiver, stop):
    # Nonblocking I/O keeps a full send buffer from extending a phase. Both
    # readers stay alive through the 12-second upload-only recovery tail.
    block = hashlib.shake_256(bytes([index, down])).digest(131072)
    sent, received = hashlib.sha256(), hashlib.sha256()
    written = delivered = 0
    buckets = [0] * len(plan)
    closed = False
    last_delivery = next_sample = start
    end = start + SPAN * len(plan)
    while not stop.is_set():
        now = time.monotonic()
        phase = int((now - start) // SPAN)
        if written > delivered and now - last_delivery >= .25 and now >= next_sample:
            print(json.dumps(dict(stalled_ms=round((now - last_delivery) * 1000), phase=phase,
                                  index=index, down=down, written=written, delivered=delivered,
                                  tcp=tcp_state(sender, receiver))), flush=True)
            next_sample = now + .5
        if now >= end and not closed:
            sender.shutdown(socket.SHUT_WR)
            closed = True
        if now > end + 6:
            raise RuntimeError(('drain timeout', index, down, written, delivered, tcp_state(sender, receiver)))
        active = 0 <= phase < len(plan) and (index >= 2 and plan[phase]) == down
        readable, writable, _ = select.select([receiver], [sender] if active else [], [], .01)
        if readable:
            try:
                data = receiver.recv(131072)
            except BlockingIOError:
                continue
            if not data:
                check(closed, ('early EOF', index, down))
                break
            bucket = int((time.monotonic() - start) // SPAN)
            if 0 <= bucket < len(plan):
                buckets[bucket] += len(data)
            last_delivery = time.monotonic()
            received.update(data)
            delivered += len(data)
        if writable and time.monotonic() < start + (phase + 1) * SPAN:
            try:
                size = sender.send(block)
            except BlockingIOError:
                continue
            if written == delivered:
                last_delivery = time.monotonic()
            sent.update(block[:size])
            written += size
    check(written == delivered > 0 and sent.digest() == received.digest(),
          ('TCP delivery', index, down, written, delivered))
    counters = socket_counts(sender)
    return dict(index=index, down=down, bytes=delivered, sha256=sent.hexdigest(), buckets=buckets,
                retransmits=counters['retransmit_packets'], ooo_bytes=socket_counts(receiver)['out_of_order_bytes'])


def verify_paths(samples, cycles, *, hardware=False, band=None):
    # Check each NAT tuple, including the two that must not be offloaded
    # while both advertised windows are being controlled in software.
    check(len(samples) == 2 * cycles + 3, 'missing phase')
    for phase, rows in enumerate(samples):
        check(len(rows) == 4, 'missing TCP connection')
        for i, pair in enumerate(rows):
            if hardware or i < 2:
                check(pair == samples[0][i], ('steady binding changed', phase, i))
            if not hardware and i >= 2 and 3 <= phase < 2 * cycles + 2:
                check(not pair, ('unexpected hardware direction', phase, i, pair))
                continue
            direction = 'down' if i >= 2 and phase == 1 else 'up'
            directions = {'up', 'down'} if hardware else {direction}
            check(set(pair) == directions, ('wrong binding', phase, i, pair))
            for side, row in pair.items():
                expected = (1, 1, 127) if side == 'up' else (3, 0, 64)
                check((row['pse'], row['qid'], row['meter']) == expected, (phase, i, row))
                if band:
                    channel = 2 if side == 'up' else {'2.4': 8, '5': 9}[band]
                    check(row['channel'] == channel, ('wrong channel', phase, i, row))


def loss_rule(load, peer):
    address, port = peer
    check(type(load) is int and 6200 <= load < 6300 and address == NAT and
          type(port) is int and 1024 <= port <= 65535, 'unexpected reversal tuple')
    # Only count full-sized IPv4 packets from the lab sender to this NAT peer.
    # The counter cannot wrap during the two-second observation interval.
    return f"""set -e
nft -f - <<'EOF'
create table netdev ct_reversal_loss
add chain netdev ct_reversal_loss rx {{ type filter hook ingress device "lan4" priority -500; policy accept; }}
add rule netdev ct_reversal_loss rx ip saddr {WAN} ip daddr {NAT} tcp sport {load} tcp dport {port} ip length 1500 numgen inc mod 1000000000 0 counter drop
EOF
trap 'nft delete table netdev ct_reversal_loss || exit 1' EXIT
trap 'exit 1' HUP INT TERM
sleep 2
nft list chain netdev ct_reversal_loss rx
"""


def check_recovery(sender, load):
    peer = sender.getpeername()
    before = socket_counts(sender)
    result = remote(loss_rule(load, peer))
    after = socket_counts(sender)
    report = dict(peer=peer, retransmitted=after['retransmit_bytes'] - before['retransmit_bytes'],
                  dropped='counter packets 1 bytes 1500 drop' in result)
    print(json.dumps(dict(recovery=report)), flush=True)
    check(report['dropped'], ('expected one full TCP segment drop', result))
    check(report['retransmitted'] > 0, ('no retransmission in loss interval', report))


def association(band):
    interface = {'2.4': 'phy0-ap0', '5': 'phy1-ap0'}[band]
    config = subprocess.check_output(['ifconfig', 'en0'], text=True, timeout=3)
    match = re.search(r'\bether ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b', config, re.I)
    check(match, 'missing en0 MAC')
    mac = match.group(1)
    station = remote(f'iw dev {interface} station get {mac}')
    check(re.search(r'authorized:\s+yes\b', station), ('not authorized', interface, mac))
    print(json.dumps(dict(band=band, interface=interface, mac=mac,
                          rates=re.findall(r'(?:tx|rx) bitrate:.*', station))), flush=True)
    return mac


def run(port, cycles, *, loss=False, hardware=False, band=None):
    check(cycles >= 2, 'need at least two reversals to download')
    check(not (hardware and loss), 'targeted loss requires the controlled software path')
    plan = [False, True] * cycles + [False] * 3
    lan, dest, load = client_address('en0'), port + 1000, port - 42000
    wait_for_idle_game_table(json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm']['active_gen'])
    if band:
        mac = association(band)
    before = profile()
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'expected default CT profile')
    peers, stop, samples = [], threading.Event(), []
    with ExitStack() as stack:
        client = stack.enter_context(endpoint('en0', lan, port))
        server = stack.enter_context(endpoint('en4', WAN, dest))
        confirm = stack.enter_context(classify(port, 2124, 1, server=dest, lan=lan))
        probe_service(client, server, 'default')
        for channel in (client, server):
            channel.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMP, 1)
        pool = stack.enter_context(ThreadPoolExecutor(7))
        probes = pool.submit(pump, client, server, peers, stop)
        stack.callback(stop.set)
        time.sleep(2)
        initial = snapshot(dest, load)
        confirm()
        check(peers and not initial[2], 'no NAT mapping or test port busy')
        game = inspect(lan, port, dest, peers[0], before[1], False, initial)
        check(game, 'game pair missing')
        pairs = channels(stack, lan, load)
        # On failure stop all workers before closing their sockets.
        jobs = []
        start = time.monotonic() + .25
        try:
            for i, (tx, rx) in enumerate(pairs):
                jobs.append(pool.submit(transfer, start, plan, i, False, tx, rx, stop))
                if i >= 2:
                    jobs.append(pool.submit(transfer, start, plan, i, True, rx, tx, stop))
            for phase in range(len(plan)):
                if loss and phase == 3:
                    time.sleep(max(0, start + phase * SPAN + .5 - time.monotonic()))
                    check_recovery(pairs[3][1], load)
                time.sleep(max(0, start + phase * SPAN + 3.1 - time.monotonic()))
                for job in [probes, *jobs]:
                    if job.done():
                        job.result()
                        raise RuntimeError('worker stopped early')
                state = snapshot(dest, load)
                check(time.monotonic() < start + (phase + 1) * SPAN, 'late FOE sample')
                check(inspect(lan, port, dest, peers[0], before[1], False, state) == game, 'game binding changed')
                rows = [bindings(state[2], a.getsockname()[1], b.getpeername()[1], load, lan) for a, b in pairs]
                check(sum(map(len, rows)) == len(state[2]), 'extra bulk bindings')
                print(json.dumps(dict(phase=phase, bindings=rows)), flush=True)
                samples.append(rows)
            streams = [job.result(timeout=9) for job in jobs]
            queues = queue_window(initial[0], snapshot(dest, load)[0])
            time.sleep(.3)
        finally:
            stop.set()
            for job in jobs:
                job.exception(timeout=2)
        records, copies = probes.result(timeout=2)
    phases = []
    for phase, mixed in enumerate(plan):
        begin = start + phase * SPAN
        stats = {side: summarize(*data, begin, begin + SPAN) for side, data in records.items()}
        rates = [round(sum(s['buckets'][phase] for s in streams if s['down'] == down) * 8 / SPAN / 1e6, 3)
                 for down in (False, True)]
        phases.append(dict(mixed=mixed, mbps=rates, probes=stats))
    result = dict(port=port, streams=streams, phases=phases, copies=copies, q7=queues[7],
                  band=band, hardware=hardware)
    print(json.dumps(result), flush=True)
    if band:
        check(association(band) == mac and client_address('en0') == lan, 'Wi-Fi client changed')
    wait_for_idle_game_table(before[1])
    check(profile() == before, 'CT recovery')
    verify_paths(samples, cycles, hardware=hardware, band=band)
    check(not copies and not queues[7]['drop'], 'probe duplicates or Q7 drops')
    for i, phase in enumerate(phases):
        for stream in streams:
            if stream['down'] == (stream['index'] >= 2 and phase['mixed']):
                check(stream['buckets'][i] > 0, ('no TCP delivery', i, stream['index']))
        for side, row in phase['probes'].items():
            check(abs(row['sent'] - SPAN * 20) <= 1 and not row['missing'], (i, side, row))
            check(row['path_ms']['p95'] < 10, ('p95 >= 10 ms', i, side, row))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int, choices=range(48200, 48300), metavar='48200..48299')
    parser.add_argument('--cycles', type=int, default=6)
    parser.add_argument('--band', choices=('2.4', '5'), help='verify en0 association on this CT band')
    parser.add_argument('--hardware', action='store_true', help='require stable bidirectional hardware offload')
    parser.add_argument('--loss', action='store_true',
                        help='drop one full-sized TCP segment on the fourth flow during the second download')
    args = parser.parse_args()
    run(args.port, args.cycles, loss=args.loss, hardware=args.hardware, band=args.band)
