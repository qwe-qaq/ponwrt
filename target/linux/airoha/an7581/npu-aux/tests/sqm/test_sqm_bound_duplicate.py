#!/usr/bin/env python3
"""HG5585F CT lab only. Count duplicate game datagrams across a stable hardware binding."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import select
import socket
import struct
import threading
import time

from test_ifc_live import check, endpoint, remote
from test_ifc_policy import NAT, WAN
from test_ifc_udp_policy import classify
from test_sqm_datagrams import SO_NET_SERVICE_TYPE, inspect, snapshot, wait_for_idle_game_table
from test_sqm_load import CLIENTS, client_address, iperf, latency, profile, result


def pump(client, server, peers, stop):
    sent, seen, replies = {}, {}, {}
    errors, duplicates = [], []
    address = server.getsockname()
    prefix = bytes.fromhex('7500730073') + struct.pack('!H', client.getsockname()[1])
    deadline = time.monotonic()
    drain = None
    seq = 0
    while True:
        now = time.monotonic()
        if stop.is_set() and drain is None:
            drain = now + 1
        if drain is not None:
            if now >= drain:
                break
            deadline = drain
        elif now >= deadline:
            try:
                client.sendto(prefix + struct.pack('!I', seq) + bytes(85), address)
                sent[seq] = now
            except OSError as exc:
                if exc.errno != errno.ENOBUFS:
                    raise
                errors.append(seq)
            seq += 1
            deadline = max(deadline + .003, time.monotonic())
        for channel in select.select([server, client], [], [], max(0, deadline - time.monotonic()))[0]:
            data, peer = channel.recvfrom(512)
            stamp = time.monotonic()
            index = int.from_bytes(data[7:11], 'big')
            check(len(data) == 96 and data[:7] == prefix and data[11:] == bytes(85) and index in sent,
                  ('unexpected payload', index))
            if channel is server:
                if not peers:
                    peers.append(peer)
                check(peer[0] == NAT and peer == peers[0], ('NAT changed', peer))
                records = seen
            else:
                check(peer == address and index in seen, ('unexpected reply', index))
                records = replies
            if index in records:
                duplicates.append(dict(seq=index, side='request' if channel is server else 'reply',
                                       delay_ms=round((stamp - records[index]) * 1000, 3)))
                continue
            records[index] = stamp
            if channel is server:
                server.sendto(data, peer)
    return dict(sent=len(sent), send_errors=errors, requests=len(seen), replies=len(replies),
                missing_requests=sorted(sent.keys() - seen.keys()), missing_replies=sorted(seen.keys() - replies.keys()),
                duplicates=duplicates, rtt_ms=latency([(sent[key], value) for key, value in replies.items()],
                                                      0, float('inf'), diagnostic=True))


def run(nic, port, rounds):
    lan, dest = client_address(nic), port + 1000
    before = profile()
    check(not snapshot(dest)[1], 'test port in use')
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'expected default CT configuration')
    peers, stop = [], threading.Event()
    with endpoint(nic, lan, port) as client, endpoint('en4', WAN, dest) as server, \
            classify(port, 2124, 1, server=dest, lan=lan) as confirm, ThreadPoolExecutor(1) as pool:
        for channel in (client, server):
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
            check(channel.getsockopt(socket.SOL_SOCKET, SO_NET_SERVICE_TYPE) == 0, 'probe priority changed')
        job = pool.submit(pump, client, server, peers, stop)

        def binding():
            if job.done():
                job.result()
                raise RuntimeError('probe ended early')
            check(peers, 'no game request received')
            return inspect(lan, port, dest, peers[0], before[1], False, snapshot(dest))

        try:
            time.sleep(2)
            confirm()
            pair = binding()
            check(pair and not any(row['dpi'] for row in pair.values()), 'expected bound game without DPI copies')
            for load in range(5730, 5730 + rounds):
                with iperf('-s', '-1', '-B', WAN + '%en4', '-p', str(load)) as receiver:
                    time.sleep(.3)
                    with iperf('-c', WAN, '-B', lan + '%' + nic, '-p', str(load), '-P', '4', '-t', '3',
                               '--connect-timeout', '2000') as upload:
                        time.sleep(1)
                        check(binding() == pair and upload.poll() is None, 'binding changed or load ended')
                        report = result(upload)
                    result(receiver)
                mbps = report['end']['sum_received']['bits_per_second'] / 1e6
                check(mbps > 0, 'empty upload')
                print(json.dumps(dict(nic=nic, port=load, mbps=round(mbps, 3))), flush=True)
                time.sleep(.65)
            check(binding() == pair, 'binding changed after load')
        finally:
            stop.set()
        stats = job.result()
    print(json.dumps(stats), flush=True)
    wait_for_idle_game_table(before[1])
    check(profile() == before, 'CT profile changed')
    check(stats['sent'] > 0 and not any(stats[key] for key in
          ('send_errors', 'missing_requests', 'missing_replies', 'duplicates')), 'game datagram anomaly')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--rounds', type=int, choices=range(1, 13), default=12)
    args = parser.parse_args()
    run(args.nic, args.port, args.rounds)
