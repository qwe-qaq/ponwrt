#!/usr/bin/env python3
"""HG5585F CT lab only. Check Wi-Fi echo requests at the AP during direct LAN uploads."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import select
import socket
import struct
import subprocess
import threading
import time

from capture_probe_timing import events
from test_ifc_live import check, ct_ssh, remote
from test_sqm_datagrams import IP_BOUND_IF, SO_NET_SERVICE_TYPE, ping_request
from test_sqm_load import client_address, iperf, profile, result

AP = '10.10.10.1'


def count_edges(sent, failed, replies, records):
    incoming, outgoing = defaultdict(list), defaultdict(list)
    for record in records:
        seq = record['seq']
        check(record['proto'] == 'icmp' and (seq in sent or seq in failed), 'unexpected captured request')
        group = incoming if record['edge'] == 'in' else outgoing
        group[seq].append((record['ts_us'], record['ip_id']))
    duplicates = {seq: dict(requests=incoming.get(seq, []), responses=outgoing.get(seq, []))
                  for seq in sent if len(incoming.get(seq, [])) > 1 or len(outgoing.get(seq, [])) > 1}
    return dict(sent=len(sent), send_errors=sorted(failed), failed_seen=sorted(failed & incoming.keys()),
                missing_at_ap=len(sent - incoming.keys()), missing_response=len(sent - outgoing.keys()),
                missing_at_client=len(sent - replies.keys()), duplicates=duplicates,
                missing_request_seq=sorted(sent - incoming.keys()),
                missing_response_seq=sorted(sent - outgoing.keys()),
                missing_client_seq=sorted(sent - replies.keys()),
                extra_replies=sum(count - 1 for count in replies.values() if count > 1))


def pump(client, token, stop):
    sent, failed, replies = set(), set(), Counter()
    deadline = time.monotonic()
    seq = 0
    drain = None
    while True:
        if stop.is_set() and drain is None:
            drain = time.monotonic() + 1
        if drain is not None:
            if time.monotonic() >= drain:
                break
            deadline = drain
        elif time.monotonic() >= deadline:
            try:
                client.sendto(ping_request(token, seq), (AP, 0))
                sent.add(seq)
            except OSError as exc:
                if exc.errno != errno.ENOBUFS:
                    raise
                failed.add(seq)
            seq += 1
            deadline = max(deadline + .003, time.monotonic())
        if not select.select([client], [], [], max(0, deadline - time.monotonic()))[0]:
            continue
        data, peer = client.recvfrom(256)
        message = data[(data[0] & 15) * 4:]
        if peer[0] != AP or len(message) != 56 or message[:2] != b'\0\0':
            continue
        ident, index = struct.unpack('!HH', message[4:8])
        if ident == token:
            check(index < seq and message[8:] == ping_request(token, index)[8:], 'invalid echo')
            replies[index] += 1
    return sent, failed, replies


def scan_window(scanner, delay, stop):
    check(not stop.wait(delay), 'upload stopped before scan')
    duration = float(subprocess.check_output([scanner], text=True, timeout=12))
    check(not stop.is_set(), 'scan ended after load')
    return duration


def scan_summary(duration, before, after):
    check(.5 <= duration <= 12, ('short or cached scan', duration))
    check(after >= before, 'driver counter reset')
    return dict(scan_ms=round(duration * 1000, 3), echo_recovered=after-before)


def run(iface, token, rounds, scanner=None, delay=1.6):
    if scanner:
        check(iface == 'phy1-ap0' and 1 <= delay <= 2.3, 'scan requires 5 GHz and 1..2.3 s delay')
        counter = 'cat /sys/module/mt7915e/parameters/echo_recovered'
        recovered = int(remote(counter))
    before = profile()
    lan = client_address('en0')
    neighbor = remote(f'ip neigh show {lan} dev br-lan').split()
    check('lladdr' in neighbor, 'Wi-Fi neighbor missing')
    station = neighbor[neighbor.index('lladdr') + 1]
    check(f'Station {station} ' in remote(f'iw dev {iface} station dump'), 'wrong AP interface')
    duration = 5 * rounds + 3
    command = (f'timeout -s INT {duration} tcpdump -p -n -i {iface} -s 64 -c 45000 -U -w - '
               f"'icmp and host {lan} and host {AP} and icmp[4:2]={token} and icmp[8:4]=0x63742d73'")
    stop = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as client, \
            ThreadPoolExecutor(3) as pool:
        client.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en0'))
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        client.bind((lan, 0))
        check(client.getsockopt(socket.SOL_SOCKET, SO_NET_SERVICE_TYPE) == 0, 'probe priority changed')
        capture = pool.submit(subprocess.run, ct_ssh(command), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=duration + 8)
        time.sleep(.6)
        job = pool.submit(pump, client, token, stop)
        try:
            if scanner:
                scan = pool.submit(scan_window, scanner, delay, stop)
            for port in range(5700, 5700 + rounds):
                with subprocess.Popen(ct_ssh(f'timeout 9 iperf3 -s -1 -B {AP} -p {port} -J'),
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
                    time.sleep(.4)
                    with iperf('-c', AP, '-B', lan + '%en0', '-p', str(port), '-P', '4', '-t', '3',
                               '--connect-timeout', '2000') as upload:
                        report = result(upload)
                    result(server)
                print(json.dumps(dict(port=port, mbps=report['end']['sum_received']['bits_per_second']/1e6)),
                      flush=True)
                time.sleep(.55)
                check(not job.done() and not capture.done(), 'probe or capture ended early')
        finally:
            stop.set()
        captured = capture.result()
        check(captured.returncode in (0, 124) and b'\n0 packets dropped by kernel' in captured.stderr,
              captured.stderr)
        records = events(captured.stdout, lan, token, peer=AP, include_id=True)
        stats = count_edges(*job.result(), records)
    print(json.dumps(stats), flush=True)
    if scanner:
        print(json.dumps(scan_summary(scan.result(), recovered, int(remote(counter)))), flush=True)
    check(profile() == before, 'CT profile changed')
    check(stats['sent'] > 0 and not any(value for key, value in stats.items() if key != 'sent'),
          'Wi-Fi echo lost, duplicated or failed to send')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iface', choices=('phy0-ap0', 'phy1-ap0'))
    parser.add_argument('token', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--rounds', type=int, choices=range(1, 13), default=12)
    parser.add_argument('--scanner', help='path to compiled scan_en0.swift on the Mac')
    parser.add_argument('--scan-delay', type=float, default=1.6)
    args = parser.parse_args()
    run(args.iface, args.token, args.rounds, args.scanner, args.scan_delay)
