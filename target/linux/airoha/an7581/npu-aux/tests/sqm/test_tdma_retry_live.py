#!/usr/bin/env python3
"""Opt-in CT TRY1 burst test. Requires an isolated authorized 2.4 GHz station."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import errno
import json
from pathlib import Path
import select
import shlex
import socket
import struct
import subprocess
import time

from test_ifc_live import check, ct_ssh, endpoint, remote
from test_ifc_policy import NAT, WAN
from test_ifc_udp_policy import classify
from test_sqm_datagrams import inspect, snapshot, wait_for_idle_game_table
from test_sqm_load import client_address, iperf, profile, result

AP = '10.10.10.1'
BUDGET = 300000
GUARD = """set -e
test "$(cat /tmp/sysinfo/board_name)" = fiberhome,hg5585f-ct
case "$(cat /etc/openwrt_version)" in
    r0-sqm-f271ed5-try1-6208099) rv=b7f01aec1633b89e4e5f9653684db9140cca522b3ac4079af4324cd6775790ff ;;
    r0-sqm-aeb5b62-try1c-6208099) rv=2f96c96b0a25069bbd5806140eb3db0efaf72be61f5f3afa40a588c0fc74419a ;;
    r0-sqm-35a732b-try1p-6208099|r0-sqm-try1p-ptkfix-6208099) rv=f094cd8c45c75e83e697d8c43b7d07aef8b694215877b66f9b0c7a5fc7e9799a ;;
    *) exit 1 ;;
esac
echo "$rv  /lib/firmware/airoha/en7581_MT7916_npu_rv32.bin" | sha256sum -c - >/dev/null
test "$(devmem 0x8403f53c 32)" = 0x31595254
"""
FIELDS = ('inspected', 'eligible', 'matches', 'drops', 'failures', 'probes')


def association():
    mac = subprocess.check_output(['ifconfig', 'en0'], text=True).split('ether ')[1].split()[0]
    info = remote('iw dev phy0-ap0 station dump')
    check(info.count('Station ') == 1 and f'Station {mac} ' in info, 'expected only en0 on phy0')
    attrs = dict(line.strip().split(':', 1) for line in info.splitlines() if line.startswith('\t') and ':' in line)
    check(attrs['authorized'].strip() == 'yes', 'en0 unauthorized')
    return attrs['associated at [boottime]'].strip()


def counters():
    data = remote(GUARD + 'for a in 500 504 508 50c 510 514 518 51c; do devmem 0x8403f$a 32; done')
    values = [int(s, 16) for s in data.split()]
    check(len(values) == len(FIELDS) + 2, data)
    return values


@contextmanager
def enabled(mode, wcid):
    check(mode in (1, 2) and 1 <= wcid <= 150, 'invalid TRY1 settings')
    address = hex(0x8403f540 + 2 * wcid)
    gen = int(remote(GUARD + f'devmem {address} 16'), 16)
    check(gen and gen % 2 == 0, ('inactive WCID', wcid, gen))
    stats = dict(wcid=wcid, generation=gen, mode=mode)
    boot = remote('cat /proc/sys/kernel/random/boot_id').strip()
    guard = GUARD + f'test "$(cat /proc/sys/kernel/random/boot_id)" = {shlex.quote(boot)}\n'
    remote(guard + 'mkdir /tmp/ct-try1-running')
    try:
        start = counters()
        check(start[:2] == [0, 0], 'TRY1 already active')
    except BaseException:
        remote(guard + 'rmdir /tmp/ct-try1-running')
        raise
    try:
        remote(guard + f'devmem 0x8403f504 32 {BUDGET}\ndevmem 0x8403f500 32 {mode}')
        yield stats
    finally:
        remote(guard + 'devmem 0x8403f500 32 0')
        try:
            end = counters()
        finally:
            remote(guard + 'devmem 0x8403f504 32 0\nrmdir /tmp/ct-try1-running')
        stats.update(zip(FIELDS, [(a - b) % 2**32 for a, b in zip(end[2:], start[2:])]))
        stats.update(remaining=end[1], end_generation=int(remote(guard + f'devmem {address} 16'), 16))
        print(json.dumps(stats), flush=True)
        check(not end[0] and end[1] and end[1] + stats['inspected'] == BUDGET, 'TRY1 budget')
        check(not stats['failures'] and stats['drops'] == (stats['matches'] if mode == 2 else 0),
              'TRY1 enqueue or drop accounting')


def upload(lan, port):
    with iperf('-s', '-1', '-B', WAN + '%en4', '-p', str(port)) as server:
        time.sleep(.3)
        with iperf('-c', WAN, '-B', lan + '%en0', '-p', str(port), '-t', '8', '-P', '4',
                   '--connect-timeout', '2000') as tx:
            info = result(tx)
        result(server)
    return round(info['end']['sum_received']['bits_per_second'] / 1e6, 3)


def send(tx, target, marker, duration):
    start = deadline = time.monotonic()
    count = backpressure = 0
    while time.monotonic() < start + duration:
        for _ in range(6):
            try:
                tx.sendto(marker + struct.pack('!I', count) + bytes(247 - len(marker)), target)
            except OSError as error:
                if error.errno != errno.ENOBUFS:
                    raise
                backpressure += 1
                break
            count += 1
        if target[0] == WAN:
            while select.select([tx], [], [], 0)[0]:
                data, addr = tx.recvfrom(512)
                check(addr == target and data.startswith(marker) and len(data) == 251, 'bad echo')
        deadline = max(deadline + .003, time.monotonic())
        time.sleep(max(0, deadline - time.monotonic()))
    print(json.dumps(dict(enobufs=backpressure, submitted=count)), flush=True)
    check(count > 0, 'empty UDP workload')
    return count


def direct(lan, port, sink):
    command = f"""set -e
umask 077
sink=$(mktemp /tmp/ct-try1.XXXXXX)
trap 'rm -f "$sink"' EXIT
cat > "$sink"
chmod 700 "$sink"
"$sink" {lan} {port}
"""
    with endpoint('en0', lan, port) as tx, ThreadPoolExecutor(2) as pool, \
            subprocess.Popen(ct_ssh(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        proc.stdin.write(sink.read_bytes())
        proc.stdin.close()
        check(proc.stdout.readline() == b'ready\n', 'CT receiver')
        rows = pool.submit(proc.stdout.read)
        load = pool.submit(upload, lan, port - 42000)
        sent = send(tx, (AP, port + 1000), b'ctRx', 10)
        data = rows.result(timeout=15)
        check(proc.wait(timeout=5) == 0, 'CT receiver failed')
        return sent, Counter(map(int, data.split())), load.result()


def receive(server, marker, peer):
    seen = Counter()
    while True:
        try:
            data, addr = server.recvfrom(512)
        except socket.timeout:
            check(seen, 'no WAN requests')
            return seen
        check(addr[0] == NAT and addr == peer.setdefault('addr', addr), 'unexpected NAT')
        check(len(data) == 251 and data.startswith(marker) and not any(data[len(marker)+4:]), 'bad data')
        index, = struct.unpack_from('!I', data, len(marker))
        seen[index] += 1
        if index < 180 or index % 6 == 0:
            server.sendto(data, addr)


def bound(lan, port, generation):
    dest = port + 1000
    marker = bytes.fromhex('7500730073') + struct.pack('!H', port)
    check(not snapshot(dest)[1], 'test port already bound')
    peer = {}
    with endpoint('en0', lan, port) as tx, endpoint('en4', WAN, dest) as rx, \
            classify(port, 2124, 1, server=dest, lan=lan) as confirm, ThreadPoolExecutor(3) as pool:
        rx.settimeout(1.5)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        received = pool.submit(receive, rx, marker, peer)
        sending = pool.submit(send, tx, rx.getsockname(), marker, 11)
        time.sleep(1)
        confirm()
        pair = inspect(lan, port, dest, peer['addr'], generation, False, snapshot(dest))
        check(pair and not any(row['dpi'] for row in pair.values()), 'expected hardware binding')
        mbps = upload(lan, port - 42000)
        end_pair = inspect(lan, port, dest, peer['addr'], generation, False, snapshot(dest))
        sent = sending.result()
        seen = received.result(timeout=5)
        check(end_pair == pair, 'binding or game policy changed')
        return sent, seen, mbps


def verify_delivery(sent, seen, stats):
    check(sent > 0 and len(seen) == sent and all(i in seen for i in range(sent)), 'sequence mismatch')
    check(stats['eligible'] == sent + stats['matches'] and
          sum(seen.values()) == stats['eligible'] - stats['drops'], 'retry accounting')


def run(args):
    before = profile()
    lan = client_address('en0')
    associated = association()
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'unexpected CT settings')
    with enabled(args.mode, args.wcid) as stats:
        if args.sink:
            sent, seen, mbps = direct(lan, args.port, args.sink)
        else:
            sent, seen, mbps = bound(lan, args.port, before[1])
    missing = sorted(set(range(sent)) - seen.keys())
    extra = sum(n - 1 for n in seen.values())
    print(json.dumps(dict(path='direct' if args.sink else 'bound', port=args.port, sent=sent,
                          unique=len(seen), missing=len(missing), missing_examples=missing[:8],
                          extra=extra, mbps=mbps)), flush=True)
    check(association() == associated, 'test station reassociated')
    if not args.sink:
        wait_for_idle_game_table(before[1])
    check(profile() == before and mbps > 0, 'CT profile or load')
    verify_delivery(sent, seen, stats)
    check(stats['generation'] + 2 * args.rekey == stats['end_generation'], 'unexpected station epoch')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', type=int, choices=(1, 2))
    parser.add_argument('wcid', type=int, choices=range(1, 151), metavar='WCID')
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--sink', type=Path, help='CT tdma_rx_sink binary for direct LAN reception')
    parser.add_argument('--rekey', action='store_true', help='expect one externally scheduled PTK change')
    run(parser.parse_args())
