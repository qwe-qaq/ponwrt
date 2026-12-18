#!/usr/bin/env python3
"""CT PTK test. Except control and ba-stop, setup and cleanup reconnect phy0 clients."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import time
import uuid

from test_ifc_live import check, ct_ssh, endpoint, remote
from test_ifc_policy import NAT
from test_sqm_load import WAN, client_address, iperf, profile
from test_tdma_retry_live import GUARD, enabled, verify_delivery

STA = '/sys/kernel/debug/ieee80211/phy0/netdev:phy0-ap0/stations'
HANDSHAKE = ('rekeying PTK', 'sending 3/4', 'EAPOL-4WAY-HS-COMPLETED')
EVENTS = (*HANDSHAKE, 'AP-STA-DISCONNECTED', 'EAPOL-Key timeout')
CONTROLS = ('control', 'ba-stop')


def station(mac):
    output = remote(f"iw dev phy0-ap0 station get {mac} 2>/dev/null | grep -E 'associated at .boottime|authorized:'\n"
                    f"head -3 {STA}/{mac}/agg_status 2>/dev/null || :")
    match = re.search(r'associated at \[boottime\]:\s+([\d.]+)s', output)
    return dict(since=match.group(1) if match and re.search(r'authorized:\s+yes', output) else None,
                ba=next((line.split() for line in output.splitlines() if line.startswith('00\t')), []))


def wait_station(mac):
    for _ in range(25):
        current = station(mac)
        if current['since']:
            return current
        time.sleep(1)
    raise RuntimeError('en0 did not join phy0')


def outcome(lines, before, after, *, minimum=1, generations=None):
    events = [key for line in lines for key in EVENTS if key in line]
    counts = {key: events.count(key) for key in EVENTS}
    attempts = counts['rekeying PTK']
    stable = before['since'] and before['since'] == after['since']
    ordered = events == list(HANDSHAKE) * attempts
    if generations is None:
        epoch_ok = attempts == 1
    else:
        epoch_ok = len(generations) == attempts + 1 and all(
            current == previous + 2 for previous, current in zip(generations, generations[1:]))
    return dict(events=counts, rekey_ok=bool(stable and ordered and attempts >= minimum > 0 and epoch_ok))


def sample(mac, wcid):
    raw = remote(GUARD + f"""devmem {0x8403f540 + 2 * wcid:#x} 16
for a in 508 50c 510 514 51c 520 524 528 52c 530; do devmem 0x8403f$a 32; done
grep '^band0: .* packets=' /sys/kernel/debug/ieee80211/phy0/mt76/npu_rx
grep '^00[[:space:]]' {STA}/{mac}/agg_status""").splitlines()
    epoch, inspected, eligible, matches, drops, probes = [int(v, 16) for v in raw[:6]]
    descriptor = dict(zip(('ring', 'offset', 'zone', 'length', 'groups'), (int(v, 16) for v in raw[6:11])))
    return dict(epoch=epoch, inspected=inspected, eligible=eligible, matches=matches, drops=drops,
                probes=probes, host=int(raw[11].split('packets=')[1]), ba=raw[12].split()[1:3],
                descriptor=descriptor)


def delta(previous, current):
    row = {key: (current[key] - previous[key]) % 2**32 for key in
           ('inspected', 'eligible', 'matches', 'drops', 'probes', 'host')}
    if row['probes']:
        row['last_probe'] = current['descriptor']
    return row


def control(token, mac):
    return f"""set -e
test "$(cat /tmp/sysinfo/board_name)" = fiberhome,hg5585f-ct
conf=/var/run/hostapd-phy0.conf
test -z "$(uci changes)"
grep -qx 'logger_syslog_level=2' "$conf"
if grep -q '^wpa_ptk_rekey=' "$conf"; then grep -qx 'wpa_ptk_rekey=0' "$conf"; fi
umask 077
dir=/tmp/ct-ptk-test
mkdir "$dir"
ctl=$dir/ctl
cleanup() {{
    trap - EXIT
    set +e
    failure=0
    "$ctl" normal || failure=1
    "$ctl" stop || failure=1
    "$ctl" reload || failure=1
    ucode -lfs -e 'fs.unlink("/tmp/ct-ptk-test/ctl")' || failure=1
    rmdir "$dir"
    if test "$failure" = 1; then exit 1; fi
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cat > "$ctl"
chmod 700 "$ctl"
"$ctl" start
"$ctl" reload
echo ready
sleep 1
for attempt in $(seq 1 12); do
    if iw dev phy0-ap0 station get {mac} 2>/dev/null | grep -q 'authorized:.*yes'; then break; fi
    sleep 1
done
iw dev phy0-ap0 station get {mac} | grep -q 'authorized:.*yes'
sleep 5
"$ctl" detail
logger -t ct-ptk {token}
echo measuring
sleep 14
echo done
sleep 3
"""


def validate(sections, stats, seen, rekey):
    epoch_ok = (len(sections) == 2 and sections[0]['epochs'] == [stats['generation']] * 3 and
                sections[1]['epochs'] == [stats['end_generation']] * 3 and
                stats['end_generation'] == stats['generation'] + 2 * rekey)
    try:
        verify_delivery(1200, seen, stats)
        for section in sections:
            for part, count in (('first', 6), ('rest', 594)):
                row = section[part]
                check(row['eligible'] == count + row['matches'], 'incomplete burst accounting')
        accounting = len(sections) == 2
    except RuntimeError:
        accounting = False
    return dict(unique=len(seen), copies=sum(seen.values()), sections=sections, epoch_ok=epoch_ok,
                accounting=accounting, **stats)


def split_burst(mac, lan, port, wcid, mode, rekey=True):
    seen = Counter()
    peer = {}
    sections = []
    with endpoint('en0', lan, port) as tx, endpoint('en4', WAN, port + 1000) as rx:
        rx.settimeout(.2)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        timed_out = False
        with enabled(mode, wcid) as stats:
            for start in (0, 600):
                begin = sample(mac, wcid)
                for base in range(start, start + 600, 6):
                    for seq in range(base, base + 6):
                        packet = struct.pack('!4sI', b'ctRx', seq) + bytes(243)
                        tx.sendto(packet, rx.getsockname())
                    try:
                        while len(seen) < base + 6:
                            read_request(rx, seen, peer, base + 6)
                    except socket.timeout:
                        timed_out = True
                        break
                    if base == start:
                        first = sample(mac, wcid)
                    time.sleep(.003)
                if timed_out:
                    break
                end = sample(mac, wcid)
                sections.append(dict(epochs=[s['epoch'] for s in (begin, first, end)],
                                     ba=[s['ba'] for s in (begin, first, end)], unique=len(seen),
                                     first=delta(begin, first), rest=delta(first, end)))
                if not start:
                    time.sleep(6.5)
            while True:
                try:
                    read_request(rx, seen, peer, base + 6)
                except socket.timeout:
                    break
    return dict(submitted=base + 6, timed_out=timed_out, **validate(sections, stats, seen, rekey))


def read_request(rx, seen, expected, limit):
    data, peer = rx.recvfrom(512)
    check(peer[0] == NAT and peer == expected.setdefault('addr', peer) and len(data) == 251,
          'invalid UDP peer or size')
    index, = struct.unpack_from('!I', data, 4)
    check(index < limit and data == struct.pack('!4sI', b'ctRx', index) + bytes(243), 'invalid UDP payload')
    seen[index] += 1


def passed(restored, result, report):
    return (restored and result['rekey_ok'] and 'error' not in report and report.get('accounting', True)
            and report.get('epoch_ok', True))


def run(binary, case, port, wcid):
    initial = profile()
    mac = subprocess.check_output(['ifconfig', 'en0'], text=True).split('ether ')[1].split()[0]
    check(re.fullmatch('(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac), 'invalid en0 MAC')
    before = wait_station(mac)
    if case in CONTROLS:
        if case == 'ba-stop':
            remote(GUARD + f'echo rx stop 0 > {STA}/{mac}/agg_status')
        stats = split_burst(mac, client_address('en0'), 47600 + port - 5790, wcid, 1, rekey=False)
        stable = station(mac)['since'] == before['since']
        restored = profile() == initial
        success = stats['epoch_ok'] and stats['accounting'] and stable and restored
        print(json.dumps(dict(case=case, success=success, stable=stable, restored=restored, **stats)), flush=True)
        check(restored, 'CT profile changed')
        return success
    token = uuid.uuid4().hex
    with binary.open('rb') as stream, subprocess.Popen(ct_ssh(control(token, mac)), stdin=stream,
                                                         stdout=subprocess.PIPE, text=True) as proc:
        check(proc.stdout.readline().strip() == 'ready', 'BSS reload failed')
        check(proc.stdout.readline().strip() == 'measuring', 'test start failed')
        before = station(mac)
        check(before['since'], 'station did not reconnect')
        lan = client_address('en0')
        report = {}
        if case in ('observe', 'suppress'):
            report = split_burst(mac, lan, 47600 + port - 5790, wcid, 1 if case == 'observe' else 2)
        elif case != 'idle':
            duration = '3' if case == 'drain' else '10'
            pacing = ['-b', case, '--pacing-timer', '500'] if case.endswith('M') else []
            with iperf('-s', '-1', '-B', WAN + '%en4', '-p', str(port)):
                time.sleep(.3)
                with iperf('-c', WAN, '-B', lan + '%en0', '-t', duration, '-P', '4',
                           '-p', str(port), '--connect-timeout', '2000', *pacing) as tx:
                    deadline = time.monotonic() + 12
                    if case == 'rx-stop':
                        time.sleep(4.6)
                        remote(f'echo rx stop 0 > {STA}/{mac}/agg_status')
                        report['after_stop'] = station(mac)
                    if case == 'pause':
                        time.sleep(3)
                        tx.send_signal(signal.SIGSTOP)
                        try:
                            time.sleep(4)
                        finally:
                            tx.send_signal(signal.SIGCONT)
                    try:
                        raw, _ = tx.communicate(timeout=max(.1, deadline - time.monotonic()))
                        data = json.loads(raw)
                        if 'error' in data:
                            report['error'] = data['error']
                        else:
                            report['mbps'] = round(data['end']['sum_received']['bits_per_second'] / 1e6, 3)
                            report['retrans'] = data['end']['sum_sent']['retransmits']
                            report['tail_bytes'] = sum(row['sum']['bytes'] for row in data['intervals']
                                                       if row['sum']['start'] >= 8)
                    except subprocess.TimeoutExpired:
                        report['error'] = 'TCP timeout'
        check(proc.stdout.readline().strip() == 'done', 'test ended early')
        after = station(mac)
        raw = remote(f"logread | sed -n '/ct-ptk.*{token}/,$p' | "
                     f"grep -F 'phy0-ap0: ' | grep -F '{mac}' | grep -E '{'|'.join(EVENTS)}' || :")
        result = outcome(raw.splitlines(), before, after)
        restored = proc.wait(timeout=15) == 0
    restored = restored and profile() == initial
    success = passed(restored, result, report)
    print(json.dumps(dict(case=case, before=before, after=after, restored=restored, success=success,
                          **report, **result)), flush=True)
    check(restored, 'BSS restore or profile check failed')
    return success


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--wcid', type=int, choices=range(1, 151), metavar='WCID')
    parser.add_argument('cases', nargs='+', choices=['idle', 'full', 'drain', 'pause', 'rx-stop', '1M', '5M', '15M',
                                                      'observe', 'suppress', *CONTROLS])
    args = parser.parse_args()
    if len(args.cases) > 80:
        parser.error('at most 80 test ports')
    if set(args.cases) & {'observe', 'suppress', *CONTROLS} and not args.wcid:
        parser.error('TRY1 split bursts need --wcid')
    results = []
    for index, name in enumerate(args.cases):
        if index:
            time.sleep(5)
        results.append(run(args.binary, name, 5790 + index, args.wcid))
    check(all(results), 'PTK test failure')
