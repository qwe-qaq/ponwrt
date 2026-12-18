#!/usr/bin/env python3
"""Compare the CT split burst with a read-only TDMA0 descriptor sample."""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess

from test_ifc_live import check, ct_ssh
from test_ct_ptk import split_burst
from test_sqm_load import client_address, profile
from test_tdma_retry_live import GUARD, association


def summarize(data, wcid=None):
    groups = defaultdict(list)
    seen = set()
    power_mgmt = 0
    previous = {}
    changed_retries = []
    for line in data.splitlines():
        seq, *fields = line.split()
        index = int(seq)
        check(0 <= index < 1200 and len(fields) == 14, 'invalid descriptor record')
        check(wcid is None or int(fields[1]) == wcid, 'unexpected probe WCID')
        seen.add(index)
        control = int(fields[6], 16)
        power_mgmt += bool(control & 0x1000)
        if index in previous and control & 0x0800 and (control ^ previous[index]) & 0x1000:
            changed_retries.append(index)
        previous[index] = control
        groups[' '.join(fields)].append(index)
    return dict(observed=len(seen), power_mgmt=power_mgmt, changed_retries=changed_retries,
                missing=sorted(set(range(1200)) - seen),
                groups=[dict(fields=k, count=len(v), examples=v[:12]) for k, v in groups.items()])


def run(binary, port, wcid, mode=1, records=None):
    before = profile()
    since = association()
    lan = client_address('en0')
    mac = subprocess.check_output(['ifconfig', 'en0'], text=True).split('ether ')[1].split()[0]
    command = GUARD + f"""umask 077
probe=$(mktemp /tmp/tdma-probe.XXXXXX)
trap 'rm -f "$probe"' EXIT
cat > "$probe"
chmod 700 "$probe"
"$probe" {port}
"""
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(ct_ssh(command), stdin=subprocess.PIPE,
                                                        stdout=subprocess.PIPE) as proc:
        proc.stdin.write(binary.read_bytes())
        proc.stdin.close()
        check(proc.stdout.readline() == b'ready\n', 'TDMA0 observer startup')
        data = pool.submit(proc.stdout.read)
        burst = split_burst(mac, lan, port, wcid, mode, rekey=False)
        raw = data.result(timeout=18).decode()
        check(proc.wait(timeout=3) == 0, 'observer failed')
    if records is not None:
        with records.open('x') as stream:
            stream.write(raw)
    report = summarize(raw, wcid)
    print(json.dumps(dict(port=port, burst=burst, sample=report)), flush=True)
    check(before == profile() and since == association(), 'CT profile or association changed')
    check(burst['epoch_ok'] and burst['unique'] == 1200 and not burst['timed_out'], 'incomplete delivery')
    check(report['observed'] == 1200 and burst['accounting'], 'descriptor or TRY1 coverage gap')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('port', type=int, choices=range(47600, 47680))
    parser.add_argument('wcid', type=int, choices=range(1, 151))
    parser.add_argument('--mode', type=int, choices=(1, 2), default=1)
    parser.add_argument('--records', type=Path, help='save ordered TDMA0 records to a new file')
    args = parser.parse_args()
    run(args.binary, args.port, args.wcid, args.mode, args.records)
