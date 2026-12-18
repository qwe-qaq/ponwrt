#!/usr/bin/env python3
"""Compare local CT BE queue settings with default-service one-way probes."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import select
import subprocess
import time

from test_ifc_live import check, ct_ssh, remote
from test_sqm_oneway import run

PROFILES = ('0', '47', '47-cw7')
AP = 'phy0-ap0'


def read_radio(raw):
    stations = re.findall(r'^Station ([0-9a-f:]{17}) ', raw, re.M)
    check(len(stations) == 1, 'need a single CT station')
    fields = dict(line.strip().split(':', 1) for line in raw.splitlines() if ':' in line)
    check(fields['authorized'].strip() == 'yes', 'station not authorized')
    surveys = [block for block in raw.split('Survey data from ')[1:] if '[in use]' in block]
    check(len(surveys) == 1, 'expected one active channel')
    survey = dict(line.strip().split(':', 1) for line in surveys[0].splitlines() if ':' in line)
    frequency = int(survey['frequency'].split()[0])
    check(2412 <= frequency <= 2472 and f'({frequency} MHz), width: 20 MHz' in raw,
          'expected 2.4 GHz HE20 setup')
    return dict(station=stations[0], association=fields['associated at [boottime]'].strip(),
                frequency=frequency, tx=fields['tx bitrate'].strip(), rx=fields['rx bitrate'].strip(),
                retries=int(fields['tx retries']), failed=int(fields['tx failed']),
                active=int(survey['channel active time'].split()[0]),
                busy=int(survey['channel busy time'].split()[0]))


def radio():
    return read_radio(remote(f'iw dev {AP} info && iw dev {AP} station dump && iw dev {AP} survey dump'))


def window(samples):
    for previous, current in zip(samples, samples[1:]):
        check(all(current[k] == previous[k] for k in ('station', 'association', 'frequency')),
              'station, association or channel changed')
        check(all(current[k] >= previous[k] for k in ('retries', 'failed', 'active', 'busy')),
              'counter reset')
        active = current['active'] - previous['active']
        check(0 <= current['busy'] - previous['busy'] <= active and active > 0, 'invalid survey')
    first, last = samples[0], samples[-1]
    return dict(busy_percent=round(100 * (last['busy'] - first['busy']) /
                                  (last['active'] - first['active']), 2),
                retries=last['retries'] - first['retries'], failed=last['failed'] - first['failed'],
                frequency=first['frequency'],
                rates=[dict(seconds=row['seconds'], tx=row['tx'], rx=row['rx']) for row in samples])


@contextmanager
def ap_queue(binary, setting, samples):
    check(setting in PROFILES, 'unknown BE profile')
    check(remote('test -r /var/run/hostapd-phy0.conf && '
                 'grep -E "^(interface=|tx_queue_data2_)" /var/run/hostapd-phy0.conf').strip()
          == f'interface={AP}', 'requires stock CT AP queue settings')
    initial = radio()
    # A fixed lock prevents two tests from restoring each other's parameters.
    command = f"""set -e
umask 077
dir=/tmp/ct-ap-be-lab
mkdir "$dir"
cleanup() {{
    status=$?
    trap - EXIT HUP INT TERM
    if test -x "$dir/be"; then
        "$dir/be" 0 || status=1
    fi
    rm -f "$dir/be"
    rmdir "$dir"
    exit "$status"
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
head -c {len(binary)} > "$dir/be"
test "$(wc -c < "$dir/be")" -eq {len(binary)}
chmod 700 "$dir/be"
"$dir/be" {setting}
read -r -t 20 result && test "$result" = done || exit 1
"""
    with subprocess.Popen(ct_ssh(f'({command})'), stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            proc.stdin.write(binary)
            proc.stdin.flush()
            check(select.select([proc.stdout], [], [], 6)[0], 'AP helper timed out')
            check(proc.stdout.readline().decode().strip() == f'AP BE profile={setting} nl80211 result=0',
                  'AP setting failed')

            def sample(start, offset):
                before = time.monotonic()
                state = radio()
                after = time.monotonic()
                check(start + offset <= before <= after < start + offset + 1, 'late radio sample')
                state['seconds'] = round((before + after) / 2 - start, 3)
                samples.append(state)
                print(json.dumps(dict(setting=setting, sample={key: value for key, value in state.items()
                                                              if key != 'station'})), flush=True)
                check(all(state[k] == initial[k] for k in ('station', 'association', 'frequency')),
                      'radio changed during upload')
                check(proc.poll() is None, 'AP helper stopped early')

            yield sample
        finally:
            try:
                result, _ = proc.communicate(b'done\n', timeout=25)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            check(proc.returncode == 0 and result.strip() == b'AP BE profile=0 nl80211 result=0',
                  'verify AP BE restoration on CT')
            print('AP BE restored to TXOP 0 CWmin 15', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('helper', type=Path)
    parser.add_argument('port', type=int)
    parser.add_argument('settings', nargs='+', choices=PROFILES)
    parser.add_argument('--receive-kib', type=int, choices=(8, 10, 12))
    args = parser.parse_args()
    check(47600 <= args.port and args.port + len(args.settings) <= 47680, 'invalid CT port range')
    binary = args.helper.read_bytes()
    check(binary[:4] == b'\x7fELF' and 0 < len(binary) <= 256 * 1024, 'expected CT helper')
    for port, setting in enumerate(args.settings, args.port):
        samples = []
        print(json.dumps(dict(port=port, setting=setting, receive_kib=args.receive_kib)), flush=True)
        result = run('en0', port, experiment=ap_queue(binary, setting, samples),
                     receive_kib=args.receive_kib)
        check(len(samples) == 3, 'incomplete radio samples')
        print(json.dumps(dict(port=port, setting=setting, radio=window(samples), **result)), flush=True)


if __name__ == '__main__':
    main()
