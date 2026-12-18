#!/usr/bin/env python3
"""Compare CT WAN shaping, SYN controls and WAN receiver buffers during wireless uploads."""
import argparse
from contextlib import contextmanager
from ipaddress import IPv4Address
import json
import re
import subprocess
import time

from test_ifc_live import check, ct_ssh, remote
from test_sqm_ap_be import AP, read_radio, window
from test_sqm_load import WAN, client_address
from test_sqm_oneway import complete, run

WEIGHTS = '1 4 10 16 24 32 0 0'
DEFAULT = (100, 256)


def status(rate, bucket):
    return f'chan qdma=0 ch=2 rate_kbps={rate * 1000} bucket_kib={bucket} mode=3'


def command(rate, bucket):
    check(type(rate) is int and 40 <= rate <= 100 and bucket in (8, 16, 32, 64, 128, 256),
          'invalid CT uplink parameters')
    return f"""set -e
test "$(cat /tmp/sysinfo/board_name)" = fiberhome,hg5585f-ct
grep -qx '{status(*DEFAULT)}' sqm_qos
grep -qx 'weights qdma=0 ch=2 {WEIGHTS}' sqm_qos
mkdir /tmp/ct-wifi-rate
cleanup() {{
    result=$?
    trap - EXIT HUP INT TERM
    echo 'chan 0 2 100000 256 3 {WEIGHTS}' > sqm_qos || result=1
    grep -qx '{status(*DEFAULT)}' sqm_qos || result=1
    rmdir /tmp/ct-wifi-rate
    exit "$result"
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
echo 'chan 0 2 {rate * 1000} {bucket} 3 {WEIGHTS}' > sqm_qos
grep -qx '{status(rate, bucket)}' sqm_qos
echo ready
read -r -t 25 result && test "$result" = done || exit 1
"""


def radio(mac):
    return read_radio(remote(f'iw dev {AP} info && iw dev {AP} station get {mac} && iw dev {AP} survey dump'))


@contextmanager
def shape(rate, bucket, samples, count, *, no_scale_port=None, keep_first=False):
    mac = subprocess.check_output(['ifconfig', 'en0'], text=True).split('ether ')[1].split()[0]
    check(re.fullmatch('(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac), 'invalid en0 MAC')
    initial = radio(mac)

    def sample(start, offset):
        before = time.monotonic()
        data = radio(mac)
        after = time.monotonic()
        check(start + offset <= before <= after < start + offset + 1, 'late radio sample')
        data['seconds'] = round((before + after) / 2 - start, 3)
        check(data['association'] == initial['association'], 'reassociation')
        check(remote("grep '^chan qdma=0 ch=2 ' sqm_qos").strip() == status(rate, bucket),
              'uplink rate changed')
        samples.append(data)

    if (rate, bucket) == DEFAULT and no_scale_port is None:
        yield sample
        return
    if no_scale_port is not None:
        check((rate, bucket) == DEFAULT, 'keep default channel during SYN control')
        setup = syn_control(client_address('en0'), no_scale_port, keep_first=keep_first)
    else:
        setup = command(rate, bucket)
    with subprocess.Popen(ct_ssh(setup), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as proc:
        try:
            check(proc.stdout.readline().strip() == 'ready', 'CT shape failed')
            yield sample
        finally:
            reply, _ = proc.communicate('done\n', timeout=22)
            check(proc.returncode == 0, 'check CT uplink restoration')
            check(remote("grep '^chan qdma=0 ch=2 ' sqm_qos").strip() == status(*DEFAULT),
                  'CT channel not restored')
        if no_scale_port is not None:
            matches = re.findall(r'counter packets (\d+)', reply)
            check(len(matches) == 1 and int(matches[0]) >= count - int(keep_first), 'SYN rule missed test streams')


def syn_control(lan, port, *, keep_first=False):
    check(type(port) is int and 5600 <= port < 5680, 'invalid test stream')
    addr = IPv4Address(lan)
    check(str(addr).startswith('10.10.10.'), 'unexpected station subnet')
    scope = (f'add rule ip ct_wifi_syn test iifname "br-lan" oifname "lan4" ip saddr {addr} '
             f'ip daddr {WAN} tcp dport {port} tcp flags & (syn|ack) == syn tcp option window exists')
    rules = f'{scope} counter reset tcp option window'
    if keep_first:
        # One source and one destination per table. Preserve SYN retransmissions
        # of the first tuple throughout the entire lifetime of the experiment.
        rules = f"""add set ip ct_wifi_syn first {{ type inet_service; flags dynamic; size 1; }}
add set ip ct_wifi_syn seen {{ type ipv4_addr; flags dynamic; size 1; }}
{scope} tcp sport @first return
{scope} ip saddr @seen counter reset tcp option window return
{scope} add @first {{ tcp sport }} add @seen {{ ip saddr }}"""
    return f"""set -e
nft -f - <<'EOF'
create table ip ct_wifi_syn
add chain ip ct_wifi_syn test {{ type filter hook forward priority -10; }}
{rules}
EOF
cleanup() {{
    result=$?
    trap - EXIT HUP INT TERM
    nft delete table ip ct_wifi_syn || exit 1
    if nft list table ip ct_wifi_syn >/dev/null 2>&1; then exit 1; fi
    exit "$result"
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
echo ready
read -r -t 25 result && test "$result" = done || exit 1
nft list chain ip ct_wifi_syn test
"""


def unscaled(groups, count, *, keep_first=False, step=False):
    skip = int(keep_first)
    return len(groups) == (6 if step else 3) and all(
        len(group['send_window']) == count and len(group['scales']) == count and
        (not keep_first or 0 < group['scales'][0][0] == group['scales'][0][1] <= 14) and
        group['scales'][skip:] == [[0, 0]] * (count - skip) and
        all(0 <= v <= 65535 for v in group['send_window'][skip:]) for group in groups)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int)
    parser.add_argument('--streams', type=int, default=4, choices=(1, 2, 4, 8))
    parser.add_argument('--flight', action='store_true', help='sample Darwin sender TCP_INFO at 10 Hz')
    parser.add_argument('--step', action='store_true', help='1/N/1 active uploads, rx-KiB shared by active streams')
    parser.add_argument('settings', nargs='+', help='uplink Mbps/bucket KiB, stock, no-scale, keep-first or rx-KiB')
    args = parser.parse_args()
    if args.step and (args.streams == 1 or 'keep-first' in args.settings):
        parser.error('--step needs multiple streams and a uniform SYN policy')
    check(47600 <= args.port and args.port + len(args.settings) <= 47680, 'invalid CT ports')
    failures = []
    for port, setting in enumerate(args.settings, args.port):
        keep = setting == 'keep-first'
        syn = keep or setting == 'no-scale'
        kib = int(setting[3:]) if setting.startswith('rx-') else None
        check(kib is None or 2 <= kib <= 256, 'invalid WAN receive buffer')
        rate, bucket = DEFAULT if syn or kib or setting == 'stock' else map(int, setting.split('/'))
        samples = []
        print(json.dumps(dict(port=port, setting=setting)), flush=True)
        experiment = shape(rate, bucket, samples, args.streams,
                           no_scale_port=port - 42000 if syn else None, keep_first=keep)
        result = run('en0', port, experiment=experiment, batch=True, count=args.streams,
                     receive_kib=kib, trace=args.flight, step=args.step)
        if syn:
            check(unscaled(result['tcp'], args.streams, keep_first=keep, step=args.step), 'unexpected window scaling')
        check(len(samples) == (6 if args.step else 3), 'missing radio samples')
        if args.step:
            for i, phase in enumerate(result['phases']):
                phase['radio'] = window(samples[2*i:2*i+2])
        print(json.dumps(dict(port=port, setting=setting, radio=window(samples), **result)), flush=True)
        if not complete(result):
            failures.append(port)
    check(not failures, ('incomplete or duplicate probe delivery', failures))


if __name__ == '__main__':
    main()
