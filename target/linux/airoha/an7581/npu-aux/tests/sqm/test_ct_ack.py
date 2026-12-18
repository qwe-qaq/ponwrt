#!/usr/bin/env python3
"""Opt-in CT r44 Wi-Fi ACK experiment with the stock module restored on exit."""
import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import subprocess

from test_ifc_live import check, ct_ssh, remote
from test_sqm_load import client_address, profile
from test_sqm_oneway import complete, run
from test_sqm_wifi_rate import DEFAULT, shape, window

DIR = '/tmp/ct-ack-lab'
PARAMS = '/sys/module/nft_flow_offload/parameters'


@contextmanager
def module(binary, flow_module=None):
    check(client_address('en0') == '10.10.10.20', 'expected CT lab station')
    before = profile()
    data = binary.read_bytes()
    check(0 < len(data) < 131072 and b'ct_down_updates' in data, 'expected CT trial module')
    digest = hashlib.sha256(data).hexdigest()
    flow = flow_module.read_bytes() if flow_module else None
    if flow_module:
        check(0 < len(flow) < 131072 and b'flow_offload_lookup' in flow, 'expected flow module')
    flow_digest = hashlib.sha256(flow).hexdigest() if flow else ''
    swap = (Path(__file__).resolve().parents[2] / 'experiments/ack/swap.sh').read_text()
    remote(f'umask 077 && mkdir {DIR}')
    try:
        subprocess.run(ct_ssh(f'cat > {DIR}/nft_flow_offload.ko'), input=data, check=True, timeout=8)
        if flow:
            subprocess.run(ct_ssh(f'cat > {DIR}/nf_flow_table.ko'), input=flow, check=True, timeout=8)
        with subprocess.Popen(ct_ssh(f'digest={digest}\nflow_digest={flow_digest}\n' + swap), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                line = proc.stdout.readline()
                check(line.strip() == 'ready', ('module start failed', line))
                print(json.dumps(dict(module=digest, flow_module=flow_digest)), flush=True)
                yield
            finally:
                out, _ = proc.communicate('done\n', timeout=15)
                check(proc.returncode == 0 and out.strip() == 'restored', ('check offload restoration', out))
                print(json.dumps(dict(restored=True)), flush=True)
    finally:
        remote(f"ucode -lfs -e 'fs.unlink(\"{DIR}/nft_flow_offload.ko\"); "
               f"fs.unlink(\"{DIR}/nf_flow_table.ko\")' && rmdir {DIR}")
    check(profile() == before, 'CT profile changed')


def counters():
    fields = ('port', 'kib', 'count', 'seen', 'updates', 'peak', 'active', 'skip',
              'promoted', 'resumed', 'busy', 'missed', 'again', 'down_kib', 'down_updates', 'down_seen',
              'up_air', 'down_air', 'up_rate', 'down_rate', 'duplex', 'rtt', 'samples')
    paths = ' '.join(f'{PARAMS}/ct_{key}' for key in fields)
    *values, cpu = remote(f'cat {paths} && head -1 /proc/stat').splitlines()
    check(len(values) == len(fields) and cpu.startswith('cpu '), 'missing CT stats')
    return dict(zip(fields, map(int, values)), cpu=list(map(int, cpu.split()[1:9])))


@contextmanager
def control(port, kib, count, samples, stats, down=0):
    check(5600 <= port < 5680 and (kib in (-1, 0) or 64 <= kib <= 512), 'CT ACK parameters')
    check(not down or (16 <= down <= 256 and kib > 0), 'CT download window')
    with shape(*DEFAULT, samples, count) as radio:
        def observe(start, offset):
            radio(start, offset)
            state = counters()
            if kib < 0:
                check(state['port'] == 0, 'unexpected active ACK control')
                state = dict(port=0, cpu=state['cpu'])
            stats.append(state)

        try:
            if kib >= 0:
                remote(f'echo {kib} > {PARAMS}/ct_kib && echo {down} > {PARAMS}/ct_down_kib && '
                       f'echo {port} > {PARAMS}/ct_port')
            yield observe
        finally:
            remote(f'echo 0 > {PARAMS}/ct_port')
            print(json.dumps(dict(ack_stats=stats)), flush=True)


def adaptive_checks(result, stats, count):
    check(all(row['samples'] == count and row['up_rate'] and row['up_air'] for row in stats),
          'missing handshake or delivery samples')
    check(all(row['down_rate'] and row['down_air'] for row in stats[2:4]),
          'missing mixed delivery samples')
    check(all(probe['path_ms'].get('p95', 10) < 10 for phase in result['phases']
              for probe in phase['probes'].values()), 'phase p95 reached 10 ms')
    check(not result['queues'][7]['drop'], 'Q7 drop')


def run_case(port, kib, count, step, reverse=None, download_kib=None, down=0, resume=False,
             downloads=1):
    samples, stats = [], []
    print(json.dumps(dict(port=port, budget=kib)), flush=True)
    trial = control(port - 42000, kib, count, samples, stats, down)
    result = run('en0', port, experiment=trial, count=count, step=step, trace=True,
                 software_reply=kib >= 0, batch=True, reverse=reverse, download_kib=download_kib,
                 reply_only=bool(down), resume=resume, downloads=downloads)
    delta = [b - a for a, b in zip(stats[0]['cpu'], stats[-1]['cpu'])]
    cpu = round(100 * (1 - (delta[3] + delta[4]) / sum(delta)), 2)
    print(json.dumps(dict(port=port, budget=kib, radio=window(samples), cpu_percent=cpu,
                          ack=stats, **result)), flush=True)
    if kib >= 0:
        check(all(s['port'] == port - 42000 and s['kib'] == kib and s['count'] == count
                  for s in stats), 'incomplete flow enrollment')
        check(all(b['seen'] > a['seen'] for a, b in zip(stats, stats[1:])), 'no ACK progress')
        check(all(s['promoted'] == (downloads if reverse is not None and i >= 2 else 0) and
                  s['resumed'] == (downloads if resume and i >= 4 else 0) and not s['missed']
                  for i, s in enumerate(stats)), 'unexpected reply path')
        if down:
            adaptive_checks(result, stats, count)
            check(all(s['down_kib'] == down for s in stats) and
                  stats[3]['down_updates'] > stats[2]['down_updates'] > 0, 'no download control')
            check(len(result['downloads']) == downloads and
                  all(0 < w <= (down * 1024 + (1048576 if stats[index]['rtt'] else 0)) // downloads
                      for row in result['downloads'] for index, w in enumerate(row['window'][2:4], 2)),
                  'download window share')
            if resume:
                check(all(0 < w <= (kib * 1024 + (1048576 if stats[index]['rtt'] else 0)) // count
                          for index, sample in enumerate(result['tcp'][4:], 4)
                          for w in sample['send_window'][-downloads:]), 'resumed upload window')
                check(stats[5]['down_seen'] == stats[4]['down_seen'], 'stale download path')
        check(all(s['scales'] == [[6, 6]] * count for s in result['tcp']), 'expected lab scale 6')
        if not kib:
            check(all(not s['updates'] for s in stats), 'window changed in observe mode')
        else:
            check(stats[-1]['updates'] and stats[-1]['peak'] == count, 'no ACK control')
            if reverse is not None:
                expected = [count, count - downloads, count if resume else count - downloads]
                check([s['active'] for s in stats] == [v for v in expected for _ in range(2)],
                      'mixed activity')
            elif step:
                check([s['active'] for s in stats] == [1, 1, count, count, 1, 1], 'unexpected activity')
    return complete(result) and result['queues'][7]['drop'] == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('module', type=Path)
    parser.add_argument('--flow-module', type=Path)
    parser.add_argument('--down', type=int, choices=(16, 24, 32, 40, 48, 64, 80, 96, 128), default=0)
    parser.add_argument('--port', type=int, default=47600)
    parser.add_argument('--streams', type=int, choices=(1, 2, 4, 8), default=4)
    parser.add_argument('--step', action='store_true')
    parser.add_argument('--resume', action='store_true', help='resume upload on the same socket at 10 s')
    parser.add_argument('--downloads', type=int, default=1, help='number of final streams to reverse')
    parser.add_argument('--reverse', type=int, choices=(0, 10, 20, 40),
                        help='switch streams to download in phase two (Mbps per stream, 0 unlimited)')
    parser.add_argument('--download-kib', type=int, choices=(8, 16, 32, 48, 64, 96, 128, 256),
                        help='request Wi-Fi receive buffer for the reversing socket')
    parser.add_argument('budgets', nargs='*', type=int, help='-1 stock paths, 0 software reply, or KiB')
    args = parser.parse_args()
    check(not args.resume or args.down, 'resume requires --down')
    check(args.downloads == 1 or (args.reverse is not None and 1 < args.downloads < args.streams),
          'keep at least one upload throughout mixed load')
    check(not args.down or (args.reverse is not None and not args.download_kib and args.flow_module
                            and all(k > 0 for k in args.budgets)), 'CT download control requires flow module')
    check(not args.download_kib or args.reverse is not None, 'download buffer requires --reverse')
    if args.reverse is not None:
        args.step = True
    check(47600 <= args.port and args.port + len(args.budgets) <= 47680, 'invalid port range')
    check(len(args.budgets) <= 5, 'too many trials for restore timer')
    check(not args.step or args.streams > 1, 'step requires multiple streams')
    check(all(kib in (-1, 0) or 64 <= kib <= 512 for kib in args.budgets), 'invalid budget')
    failed = []
    with module(args.module, args.flow_module):
        check(remote(f'cat {PARAMS}/ct_port').strip() == '0', 'unexpected live port')
        for port, kib in enumerate(args.budgets, args.port):
            if not run_case(port, kib, args.streams, args.step, args.reverse, args.download_kib,
                            args.down, args.resume, args.downloads):
                failed.append(port)
    check(not failed, ('incomplete or duplicate probe delivery or Q7 drop', failed))


if __name__ == '__main__':
    main()
