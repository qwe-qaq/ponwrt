#!/usr/bin/env python3
"""Compare CT HTTP latency and simultaneous TCP throughput on the default age profile."""
import argparse
from contextlib import contextmanager, ExitStack
import ipaddress
import json
import math
import subprocess
import time

from test_ifc_live import check, remote, status
from test_ifc_policy import GAME, LAN, NAT, NORMAL, WAN, bindings, http_pair, observe
from test_ifc_tcp import Observer

CLIENTS = ('en6', 'en0')


def client_address(nic):
    check(nic in CLIENTS, 'unexpected CT interface')
    if nic == 'en6':
        return LAN
    addr = ipaddress.IPv4Address(subprocess.check_output(
        ['ipconfig', 'getifaddr', nic], text=True, timeout=3).strip())
    subnet = ipaddress.IPv4Network(LAN + '/24', strict=False)
    check(addr in subnet and addr not in (subnet.network_address, subnet.broadcast_address,
                                          subnet.network_address + 1, ipaddress.IPv4Address(LAN)),
          ('unexpected CT wireless address', str(addr)))
    return str(addr)


def latency(samples, start, end, *, diagnostic=False):
    values = sorted((b - a) * 1000 for a, b in samples if start <= a < end)
    if not diagnostic:
        check(len(values) >= 50, ('too few HTTP exchanges', len(values)))
    if not values:
        return dict(count=0)
    return dict(count=len(values), **{f'p{p}': round(values[math.ceil(len(values)*p/100)-1], 3)
                                     for p in (50, 95, 99, 100)})


@contextmanager
def iperf(*args):
    with subprocess.Popen(['iperf3', '-4', '-J', *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()


def result(proc):
    text, err = proc.communicate(timeout=10)
    check(proc.returncode == 0, (text[-300:], err))
    return json.loads(text)


def profile():
    state = status()
    check(state['ready'] and not any(state[k] for k in ('active', 'arming', 'isolated', 'failures')), state)
    s = json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm']
    check((s['ul_kbps'], s['dl_kbps'], s['auto_demote_en'], s['auto_demote_sec'], s['mode_name'])
          == (100000, 300000, True, 2, 'idle'), 'requires idle default CT profile')
    return state['epoch'], s['active_gen']


def policy(state, base, game, wifi):
    check(all(base[k] == state[k] for k in ('active_gen', 'oaf_gen')), 'policy changed')
    flow, = state['flows']
    app = (2050, 10) if game else (2068, 1)
    rows = flow['rows']
    q = 7 if game else 3
    return (flow['replies'] >= 50 and any(seq > base['cursor'] and (a, c) == app
            for seq, a, c in flow['matches']) and state['game_flows'] == 2 * game and
            bool(state['game_active']) == game and set(rows) == {'up', 'down'} and
            rows['up']['pse'] == 1 and rows['down']['pse'] == (3 if wifi else 9) and
            (rows['up']['qid'], rows['up']['meter'], rows['up']['channel']) == (q, 127, 2) and
            (rows['down']['qid'], rows['down']['meter']) == ((0, 127 if game else 70) if wifi else (q, 127)))


def streams(lines, report, server, lan, port, wifi, count, *, software_reply=False, download_only=False,
            down_meter=64):
    local = report['start']['connected']
    public = server['start']['connected']
    check(not (software_reply and download_only), 'conflicting offload directions')
    directions = ('up', 'down')
    if software_reply:
        directions = ('up',)
    elif download_only:
        directions = ('down',)
    check(len(local) == len(public) == count and len(lines) == len(directions) * count,
          ('incomplete TCP pairs', len(lines), count, directions))
    ports = {s['remote_port'] for s in public if s['remote_host'] == NAT and s['local_host'] == WAN}
    pairs = {}
    for stream in local:
        check(stream['local_host'] == lan and stream['remote_host'] == WAN, stream)
        src = stream['local_port']
        if download_only:
            prefix = f'orig={WAN}:{port}->{NAT}:'
            suffix = f' new={WAN}:{port}->{lan}:{src} '
            matches = [line.split(prefix, 1)[1].split()[0] for line in lines
                       if prefix in line and suffix in line]
        else:
            prefix = f'orig={lan}:{src}->{WAN}:{port} new={NAT}:'
            matches = [line.split(prefix, 1)[1].split('->', 1)[0] for line in lines if prefix in line]
        check(len(matches) == 1 and matches[0].isdigit(), ('invalid NAT mapping', src, matches))
        translated = int(matches[0])
        check(translated in ports, 'missing WAN peer')
        ports.remove(translated)
        rows = bindings(lines, src, translated, port, lan)
        check(set(rows) == set(directions), ('unexpected binding directions', rows))
        for side in directions:
            row = rows[side]
            expected = (1, 1, 127) if side == 'up' else (3, 0, down_meter) if wifi else (9, 1, 127)
            check((row['pse'], row['qid'], row['meter']) == expected, (side, row))
        pairs[src] = rows
    return pairs


def recovery(observer, end, hold_ms):
    while time.monotonic() - end < 4 + hold_ms / 1000:
        _, report, *_ = observer.read()
        elapsed = time.monotonic() - end
        state = json.loads(report)['sqm']
        print(json.dumps(dict(seconds=round(elapsed, 4), mode=state['mode_name'],
                              game_flows=state['game_flows'], last=state['game_last_ms'])), flush=True)
        if state['mode_name'] == 'idle' and not state['game_active'] and not state['game_flows']:
            return elapsed
        time.sleep(.05)
    raise RuntimeError('CT did not recover')


def run(nic, direction, port, game, count):
    with ExitStack() as stack:
        measure(Observer(stack, port), nic, direction, port, game, count)


def measure(observer, nic, direction, port, game, count):
    before = profile()
    lan, wifi = client_address(nic), nic == 'en0'
    base = observe()
    samples = []
    with http_pair(GAME if game else NORMAL, nic, lan, samples) as flow:
        for _ in range(10):
            time.sleep(.35)
            ready = observe(flow)
            if policy(ready, base, game, wifi):
                break
        else:
            raise RuntimeError('missing policy or binding')
        idle = time.monotonic()
        time.sleep(1.5)
        opts = ['-p', str(port)]
        with iperf('-s', '-1', '-B', WAN+'%en4', *opts) as server:
            time.sleep(.3)
            if direction == 'down':
                opts.append('-R')
            with iperf('-c', WAN, '-B', lan+'%'+nic, '-t', '7', '-P', str(count),
                       '--connect-timeout', '2500', *opts) as client:
                start = time.monotonic()
                snapshots = []
                for offset in (3.5, 5.5):
                    time.sleep(max(0, start + offset - time.monotonic()))
                    state = observe(flow)
                    check(policy(state, base, game, wifi) and state['flows'][0]['rows'] == ready['flows'][0]['rows'],
                          'HTTP policy or identity changed')
                    check(state['mode_name'] == ('game' if game else 'congestion'), state['mode_name'])
                    lines = remote(f"grep ' BND .*10[.]10[.]20[.]2:{port}' entries").splitlines()
                    check(client.poll() is None, 'load ended too early')
                    snapshots.append(lines)
                report = result(client)
            back = result(server)
    check(len(samples) == flow['replies'] and samples[-1][1] >= start + 6.5, 'HTTP probe stopped early')
    recovery_s = recovery(observer, samples[-1][1], base['game_hold_ms'])
    after = observe()
    check(after['mode_name'] == 'idle' and profile() == before and after['oaf_gen'] == base['oaf_gen'],
          'CT did not recover')
    first, second = [streams(lines, report, back, lan, port, wifi, count) for lines in snapshots]
    check(first == second, 'bulk bindings changed')
    mbps = report['end']['sum_received']['bits_per_second'] / 1e6
    enough = mbps >= .5 * (100 if direction == 'up' else 300)
    windows = {key: latency(samples, a, b, diagnostic=True) for key, a, b in (
        ('unloaded_ms', idle, start), ('startup_ms', start, start+3), ('loaded_ms', start+3, start+6.5))}
    short = {name: data['count'] for name, data in windows.items() if data['count'] < 50}
    print(json.dumps(dict(passed=enough and recovery_s <= 3.5 and not short, nic=nic, lan=lan, direction=direction,
                          game=game, port=port, streams=count,
                          mbps=round(mbps, 3),
                          **windows,
                          demotions=after['auto_demoted'] - base['auto_demoted'], recovery_s=round(recovery_s, 4),
                          bulk=first, http=ready['flows'][0]['rows'])), flush=True)
    check(enough, ('insufficient offered load', mbps))
    check(recovery_s <= 3.5, ('slow SQM recovery', recovery_s))
    check(not short, ('too few HTTP exchanges', short))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('direction', choices=('up', 'down'))
    parser.add_argument('port', type=int, choices=range(5600, 5800), metavar='5600..5799')
    parser.add_argument('--game', action='store_true')
    parser.add_argument('--streams', type=int, choices=(2, 4), default=2)
    args = parser.parse_args()
    run(args.nic, args.direction, args.port, args.game, args.streams)
