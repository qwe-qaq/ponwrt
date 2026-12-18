#!/usr/bin/env python3
"""HG5585F-CT lab: sustained 20/20 pressure with automatic direction changes."""
import argparse
from contextlib import ExitStack
import json
import time

from test_ifc_auto import pressure, traffic
from test_ifc_dual import check_warmup, fresh_ports
from test_ifc_live import check, remote, status
from test_ifc_policy import bindings


def run(persistent=False):
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    check(base['ready'] and not int(cfg, 16) & 1 and not any(
        base[k] for k in ('active', 'arming', 'isolated')), base)
    control = 'ifc_auto' if persistent else 'ifc_test'
    if persistent:
        check(remote('cat ifc_auto').strip() == '0', 'persistent observer already enabled')
    ports = fresh_ports(remote("awk '$3 == \"udp\" && /src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 /' "
                               "/proc/net/nf_conntrack"), 3)
    ports = [(p, 47770 + i) for i, (p, _) in enumerate(ports)]
    gen = prev = None
    stable = 0
    history = []
    slices = []
    owned = False
    with ExitStack() as stack:
        start = time.monotonic()
        flows = []
        phase = 'launch'
        try:
            while time.monotonic() - start < (130 if persistent else 85):
                if phase == 'launch':
                    p, server = ports[len(flows)]
                    flows.append(stack.enter_context(traffic(p, server_port=server)))
                    phase, launched = 'warmup', time.monotonic()
                time.sleep(.17)
                raw = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                             "{ grep ' BND .*10[.]10[.]20[.]2:4777[012]' entries || :; }")
                flags, report, *lines = raw.splitlines()
                r = {k: int(v) for k, v in (item.split('=') for item in flags.split())}
                sqm = json.loads(report)['sqm']
                if gen is None:
                    gen = sqm['config_gen']
                pairs = [bindings(lines, p, f[2][0][1], s) if f[2] else {}
                         for (p, s), f in zip(ports, flows)]
                r.update(phase=phase, elapsed=round(time.monotonic() - start, 3), pairs=pairs,
                         tx=sqm['wan_tx_kbps'], rx=sqm['wan_rx_kbps'],
                         both=pressure(sqm, 'up') and pressure(sqm, 'down'))
                print(json.dumps(r), flush=True)
                check(sqm['active'] and not sqm['game_active'] and not sqm['auto_demote_en'] and
                      (sqm['ul_kbps'], sqm['dl_kbps']) == (20000, 20000) and
                      sqm['config_gen'] == sqm['active_gen'] == gen and not sqm['meter_pending'] and
                      not sqm['meter_prog_fail'] and not sqm['foe_rewrite_fail'], 'unexpected SQM profile')
                check(r['ready'] and not r['isolated'] and r['failures'] == base['failures'] and
                      r['rejected'] == base['rejected'] and not any(f[3] for f in flows), 'CT or echo failure')
                normal = all(len(pair) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                                    for b in pair.values()) for pair in pairs)
                if phase == 'warmup':
                    stable = stable + 1 if normal and prev == pairs else 0
                    prev = pairs
                    check_warmup(time.monotonic() - launched, ports, flows)
                    if stable < 3:
                        continue
                    if len(flows) < 3:
                        phase = 'launch'
                        continue
                    remote('echo 1 >ifc_auto' if persistent else 'echo 15 >ifc_test')
                    owned = True
                    phase = 'idle'
                    continue
                check(r.get('scheduler') == 3 and bool(r.get('persistent')) == persistent, 'lost scheduler')
                if phase == 'idle':
                    check(normal and r['arming'] and not r['active'], 'premature selection')
                    flows[0][0].set()
                    phase = 'pressure'
                    continue
                check(r['waiting'] + r['measured'] <= r['eligible'] <= 64 and not r['overflow'],
                      'inconsistent coverage')
                check(all(set(pair) == {'up', 'down'} for pair in pairs), 'missing binding')
                for p in pairs[1:]:
                    check(all((b['qid'], b['meter']) == (3, 127) for b in p.values()), 'neighbour demoted')
                check(sum(b['qid'] == 1 for b in pairs[0].values()) <= 1, 'simultaneous stale lease')
                if phase == 'release':
                    if (normal and not r['active'] and r['arming'] and max(r['tx'], r['rx']) < 15000 and
                            not any(r.get(k, 0) for k in ('decision', 'decision2', 'measured', 'eligible'))):
                        break
                    continue
                if not r['both']:
                    check(not slices, 'interrupted pressure')
                    continue
                side = 'down' if r['direction'] else 'up'
                if not slices or slices[-1][0] != side:
                    check(len(history) == len(slices), 'slice without confirmed Q1')
                    if slices:
                        check(13 <= r['elapsed'] - slices[-1][1] <= 17, 'uneven direction slices')
                    slices.append((side, r['elapsed']))
                check(r['elapsed'] - slices[-1][1] < 17, 'direction starved')
                if not r['active'] or r['groups'] != 2:
                    continue
                target = pairs[0][side]
                if (target['qid'], target['meter']) != (1, 64 if r['direction'] else 66):
                    continue
                suffix = '2' if int(target['slot'], 16) == r['slot2'] else ''
                if (r['slot'+suffix] == int(target['slot'], 16) and r['migrated'+suffix] and
                        r['seq'+suffix] == r['ack'+suffix] and r['decision'+suffix] == 2 and
                        r['kbps'+suffix] >= 10000 and r['qid'+suffix] == 1 and r['eligible'] >= 3):
                    rev = pairs[0]['up' if r['direction'] else 'down']
                    check((rev['qid'], rev['meter']) == (3, 127), 'reverse lease still active')
                    if not history or history[-1][0] != side:
                        history.append((side, r['elapsed'], r['kbps'+suffix]))
                    if len(history) == (6 if persistent else 3):
                        flows[0][0].clear()
                        phase = 'release'
            else:
                raise RuntimeError(('timeout', phase, history))
        finally:
            if owned:
                remote('echo 0 >' + control)
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
            if persistent:
                check(remote('cat ifc_auto').strip() == '0' and not any(last.get(key) for key in (
                    'persistent', 'scheduler', 'migrated', 'migrated2', 'ack', 'ack2', 'qid', 'qid2')),
                    'stale observer after stop')
    print(json.dumps(dict(passed=True, history=history, slices=slices, counts=[f[1] for f in flows], ifc=last)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--persistent', action='store_true', help='verify six direction slices in persistent mode')
    run(**vars(parser.parse_args()))
