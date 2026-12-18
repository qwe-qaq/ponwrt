#!/usr/bin/env python3
"""Drop one measured CT probe and refill its row without moving the bulk peer."""
import argparse
from contextlib import ExitStack
import json
import time

from test_ifc_auto import pressure, traffic
from test_ifc_dual import fresh_ports
from test_ifc_live import check, remote, status
from test_ifc_policy import bindings


def reading(row, suffix, entry, decision):
    seq = row['seq' + suffix]
    return (row['slot' + suffix] == int(entry['slot'], 16) and row['migrated' + suffix] and
            seq and seq % 2 == 0 and seq == row['ack' + suffix] and
            row['decision' + suffix] == decision and row['qid' + suffix] == entry['qid'] and
            (row['kbps' + suffix] >= 10000 if decision == 2 else 0 < row['kbps' + suffix] < 5000))


def run(direction):
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    check(base['ready'] and not int(cfg, 16) & 1 and not any(
        base[k] for k in ('active', 'arming', 'isolated')), base)
    d = int(direction == 'down')
    reverse = 'up' if d else 'down'
    limits = (100000, 20000) if d else (20000, 300000)
    ports = fresh_ports(remote("awk '$3 == \"udp\" && /src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 /' "
                               "/proc/net/nf_conntrack"), 3)
    ports = [(p, 47780 + i + 3 * d) for i, (p, _) in enumerate(ports)]
    owned = False
    generation = prev = None
    stable = 0
    phase = 'launch'
    flows = []
    with ExitStack() as stack, ExitStack() as probe:
        start = time.monotonic()
        try:
            while time.monotonic() - start < 70:
                if phase in ('launch', 'replace'):
                    p, server = ports[len(flows)]
                    ctx = probe if len(flows) == 1 else stack
                    flows.append(ctx.enter_context(traffic(p, server_port=server)))
                    phase = 'refill' if phase == 'replace' else 'warmup'
                    launched = time.monotonic()
                time.sleep(.15)
                raw = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                             "{ grep ' BND .*10[.]10[.]20[.]2:4778[0-5]' entries || :; }")
                flags, report, *lines = raw.splitlines()
                r = {k: int(v) for k, v in (item.split('=') for item in flags.split())}
                sqm = json.loads(report)['sqm']
                if generation is None:
                    generation = sqm['config_gen']
                pairs = [bindings(lines, p, f[2][0][1], server) if f[2] else {}
                         for (p, server), f in zip(ports, flows)]
                r.update(phase=phase, elapsed=round(time.monotonic() - start, 3), pairs=pairs,
                         ports=ports, tx=sqm['wan_tx_kbps'], rx=sqm['wan_rx_kbps'])
                print(json.dumps(r), flush=True)
                check(sqm['active'] and not sqm['game_active'] and not sqm['auto_demote_en'] and
                      (sqm['ul_kbps'], sqm['dl_kbps']) == limits and not sqm['meter_pending'] and
                      sqm['config_gen'] == sqm['active_gen'] == generation and not sqm['meter_prog_fail'] and
                      not sqm['foe_rewrite_fail'], 'unexpected profile')
                check(r['ready'] and not r['isolated'] and r['failures'] == base['failures'] and
                      r['rejected'] == base['rejected'] and not any(f[3] for f in flows), 'CT or echo failure')
                normal = all(len(pair) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                                    for b in pair.values()) for pair in (pairs[0], pairs[-1]))
                if phase == 'warmup':
                    stable = stable + 1 if normal and pairs == prev else 0
                    prev = pairs
                    check(time.monotonic() - launched < 12, 'incomplete binding')
                    if stable < 3:
                        continue
                    if len(flows) == 1:
                        phase = 'launch'
                        continue
                    remote('echo %d >ifc_test' % (13 + d))
                    owned = True
                    flows[0][0].set()
                    phase = 'measure'
                    continue
                check(r.get('scheduler') == 1 + d and r['direction'] == d and not r['overflow'] and
                      r['waiting'] + r['measured'] <= r['eligible'], 'lost scheduler or invalid coverage')
                check(pairs[0].get(reverse) == prev[0][reverse], 'reverse binding changed')
                check(all((b['qid'], b['meter']) == (3, 127) for pair in pairs[1:] for b in pair.values()),
                      'low rate flow changed queue')
                if phase == 'release':
                    if normal and not r['active'] and r['arming'] and not r['eligible'] and not pressure(sqm, direction):
                        break
                    continue
                if phase == 'measure':
                    if not r['active'] or r['groups'] != 2 or not all(direction in pair for pair in pairs):
                        continue
                    target = pairs[0][direction]
                    high = '' if int(target['slot'], 16) == r['slot'] else '2'
                    low = '' if high else '2'
                    if not (r['eligible'] == r['measured'] == 2 and pressure(sqm, direction) and
                            (target['qid'], target['meter']) == (1, 64 if d else 66) and
                            reading(r, high, target, 2) and reading(r, low, pairs[1][direction], 1)):
                        continue
                    samples = 'peersamples' if high else 'samples'
                    epoch, initial = r['epoch'], r[samples]
                    pinned = pairs[0]
                    probe.close()
                    stopped = r['elapsed']
                    phase = 'vacate'
                    continue
                check(pressure(sqm, direction) and r['active'] and r['groups'] == 2 and pairs[0] == pinned and
                      r[samples] >= initial and int(pinned[direction]['slot'], 16) == r['slot' + high] and
                      r['migrated' + high], 'interrupted bulk lease')
                if phase == 'vacate':
                    check(r['elapsed'] - stopped < 10, 'stale probe retained')
                    if r['slot' + low] != 0xffffffff:
                        continue
                    check(r['epoch'] == epoch and not r['migrated' + low] and not r['decision' + low] and
                          not r['peersamples' if low else 'samples'] and not r['kbps' + low], 'stale reading')
                    if r['eligible'] == r['measured'] == 1 and reading(r, high, pinned[direction], 2):
                        vacant = r['elapsed']
                        phase = 'replace'
                elif phase == 'refill':
                    check(time.monotonic() - launched < 15, 'refill timeout')
                    if (r['eligible'] == r['measured'] == 2 and len(pairs[2]) == 2 and
                            reading(r, high, pinned[direction], 2) and reading(r, low, pairs[2][direction], 1)):
                        check(r['epoch'] == epoch + 1 and r[samples] > initial, 'unexpected reassignment')
                        refilled = r['elapsed']
                        flows[0][0].clear()
                        phase = 'release'
            else:
                raise RuntimeError('timeout in ' + phase)
        finally:
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    print(json.dumps(dict(passed=True, direction=direction, vacant_group=2 if low else 1,
                          stopped=stopped, vacant=vacant, refilled=refilled, ifc=last)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    run(**vars(parser.parse_args()))
