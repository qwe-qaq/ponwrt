#!/usr/bin/env python3
"""CT wired UDP rotation. Run with duration demotion off and a 20 Mbps test cap."""
import argparse
from contextlib import ExitStack
import json
import time

from test_ifc_auto import pressure, traffic
from test_ifc_dual import fresh_ports
from test_ifc_live import check, remote, status
from test_ifc_policy import GAME, bindings, http_pair, match, observe
from test_ifc_udp_policy import classify


def rotation_snapshot():
    for attempt in range(3):
        raw = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                     "{ grep ' BND .*10[.]10[.]20[.]2:477[345][0-9]' entries || test $? = 1; } && "
                     "cat ifc_status")
        flags, report, *lines, last = raw.splitlines()
        before, after = [dict((key, int(value)) for key, value in
                              (item.split('=') for item in text.split())) for text in (flags, last)]
        check(not after['isolated'] and before['failures'] == after['failures'] and
              before['rejected'] == after['rejected'], 'IFC error during rotation snapshot')
        if before['epoch'] == after['epoch']:
            return before, json.loads(report)['sqm'], lines
        print(json.dumps(dict(retry=attempt + 1, epoch_before=before['epoch'], epoch_after=after['epoch'])), flush=True)
    raise RuntimeError('IFC epoch changed during three consecutive rotation snapshots')


def run(direction, *, game=False, policy=False):
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    check(base['ready'] and not int(cfg, 16) & 1 and not any(
        base[k] for k in ('active', 'arming', 'isolated')), base)
    limits = (20000, 300000) if direction == 'up' else (100000, 20000)
    if game:
        limits = (100000, 300000)
        held = False
    reverse = 'down' if direction == 'up' else 'up'
    ports = fresh_ports(remote("awk '$3 == \"udp\" && /src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 /' "
                               "/proc/net/nf_conntrack"), 3)
    # Separate the policy cache from unclassified and game controls.
    if game or policy:
        first = (47740 if game else 47750) + (3 if direction == 'down' else 0)
        ports = [(p, first + i) for i, (p, _) in enumerate(ports)]
    phase, stable, owned = 'warmup', 0, False
    previous = generation = None
    measured = set()
    with ExitStack() as stack, ExitStack() as games:
        if policy:
            confirm = stack.enter_context(classify(ports[0][0], 3008, 3, server=ports[0][1]))
        flows = []
        start = time.monotonic()
        try:
            while time.monotonic() - start < 55:
                if not flows or phase == 'launch':
                    p, server = ports[len(flows)]
                    payload = bytes.fromhex('4100000023') if policy and not flows else b''
                    flows.append(stack.enter_context(traffic(p, payload, server_port=server)))
                    phase = 'warmup'
                    launched = time.monotonic()
                time.sleep(.14)
                row, sqm, lines = rotation_snapshot()
                if generation is None:
                    generation = sqm['config_gen']
                pairs = [bindings(lines, p, f[2][0][1], s) if f[2] else {}
                         for (p, s), f in zip(ports, flows)]
                row.update(phase=phase, pairs=pairs, seconds=round(time.monotonic()-start, 3),
                           ports=ports, tx=sqm['wan_tx_kbps'], rx=sqm['wan_rx_kbps'],
                           game_active=sqm['game_active'], game_flows=sqm['game_flows'],
                           pressure=pressure(sqm, direction))
                print(json.dumps(row), flush=True)
                check(row['ready'] and not row['isolated'] and row['failures'] == base['failures'] and
                      row['rejected'] == base['rejected'] and not any(f[3] for f in flows), 'CT or echo failure')
                check(sqm['active'] and (game or not sqm['game_active']) and not sqm['auto_demote_en'] and
                      (sqm['ul_kbps'], sqm['dl_kbps']) == limits and
                      sqm['config_gen'] == sqm['active_gen'] == generation and not sqm['meter_pending'] and
                      not sqm['meter_prog_fail'] and not sqm['foe_rewrite_fail'], 'unexpected SQM profile')
                if game:
                    check(not row['pressure'] and not pressure(sqm, reverse), 'unexpected congestion')
                normal = all(len(pair) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                                    for b in pair.values()) for pair in pairs)
                if phase == 'warmup':
                    check(time.monotonic() - launched < 10, 'missing stable hardware binding')
                    stable = stable + 1 if normal and previous == pairs else 0
                    previous = pairs
                    if stable < 3:
                        continue
                    if len(flows) < 3:
                        phase = 'launch'
                        continue
                    if policy:
                        confirm()
                    before = pairs
                    remote('echo %d >ifc_test' % (13 if direction == 'up' else 14))
                    owned = True
                    phase = 'idle'
                    continue
                check(row.get('scheduler') == (1 if direction == 'up' else 2), 'lost scheduler')
                if phase == 'idle':
                    check(row['arming'] and not row['active'] and normal, 'early activation')
                    flows[0][0].set()
                    phase = 'pre_game' if game else 'first'
                    idle_since = time.monotonic()
                    continue
                if phase == 'pre_game':
                    check(normal and row['arming'] and not row['active'], 'early game activation')
                    if row['tx'] >= 15000 and time.monotonic() - idle_since >= 2:
                        cursor = observe()['cursor']
                        protected = games.enter_context(http_pair(GAME))
                        phase = 'first'
                    continue
                if policy:
                    check(pairs[0] == before[0], 'explicit Q3 moved or demoted')
                    check(row['eligible'] <= 2, 'explicit policy counted')
                for i, pair in enumerate(pairs):
                    check(pair.get(reverse) == before[i][reverse], 'reverse binding changed')
                    if direction in pair:
                        b = pair[direction]
                        allowed = [(3, 127)]
                        if (i == 0 and not policy) or (i == 2 and phase != 'first' and not game):
                            allowed.append((1, 66 if direction == 'up' else 64))
                        check((b['qid'], b['meter']) in allowed, 'wrong queue or bucket')
                if phase == 'hold':
                    if row['game_active'] and not row['game_flows'] and pairs[0].get(direction, {}).get('qid') == 1:
                        held = True
                    if not row['game_active'] and normal and row['arming'] and not row['active']:
                        check(held and row['tx'] >= 15000 and sqm['mode_name'] == 'idle', 'missing game hold or recovery')
                        flows[0][0].clear()
                        phase = 'release'
                    continue
                if phase == 'release':
                    if normal and row['arming'] and not row['active'] and not row['pressure']:
                        check(not any(row.get(k, 0) for k in ('decision', 'decision2', 'kbps', 'kbps2', 'measured')),
                              'stale reading')
                        break
                    continue
                if not row['active'] or row['groups'] != 2 or not all(len(p) == 2 for p in pairs):
                    continue
                slots = [int(p[direction]['slot'], 16) for p in pairs]
                check(len(set(slots)) == 3, 'shared slot')
                high = 0 if phase == 'first' else 2
                bulk = False
                for suffix in ('', '2'):
                    slot = row['slot' + suffix]
                    if not row['decision' + suffix] or slot not in slots:
                        continue
                    i = slots.index(slot)
                    check(row['migrated' + suffix] and row['seq' + suffix] == row['ack' + suffix] and
                          slot != int(before[i][direction]['slot'], 16), 'invalid reading')
                    if row['decision' + suffix] == 1 and 0 < row['kbps' + suffix] < 5000:
                        measured.add(i)
                    if (i == high and row['decision' + suffix] == 2 and row['kbps' + suffix] >= 10000 and
                            row['qid' + suffix] == pairs[i][direction]['qid'] == 1):
                        measured.add(i)
                        bulk = True
                if policy:
                    check(slots[0] not in (row['slot'], row['slot2']), 'metered explicit Q3')
                    if row['pressure'] and row['eligible'] == 2 and row['measured'] == 2 and not row['waiting']:
                        if phase == 'first' and measured == {1, 2}:
                            flows[0][0].clear()
                            flows[2][0].set()
                            phase = 'second'
                        elif phase == 'second' and bulk:
                            flows[2][0].clear()
                            phase = 'release'
                    continue
                if not (bulk and (row['game_active'] if game else row['pressure']) and row['eligible'] == 3 and row['waiting'] == 1 and
                        row['rotations'] and len(measured) == 3):
                    continue
                if game:
                    evidence = observe(protected)
                    check(evidence['mode_name'] == 'game' and evidence['game_flows'] == 2 and
                          match(evidence['flows'][0], cursor, 2050, 10, 7), 'missing game Q7')
                    games.close()
                    phase = 'hold'
                elif phase == 'first':
                    flows[0][0].clear()
                    flows[2][0].set()
                    phase = 'second'
                elif pairs[0][direction]['qid'] == 3:
                    flows[2][0].clear()
                    phase = 'release'
            else:
                raise RuntimeError('timeout in ' + phase)
        finally:
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    if game:
        check(all(f[1][0] == f[1][1] == f[1][2] > 100 for f in flows), 'game test packet loss')
    print(json.dumps(dict(passed=True, direction=direction, game=game, policy=policy, counts=[f[1] for f in flows],
                          rotations=row['rotations'], maxwait=row['maxwait'], ifc=last)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--game', action='store_true')
    mode.add_argument('--policy', action='store_true')
    run(**vars(parser.parse_args()))
