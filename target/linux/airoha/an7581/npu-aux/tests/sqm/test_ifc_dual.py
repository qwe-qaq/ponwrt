#!/usr/bin/env python3
"""Exercise two concurrent CT IFC leases, exchanging high and low load."""
import argparse
from contextlib import ExitStack
import json
import re
import time

from test_ifc_auto import identity, pressure, traffic, validate_lease
from test_ifc_live import check, remote, status
from test_ifc_policy import GAME, LAN, WAN, bindings, http_pair, match, observe


def fresh_ports(records, count=2, *, exclude=()):
    busy = set(exclude)
    for line in records.splitlines():
        match = re.search(rf'\bsrc={re.escape(LAN)} dst={re.escape(WAN)} sport=(\d+) ', line)
        if match:
            busy.add(int(match[1]))
    free = [port for port in range(47863, 47900) if port not in busy]
    check(len(free) >= count, 'wait for previous UDP sessions to expire')
    return list(zip(free, range(47734, 47734 + count)))


def check_warmup(elapsed, ports, flows):
    if elapsed < 12:
        return
    servers = '|'.join(str(server) for _, server in ports[:len(flows)])
    evidence = remote(
        f"grep -E '10[.]10[.]20[.]2:({servers})( |->)' entries | sed 's/ eth=[^ ]*//g'; "
        f"grep -E ' udp .*src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 sport=[0-9]+ dport=({servers}) ' "
        "/proc/net/nf_conntrack || :; "
        "ip neigh show 10.10.20.2 | awk '{print $1, $NF}'; "
        "ip neigh show 10.10.10.10 | awk '{print $1, $NF}'")
    print(json.dumps(dict(phase='warmup-timeout', ports=ports[:len(flows)], elapsed=elapsed,
                          counts=[flow[1] for flow in flows], evidence=evidence.splitlines())), flush=True)
    raise RuntimeError('missing stable binding')


def read_pairs(line, pairs):
    check(len(pairs) == 2 and all(set(p) == {'up', 'down'} for p in pairs), 'incomplete pairs')
    check(len({int(b['slot'], 16) for p in pairs for b in p.values()}) == 4, 'shared FOE slot')
    slots = [int(pair[line['side']]['slot'], 16) for pair in pairs]
    check(len(set(slots)) == 2 and set(slots) == {line['slot'], line['slot2']}, 'slot mismatch')
    return [{k: line[k + ('' if slot == line['slot'] else '2')]
             for k in ('seq', 'ack', 'kbps', 'decision', 'qid', 'migrated')} for slot in slots]


def run(direction, *, policy=False, conflict=False, game=False):
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    check('groups' in base and base['ready'] and not int(cfg, 16) & 1 and
          not any(base[k] for k in ('active', 'arming', 'isolated')), base)
    limits = (20000, 300000) if direction == 'up' else (100000, 20000)
    if game:
        limits = (100000, 300000)
        held = False
    reverse = 'down' if direction == 'up' else 'up'
    ports = fresh_ports(remote("awk '$3 == \"udp\" && /src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 /' "
                               "/proc/net/nf_conntrack"), 3 if conflict else 2)
    generation = previous = None
    phase, stable, owned = 'warmup', 0, False
    with ExitStack() as stack, ExitStack() as games:
        if policy:
            from test_ifc_udp_policy import classify
            confirm = stack.enter_context(classify(ports[0][0], 3008, 3, server=ports[0][1]))

        def launch(i):
            prefix = bytes.fromhex('4100000023') if policy and i == 0 else b''
            return stack.enter_context(traffic(ports[i][0], prefix, server_port=ports[i][1]))

        start = time.monotonic()
        flows = [launch(0)]
        try:
            while time.monotonic() - start < 28:
                time.sleep(.12)
                raw = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                             "{ grep ' BND .*10[.]10[.]20[.]2:4773[456]' entries || :; }")
                flags, report, *lines = raw.splitlines()
                row = {k: int(v) for k, v in (item.split('=') for item in flags.split())}
                sqm = json.loads(report)['sqm']
                if generation is None:
                    generation = sqm['config_gen']
                pairs = [bindings(lines, p, f[2][0][1], s) if f[2] else {}
                         for (p, s), f in zip(ports, flows)]
                row.update(game_active=sqm['game_active'], game_flows=sqm['game_flows'], mode=sqm['mode_name'],
                           side=direction, phase=phase, pairs=pairs, seconds=round(time.monotonic()-start, 3),
                           ports=ports, peers=[f[2][:] for f in flows], tx=sqm['wan_tx_kbps'], rx=sqm['wan_rx_kbps'],
                           replies=[f[1][2] for f in flows], pressure=pressure(sqm, direction))
                print(json.dumps(row), flush=True)
                revoked = phase == 'conflict' and not row['active']
                check(row['ready'] and not row['isolated'] and row['failures'] == base['failures'] and
                      row['rejected'] == base['rejected'] + int(revoked) and not any(f[3] for f in flows),
                      'CT or echo failure')
                if game:
                    check(not row['pressure'] and not pressure(sqm, reverse), 'unexpected congestion')
                check(sqm['active'] and (phase in ('protect', 'hold') or not sqm['game_active']) and not sqm['auto_demote_en'] and
                      (sqm['ul_kbps'], sqm['dl_kbps']) == limits and
                      sqm['config_gen'] == sqm['active_gen'] == generation and not sqm['meter_pending'] and
                      not sqm['meter_prog_fail'] and not sqm['foe_rewrite_fail'], 'unexpected SQM profile')
                normal = all(len(pair) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                                    for b in pair.values()) for pair in pairs)
                if phase == 'conflict':
                    check(all((b['qid'], b['meter']) == (3, 127) for b in pairs[2].values()),
                          'third flow inherited demotion')
                    check(row['epoch'] == selected[0]['epoch'] and not row['arming'], 'lease changed')
                    if not revoked:
                        continue
                    owned = False
                    check(not any(row[k + suffix] for suffix in ('', '2') for k in
                                  ('decision', 'ack', 'kbps', 'slot')), 'stale lease state')
                if phase in ('warmup', 'restore', 'conflict'):
                    check(not row['active'] and not row['arming'], 'unexpected lease')
                    stable = stable + 1 if normal and previous == pairs else 0
                    previous = pairs
                    if stable < 3:
                        continue
                    if len(flows) == 1:
                        flows.append(launch(1))
                        previous, stable = None, 0
                        continue
                    if phase != 'warmup':
                        if revoked:
                            check(row['pressure'], 'lost pressure before conflict recovery')
                        for i, pair in enumerate(pairs[:2]):
                            check(identity(dict(rows=pair), reverse) == identity(before[i], reverse) and
                                  identity(dict(rows=pair), direction)[0] != identity(selected[i], direction)[0]
                                  and identity(dict(rows=pair), direction) != identity(before[i], direction),
                                  'unverified rebind')
                        break
                    if policy:
                        confirm()
                    before = [dict(rows=p) for p in pairs]
                    remote('echo %d >ifc_test' % (9 if direction == 'up' else 10))
                    owned = True
                    phase = 'migrate'
                    continue
                check(row['groups'] == 2 and (row['active'] or row['arming']) and row['automatic'] and
                      row['direction'] == int(direction == 'down') and not row['tcp'], 'lost dual lease')
                if phase == 'migrate':
                    if not row['samples'] or not normal:
                        continue
                    selected = [dict(rows=p, epoch=row['epoch']) for p in pairs]
                    phase = 'baseline'
                meters = read_pairs(row, pairs)
                queues = [validate_lease(dict(row, rows=p, migrated=meters[i]['migrated']),
                                         before[i], selected[i], direction)[0] for i, p in enumerate(pairs)]
                if policy:
                    check(queues[0] == meters[0]['qid'] == 3, 'explicit Q3 lost priority')
                if phase in ('first', 'protect', 'hold'):
                    check(queues[1] == 3, 'low-rate neighbour demoted')
                if not all(m['seq'] == m['ack'] and m['decision'] for m in meters):
                    continue
                slow = [m['decision'] == 1 and 0 < m['kbps'] <= 5000 for m in meters]
                if phase in ('baseline', 'release'):
                    if all(slow) and queues == [3, 3] and all(m['qid'] == 3 for m in meters) and not row['pressure']:
                        if phase == 'release':
                            remote('echo 0 >ifc_test')
                            owned = False
                            previous, stable, phase = None, 0, 'restore'
                        else:
                            flows[0][0].set()
                            phase = 'first'
                    continue
                if game:
                    check(slow[1], 'neighbour no longer low rate')
                    high = meters[0]['decision'] == 2 and meters[0]['kbps'] >= 10000
                    if phase == 'first':
                        check(queues == [3, 3], 'demoted without game or pressure')
                        if high:
                            cursor = observe()['cursor']
                            protected = games.enter_context(http_pair(GAME))
                            phase = 'protect'
                    elif phase == 'protect' and high and row['game_active'] and queues[0] == 1:
                        evidence = observe(protected)
                        check(evidence['mode_name'] == 'game' and evidence['game_flows'] == 2 and
                              match(evidence['flows'][0], cursor, 2050, 10, 7), 'missing game Q7')
                        games.close()
                        phase = 'hold'
                    elif phase == 'hold':
                        check(high, 'lost high rate during game hold')
                        if row['game_active'] and not row['game_flows'] and queues[0] == 1:
                            held = True
                        if not row['game_active'] and row['mode'] == 'idle' and queues[0] == 3:
                            check(held, 'missing game hold')
                            flows[0][0].clear()
                            phase = 'release'
                    continue
                i = int(phase == 'second')
                if phase == 'first':
                    check(queues[1] == 3 and slow[1], 'low-rate neighbour changed')
                expected = 3 if policy and not i else 1
                if (slow[1-i] and meters[i]['decision'] == 2 and meters[i]['kbps'] >= 10000 and
                        meters[i]['qid'] == queues[i] == expected and
                        meters[1-i]['qid'] == queues[1-i] == 3 and row['pressure']):
                    if conflict and i == 1:
                        flows.append(launch(2))
                        previous, stable, phase = None, 0, 'conflict'
                        continue
                    flows[i][0].clear()
                    if i == 0:
                        flows[1][0].set()
                    phase = 'second' if i == 0 else 'release'
            else:
                raise RuntimeError('dual timeout in ' + phase)
        finally:
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    if game:
        check(all(f[1][0] == f[1][1] == f[1][2] > 100 for f in flows), 'game test packet loss')
    print(json.dumps(dict(passed=True, direction=direction, game=game, policy=policy, conflict=conflict,
                          counts=[f[1] for f in flows], ifc=last)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--policy', action='store_true')
    mode.add_argument('--conflict', action='store_true')
    mode.add_argument('--game', action='store_true')
    run(**vars(parser.parse_args()))
