#!/usr/bin/env python3
"""Exercise CT single-group revocation with two live wired UDP NAT pairs."""
import argparse
from contextlib import ExitStack
import json
import time

from test_ifc_auto import high, identity, pressure, traffic, validate_lease
from test_ifc_live import check, remote, status
from test_ifc_policy import bindings


def run(direction):
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    check(base['ready'] and not int(cfg, 16) & 1 and not any(base[k] for k in
          ('active', 'arming', 'isolated')), base)
    command = 'echo %d >ifc_test' % (3 if direction == 'up' else 4)
    reverse = 'down' if direction == 'up' else 'up'
    limits = (20000, 300000) if direction == 'up' else (100000, 20000)
    phase = 'warmup'
    stable = 0
    previous = None
    generation = None
    owned = False
    with ExitStack() as stack:
        flows = [stack.enter_context(traffic(47860, server_port=47731))]
        try:
            for _ in range(75):
                time.sleep(.15)
                raw = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                             "{ grep ' BND .*10[.]10[.]20[.]2:4773[12]' entries || :; }")
                flags, report, *lines = raw.splitlines()
                row = {k: int(v) for k, v in (item.split('=') for item in flags.split())}
                sqm = json.loads(report)['sqm']
                if generation is None:
                    generation = sqm['config_gen']
                check(sqm['active'] and generation == sqm['active_gen'] == sqm['config_gen'] and
                      not sqm['meter_pending'] and not sqm['auto_demote_en'] and not sqm['game_active'] and
                      not sqm['foe_rewrite_fail'] and not sqm['meter_prog_fail'] and
                      (sqm['ul_kbps'], sqm['dl_kbps']) == limits, 'unexpected SQM state')
                pairs = []
                for i, (_, counts, peers, errors) in enumerate(flows):
                    check(not errors, errors)
                    pairs.append(bindings(lines, 47860+i, peers[0][1], 47731+i) if peers else {})
                row.update(phase=phase, rows=pairs[0], other=pairs[1] if len(pairs) == 2 else {},
                           pressure=pressure(sqm, direction), replies=[f[1][2] for f in flows])
                print(json.dumps(row), flush=True)
                check(row['ready'] and not row['isolated'] and row['failures'] == base['failures'], row)
                normal = all(len(pair) == 2 and all(not r['dpi'] and (r['qid'], r['meter']) == (3, 127)
                             for r in pair.values()) for pair in pairs)
                if phase == 'warmup':
                    check(not row['active'] and not row['arming'], 'unexpected lease')
                    stable = stable + 1 if normal and previous == pairs else 0
                    previous = pairs
                    if stable >= 3:
                        before = row
                        remote(command)
                        owned = True
                        phase = 'select'
                elif phase == 'select':
                    check(row['rejected'] == base['rejected'] and (row['arming'] or row['active']), row)
                    if row['active'] and row['migrated'] and row['samples'] and normal:
                        selected = row
                        flows[0][0].set()
                        phase = 'high'
                elif phase == 'high':
                    queue = validate_lease(row, before, selected, direction)
                    if high(row) and row['pressure'] and row['qid'] == 1 and queue[0] == 1:
                        flows.append(stack.enter_context(traffic(47861, server_port=47732)))
                        phase = 'conflict'
                        stable = 0
                else:
                    check(row['epoch'] == selected['epoch'] and not row['arming'], 'unexpected re-arm')
                    check(all(r['qid'] == 3 and r['meter'] == 127 for r in pairs[1].values()),
                          'neighbour inherited demotion')
                    if row['active']:
                        continue
                    owned = False
                    check(row['rejected'] == base['rejected'] + 1 and not row['decision'] and
                          not row['ack'] and not row['kbps'], 'missing conflict revocation')
                    if normal and row['pressure'] and identity(row, direction)[0] != identity(selected, direction)[0]:
                        check(identity(row, reverse) == identity(before, reverse), 'reverse changed')
                        stable = stable + 1 if previous == pairs else 1
                        previous = pairs
                        if stable >= 4 and min(row['replies']) > 100:
                            # A fresh request with both candidates must be rejected before migration.
                            result = remote('if ' + command + ' 2>/dev/null; then echo armed; else echo rejected; fi')
                            owned = result.strip() == 'armed'
                            after = status()
                            check(not owned and not after['active'] and not after['arming'] and
                                  not after['migrated'] and not after['samples'] and
                                  after['epoch'] == selected['epoch'] and after['rejected'] == base['rejected'] + 2,
                                  ('ambiguous request accepted', after))
                            break
                    else:
                        stable = 0
            else:
                raise RuntimeError('timeout in ' + phase)
        finally:
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    print(json.dumps(dict(passed=True, direction=direction, counts=[f[1] for f in flows], ifc=last)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    run(parser.parse_args().direction)
