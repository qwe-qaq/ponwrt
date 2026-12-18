#!/usr/bin/env python3
"""Opt-in CT lab test of a classified UDP pair. Temporarily enable all-port DPI."""
import argparse
import json
import time
from contextlib import contextmanager

from test_ifc_auto import pressure, run, traffic
from test_ifc_live import check, remote, status
from test_ifc_policy import LAN, WAN, bindings


def policy_events(cursor, generation):
    for limit in (128, 512):
        state = json.loads(remote(f'airoha-npu-audit snapshot --json --limit {limit}'))
        check(state['oaf']['gen'] == generation, 'rules changed')
        rings = state['rings']
        count = rings['l7_write_idx'] - cursor
        check(0 <= count <= rings['l7_capacity'], 'policy event window overwritten or reset')
        if count <= limit:
            events = [event for event in state['events'] if event['seq'] > cursor]
            check([event['seq'] for event in events] == list(range(cursor + count, cursor, -1)),
                  'incomplete policy event window')
            return events
    raise RuntimeError('policy event window exceeds snapshot limit')


@contextmanager
def classify(port, app, cat, *, proto='UDP', server=47731, host=None, lan=LAN):
    before = status()
    check(before['ready'] and not any(before[k] for k in ('active', 'arming', 'isolated')), before)
    check(remote('cat audit_dpi_mode').strip() == '1', 'expected DPI mode 1')
    deadline = time.monotonic() + 60
    while True:
        initial = json.loads(remote('airoha-npu-audit snapshot --json --limit 0'))
        if initial['sqm']['mode_name'] == 'idle' and not remote(
                "grep ' BND .*10[.]10[.]20[.]2:477[0-9][0-9]' entries || :").strip():
            break
        check(time.monotonic() < deadline, 'wait for previous test flow and game hold to expire')
        time.sleep(1)
    before = status()
    check(not any(before[k] for k in ('active', 'arming', 'isolated')), before)
    check(initial['oaf']['loaded'] and initial['running'], 'OAF unavailable')
    cursor = initial['rings']['l7_write_idx']

    checked = cursor
    matches = []

    def confirm():
        nonlocal checked
        window = policy_events(checked, initial['oaf']['gen'])
        events = [[e['seq'], e['app_id'], e['cat_id']] for e in window
                  if e['proto'] == proto and e['src_ip'] == lan and e['dst_ip'] == WAN and
                  e['src_port'] == port and e['dst_port'] == server and
                  (host is None or (e['host'] == host and e['l7'] == 'HTTP_HOST'))]
        matches.extend(events)
        checked += len(window)
        print(json.dumps(dict(port=port, server=server, proto=proto, cursor=cursor, checked=checked,
                              matches=matches)), flush=True)
        check(matches and all(pair[1:] == [app, cat] for pair in matches), 'missing or conflicting ' + proto + ' policy')

    try:
        remote('echo 2 >audit_dpi_mode && test "$(cat audit_dpi_mode)" = 2')
        yield confirm
    finally:
        remote('echo 1 >audit_dpi_mode && test "$(cat audit_dpi_mode)" = 1')


def check_game(port, direction, confirm):
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    with traffic(port, bytes.fromhex('7500730073')) as (fast, counts, peers, errors):
        fast.set()
        pair = None
        gen = None

        def sample():
            nonlocal pair, gen
            raw = remote("airoha-npu-audit sqm-status --json && "
                         "{ grep ' BND .*10[.]10[.]20[.]2:47731' entries || :; }")
            data, *lines = raw.splitlines()
            sqm = json.loads(data)['sqm']
            limits = (20000, 300000) if direction == 'up' else (100000, 20000)
            if gen is None:
                gen = sqm['config_gen']
            check(sqm['active'] and gen == sqm['active_gen'] == sqm['config_gen'] and
                  not sqm['meter_pending'] and not sqm['meter_prog_fail'] and not sqm['foe_rewrite_fail']
                  and not sqm['auto_demote_en'] and (sqm['ul_kbps'], sqm['dl_kbps']) == limits, 'SQM profile')
            rows = bindings(lines, port, peers[0][1], 47731) if peers else {}
            state = status()
            print(json.dumps(dict(rows=rows, ifc=state, counts=counts[:], game_flows=sqm['game_flows'],
                                  tx=sqm['wan_tx_kbps'], rx=sqm['wan_rx_kbps'])), flush=True)
            check(not errors and not state['active'] and not state['isolated'] and
                  state['epoch'] == base['epoch'] and state['failures'] == base['failures'], state)
            valid = (len(rows) == 2 and all(not b['dpi'] and (b['qid'], b['meter']) == (7, 127)
                                           for b in rows.values()) and sqm['game_active'] and
                     sqm['game_flows'] == 2 and sqm['mode_name'] == 'game' and pressure(sqm, direction))
            if pair is None and valid:
                pair = rows
            if pair is not None:
                check(valid and pair == rows, 'lost protected game pair or pressure')
            return state

        for _ in range(12):
            time.sleep(.25)
            sample()
            if pair:
                break
        check(pair, 'game did not stabilize')
        confirm()
        owned = False
        try:
            remote('echo %d >ifc_test' % (3 if direction == 'up' else 4))
            owned = True
            armed = False
            for _ in range(8):
                state = sample()
                armed |= bool(state['arming'])
                if not state['arming']:
                    check(armed and state['rejected'] == base['rejected'] + 1 and
                          not state['samples'] and not state['migrated'], 'missing Q7 rejection')
                    owned = False
                    break
                time.sleep(.15)
            check(not owned, 'arming timeout')
        finally:
            if owned:
                remote('echo 0 >ifc_test')
        check(remote('devmem 0x1fb50200 32') == cfg, 'IFC config changed')
    check(counts[0] == counts[2] and counts[0] > 100, counts)
    print(json.dumps(dict(passed=True, mode='game-exclusion', direction=direction, counts=counts)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    parser.add_argument('port', type=int, choices=range(47850, 47900), metavar='47850..47899')
    parser.add_argument('--game', action='store_true')
    args = parser.parse_args()
    if args.game:
        with classify(args.port, 2124, 1) as confirm:
            check_game(args.port, args.direction, confirm)
    else:
        with classify(args.port, 3008, 3) as confirm:
            run(args.direction, 'policy', args.port, bytes.fromhex('4100000023'), confirm)
