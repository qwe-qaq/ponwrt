#!/usr/bin/env python3
"""Exercise CT automatic directional IFC selection using the wired lab pair."""
import argparse
import json
import select
import threading
import time
from contextlib import ExitStack, contextmanager

from test_ifc_live import check, endpoint, remote, status
from test_ifc_policy import GAME, LAN, NAT, WAN, bindings, http_pair, match, observe


@contextmanager
def traffic(port=47839, prefix=b'', server_port=47731):
    # Keep sending after an individual policer drop. Validate both legs separately.
    fast = threading.Event()
    stop = threading.Event()
    tail = bytes(1196 - len(prefix))
    counts = [0, 0, 0]
    errors = []
    with endpoint('en6', LAN, port) as client, endpoint('en4', WAN, server_port) as server:
        client.setblocking(False)
        server.setblocking(False)
        dest = server.getsockname()
        peers = []

        def pump():
            seen = set()
            echoed = set()
            next_send = 0.0
            try:
                drain_until = None
                while True:
                    now = time.monotonic()
                    if stop.is_set():
                        if drain_until is None:
                            drain_until = now + .1
                        if counts[0] == counts[2] or now >= drain_until:
                            break
                        next_send = drain_until
                    elif now >= next_send:
                        client.sendto(prefix + counts[0].to_bytes(4, 'big') + tail, dest)
                        counts[0] += 1
                        next_send = now + (.0005 if fast.is_set() else .005)
                    for channel in select.select([client, server], [], [], max(0, next_send - time.monotonic()))[0]:
                        data, peer = channel.recvfrom(1500)
                        seq = int.from_bytes(data[len(prefix):len(prefix) + 4], 'big')
                        check(seq < counts[0] and data.startswith(prefix) and data[len(prefix) + 4:] == tail, 'invalid payload')
                        if channel is server:
                            if not peers:
                                peers.append(peer)
                            check(peer[0] == NAT and peer == peers[0] and seq not in seen, 'bad NAT or duplicate')
                            seen.add(seq)
                            server.sendto(data, peer)
                            counts[1] += 1
                        else:
                            check(peer == dest and seq in seen and seq not in echoed, 'bad echo')
                            echoed.add(seq)
                            counts[2] += 1
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=pump)
        thread.start()
        try:
            yield fast, counts, peers, errors
        finally:
            stop.set()
            thread.join()
            if errors:
                raise errors[0]


def identity(row, side):
    b = row['rows'][side]
    return b['slot'], b['gen']


def low(row):
    return row['decision'] == 1 and 0 < row['kbps'] <= 5000


def high(row):
    return row['decision'] == 2 and row['kbps'] >= 10000


def pressure(row, direction):
    rate, cap = (('wan_tx_kbps', 'ul_kbps') if direction == 'up' else ('wan_rx_kbps', 'dl_kbps'))
    return row[cap] > 0 and row[rate] >= row[cap] - row[cap] // 4


def validate_lease(row, before, selected, direction, *, channel_only=False):
    reverse = 'down' if direction == 'up' else 'up'
    check(row['active'] and row['migrated'] and len(row['rows']) == 2, 'missing migration')
    check(identity(row, direction)[0] != identity(before, direction)[0], 'no slot change')
    check(row['epoch'] == selected['epoch'] and identity(row, direction) == identity(selected, direction)
          and identity(row, reverse) == identity(before, reverse), 'unstable lease')
    target, rev = row['rows'][direction], row['rows'][reverse]
    check(not target['dpi'] and not rev['dpi'] and (rev['qid'], rev['meter']) == (3, 127),
          'reverse queue or DPI changed')
    queue = (target['qid'], target['meter'])
    if channel_only:
        check(row['rows']['up']['channel'] == 2 and row['rows']['down']['channel'] == 0,
              'wrong shaped channel')
    meter = 127 if channel_only else (66 if direction == 'up' else 64)
    check(queue in ((3, 127), (1, meter)), 'wrong queue or meter')
    return queue


def run(direction, mode, port=47839, prefix=b'', confirm=None, expire=False, service=None):
    reverse = 'down' if direction == 'up' else 'up'
    check(not (expire or service) or mode == 'pressure', 'lifecycle tests require --pressure')
    if service:
        check(service in ('reload', 'restart') and not expire, 'invalid service action')
        check(remote('uci get airoha_npu_audit.sqm.ul_kbps && uci get airoha_npu_audit.sqm.dl_kbps && '
                     'uci get airoha_npu_audit.sqm.auto_demote').split() == ['100000', '300000', '1'],
              'expected default persistent CT profile')
    cfg = remote('devmem 0x1fb50200 32')
    base = status()
    check(not int(cfg, 16) & 1 and base['ready'] and not base['active'] and
          not base['arming'] and not base['isolated'], base)
    start = time.monotonic()
    generation = None
    with traffic(port, prefix) as (fast, counts, peers, errors), ExitStack() as games:
        def sample(phase):
            nonlocal generation
            raw = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                         "{ grep ' BND .*10[.]10[.]20[.]2:47731' entries || :; }")
            flags, sqm, *lines = raw.splitlines()
            row = {k: int(v) for k, v in (pair.split('=') for pair in flags.split())}
            stats = json.loads(sqm)['sqm']
            if generation is None:
                generation = stats['config_gen']
            for k in ('wan_tx_kbps', 'wan_rx_kbps', 'auto_demote_en', 'game_active', 'mode_name',
                      'auto_demoted', 'foe_rewrite_fail', 'meter_prog_fail', 'ul_kbps', 'dl_kbps',
                      'game_flows', 'config_gen', 'active_gen', 'meter_pending'):
                row[k] = stats[k]
            row.update(phase=phase, seconds=round(time.monotonic() - start, 3), counts=counts[:],
                       rows=bindings(lines, port, peers[0][1], 47731) if peers else {})
            print(json.dumps(row), flush=True)
            check(not errors and row['ready'] and not row['isolated'] and
                  all(row[k] == base[k] for k in ('rejected', 'failures')), (errors, row))
            check(stats['active'] and generation == row['active_gen'] == row['config_gen'] and
                  not row['meter_pending'] and not row['foe_rewrite_fail'] and not row['meter_prog_fail'], row)
            default = mode == 'idle' or (service and phase == 'restored')
            limited = mode in ('pressure', 'policy') and not default
            limits = (20000 if limited and direction == 'up' else 100000,
                      20000 if limited and direction == 'down' else 300000)
            check((row['ul_kbps'], row['dl_kbps']) == limits and
                  bool(row['auto_demote_en']) == bool(default), 'unexpected SQM profile')
            check(mode == 'game' or not row['game_active'], 'unexpected game traffic')
            return row

        def settled(phase, previous=None):
            stable = 0
            last = None
            replies = 0
            deadline = time.monotonic() + (20 if previous is None else 6)
            while time.monotonic() < deadline:
                time.sleep(.32)
                row = sample(phase)
                check(not row['active'] and not row['arming'], 'unexpected IFC owner')
                rows = row['rows']
                if len(rows) == 2 and all(b['qid'] == 3 and b['meter'] == 127 and not b['dpi']
                                          for b in rows.values()):
                    if previous is not None:
                        check(identity(row, reverse) == identity(previous, reverse), 'reverse rebind')
                        if identity(row, direction)[0] == identity(previous, direction)[0]:
                            last = None
                            continue
                    pair = tuple(identity(row, side) for side in ('up', 'down'))
                    stable = stable + 1 if last == pair and row['counts'][2] > replies else 1
                    last, replies = pair, row['counts'][2]
                    if stable >= 4 and replies > 100:
                        return row
                else:
                    last = None
            raise RuntimeError(f'{phase} bindings did not stabilize')

        before = settled('warmup')
        check(before['mode_name'] == 'idle' and not before['game_active'], 'need idle baseline')
        if confirm:
            confirm()
        owned = False
        selected = None
        phase = 'baseline'
        since = None
        game = None
        held = False
        previous_seq = None
        try:
            remote('echo %d >ifc_test' % (3 if direction == 'up' else 4))
            owned = True
            start = time.monotonic()
            while time.monotonic() - start < (19 if expire else 16):
                time.sleep(.22)
                row = sample(phase)
                if phase == 'expiry' and not row['active']:
                    owned = False
                    check(16 <= row['seconds'] <= 18.5 and row['epoch'] == selected['epoch'] and
                          not row['arming'] and not row['ack'] and not row['decision'] and
                          pressure(row, direction), 'unexpected lease termination')
                    break
                check(row['active'] or row['arming'], f'lease expired during {phase}')
                check(row['automatic'] and row['direction'] == int(direction == 'down'), 'wrong direction')
                if not row['samples']:
                    continue
                if selected is None:
                    selected = row
                queue = validate_lease(row, before, selected, direction)
                bulk = (1, 66 if direction == 'up' else 64)
                normal = (3, 127)
                if mode in ('idle', 'policy') or phase == 'baseline' or (mode == 'game' and phase == 'high'):
                    check(queue == normal, 'unexpected demotion')
                if mode not in ('pressure', 'policy'):
                    check(not pressure(row, direction) and not pressure(row, reverse), 'unexpected congestion')
                if not row['seq'] or row['seq'] & 1 or row['ack'] != row['seq'] or row['seq'] == previous_seq:
                    continue
                previous_seq = row['seq']
                if phase == 'baseline' and low(row):
                    fast.set()
                    phase = 'high'
                elif phase == 'high':
                    expected = high(row)
                    if mode in ('pressure', 'policy'):
                        expected_queue = bulk if mode == 'pressure' else normal
                        expected &= (queue == expected_queue and pressure(row, direction) and
                                     not pressure(row, reverse))
                    if not expected:
                        since = None
                    elif since is None:
                        since = row['seconds']
                    elif row['seconds'] - since >= (2 if mode in ('pressure', 'policy') else .55):
                        if service:
                            prior = json.loads(remote('airoha-npu-audit status --json'))['stats']['uptime_ms']
                            check(status()['active'], 'lost lease before service action')
                            remote('/etc/init.d/airoha-npu-audit ' + service)
                            after = status()
                            check(not after['active'] and not after['arming'] and after['ready'] and
                                  not after['ack'] and not after['decision'] and after['epoch'] == selected['epoch'],
                                  ('lease survived service action', after))
                            owned = False
                            current = json.loads(remote('airoha-npu-audit snapshot --json --limit 0'))
                            uptime = current['stats']['uptime_ms']
                            check(current['running'] and current['oaf']['loaded'] and
                                  (uptime < prior) == (service == 'restart'), 'unexpected audit restart')
                            print(json.dumps(dict(service=service, before_ms=prior, after_ms=uptime,
                                                  previous_gen=generation, current_gen=current['sqm']['config_gen'],
                                                  ifc=after)), flush=True)
                            if service == 'reload':
                                check(current['sqm']['config_gen'] != generation, 'missing config change')
                            generation = current['sqm']['config_gen']
                            break
                        if expire:
                            phase = 'expiry'
                        elif mode == 'game':
                            cursor = observe()['cursor']
                            game = games.enter_context(http_pair(GAME))
                            phase = 'protect'
                            since = None
                        else:
                            phase = 'low'
                            fast.clear()
                elif phase == 'expiry':
                    check(high(row) and queue == bulk and pressure(row, direction) and
                          not pressure(row, reverse), 'lost pressure or demotion before expiry')
                elif phase == 'protect' and high(row) and row['game_active'] and queue == bulk:
                    evidence = observe(game)
                    check(evidence['mode_name'] == 'game' and evidence['game_flows'] == 2 and
                          match(evidence['flows'][0], cursor, 2050, 10, 7), 'missing protected pair')
                    if since is None:
                        since = row['seconds']
                    elif row['seconds'] - since >= .5:
                        games.close()
                        phase = 'hold'
                elif phase == 'hold':
                    check(high(row), 'lost high rate during game release')
                    if row['game_active'] and not row['game_flows'] and queue == bulk:
                        held = True
                    if not row['game_active'] and row['mode_name'] == 'idle' and queue == normal:
                        check(held, 'missing game hold at high rate')
                        phase = 'low'
                        fast.clear()
                elif phase == 'low' and low(row) and queue == normal and row['mode_name'] == 'idle':
                    break
            else:
                raise RuntimeError(f'timeout during {phase}')
            if owned:
                remote('echo 0 >ifc_test')
                owned = False
            end = settled('restored', selected)
            if expire:
                check(pressure(end, direction) and end['epoch'] == selected['epoch'],
                      'lost pressure at rebind')
            check(identity(end, direction) != identity(before, direction), 'original generation reused')
        finally:
            fast.clear()
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    check(counts[2] >= counts[0] * .75 and counts[2] >= 100, counts)
    check(mode == 'pressure' or counts[0] == counts[2], ('unexpected loss', counts))
    print(json.dumps(dict(passed=True, direction=direction, mode=mode, counts=counts, cfg=cfg.strip())))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--pressure', action='store_true', help='20 Mbps in test direction, age disabled')
    group.add_argument('--game', action='store_true', help='100/300 Mbps, age disabled')
    lifecycle = parser.add_mutually_exclusive_group()
    lifecycle.add_argument('--service', choices=('reload', 'restart'), help='reapply persistent CT defaults under pressure')
    lifecycle.add_argument('--expire', action='store_true', help='keep pressure until automatic lease expiry')
    args = parser.parse_args()
    run(args.direction, 'game' if args.game else 'pressure' if args.pressure else 'idle', expire=args.expire, service=args.service)
