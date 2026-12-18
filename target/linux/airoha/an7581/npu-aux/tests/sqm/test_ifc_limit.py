#!/usr/bin/env python3
"""CT wired UDP test: cross 128 candidate rows while a bulk lease is active."""
import argparse
from contextlib import ExitStack, contextmanager
import json
import re
import select
import struct
import threading
import time

from test_ifc_auto import pressure, traffic
from test_ifc_dual import check_warmup, fresh_ports
from test_ifc_live import check, endpoint, remote, status
from test_ifc_policy import LAN, NAT, WAN, bindings
from test_ifc_vacancy import reading


@contextmanager
def neighbours(ports):
    stop = threading.Event()
    errors = []
    with ExitStack() as stack:
        server = stack.enter_context(endpoint('en4', WAN, 47789))
        dest = server.getsockname()
        clients = [stack.enter_context(endpoint('en6', LAN, p)) for p in ports]
        mapping = {}
        for sock in [server] + clients:
            sock.setblocking(False)
        replies = [0] * len(clients)

        def pump():
            seq = 0
            next_send = time.monotonic()
            drain_until = None
            try:
                while True:
                    now = time.monotonic()
                    if stop.is_set():
                        if drain_until is None:
                            drain_until = now + .1
                        if now >= drain_until:
                            break
                        next_send = min(now + .012, drain_until)
                    elif now >= next_send:
                        for i, client in enumerate(clients):
                            client.sendto(struct.pack('!II', i, seq) + bytes(56), dest)
                        seq += 1
                        next_send = now + .012
                    ready = select.select([server] + clients, [], [], max(0, next_send - time.monotonic()))[0]
                    if drain_until is not None and not ready:
                        break
                    for sock in ready:
                        while True:
                            try:
                                data, peer = sock.recvfrom(128)
                            except BlockingIOError:
                                break
                            i, n = struct.unpack('!II', data[:8])
                            check(data[8:] == bytes(56) and n < seq and i < len(clients), 'bad payload')
                            if sock is server:
                                check(peer[0] == NAT and mapping.setdefault(i, peer[1]) == peer[1], 'bad NAT')
                                server.sendto(data, peer)
                            else:
                                check(sock is clients[i] and peer == dest, 'bad echo')
                                replies[i] += 1
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=pump)
        thread.start()
        try:
            yield mapping, replies, errors
        finally:
            stop.set()
            thread.join()
            if errors:
                raise errors[0]


def neighbour_snapshot(ports, pairs, previous):
    current = {(port, side): leg for port, pair in zip(ports, pairs) for side, leg in pair.items()}
    pending = []
    for key, old in previous.items():
        leg = current.get(key)
        check(leg and (leg['slot'], leg['gen']) == (old['slot'], old['gen']),
              ('neighbour binding changed', key, old, leg))
    for key, leg in current.items():
        if key not in previous and (leg['qid'], leg['meter'], leg['dpi'], leg['channel']) == (0, 127, False, 0):
            pending.append((*key, leg))
            continue
        check((leg['qid'], leg['meter'], leg['dpi']) == (3, 127, False),
              ('unexpected neighbour policy', key, previous.get(key), leg))
    bound = sum(len(pair) == 2 and all(leg['qid'] == 3 for leg in pair.values()) for pair in pairs)
    return current, pending, bound


def run(persistent=False, reload=False):
    if reload:
        check(persistent, 'reload requires persistent mode')
        check(remote('uci get airoha_npu_audit.sqm.ul_kbps && uci get airoha_npu_audit.sqm.dl_kbps && '
                     'uci get airoha_npu_audit.sqm.auto_demote').split() == ['100000', '300000', '1'],
              'expected default persistent CT profile')
    base = status()
    cfg = remote('devmem 0x1fb50200 32')
    check(base['ready'] and not int(cfg, 16) & 1 and not any(
        base[k] for k in ('active', 'arming', 'isolated')), base)
    records = remote("awk '$3 == \"udp\" && /src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 /' "
                     "/proc/net/nf_conntrack")
    busy = set(map(int, re.findall(r'\bsport=(\d+)', records)))
    ports = [p for p in range(48000, 49000) if p not in busy][:80]
    check(len(ports) == 80, 'need 80 fresh ports')
    seed = [(port, 47787 + index) for index, (port, _) in enumerate(fresh_ports(records))]
    owned = False
    previous_neighbours = {}
    delays = []
    control = 'ifc_auto' if persistent else 'ifc_test'
    if persistent:
        check(remote('cat ifc_auto').strip() == '0', 'persistent observer already enabled')
    phase = 'warmup'
    generation = prev = None
    stable = 0
    with ExitStack() as stack, ExitStack() as extras:
        flows = [stack.enter_context(traffic(port, server_port=server)) for port, server in seed]
        start = time.monotonic()
        try:
            while time.monotonic() - start < (220 if persistent else 45):
                time.sleep(.22)
                flags, report, *lines = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                                               "{ grep ' BND .*10[.]10[.]20[.]2:4778[789]' entries || :; }").splitlines()
                r = {k: int(v) for k, v in (item.split('=') for item in flags.split())}
                sqm = json.loads(report)['sqm']
                if generation is None:
                    generation = sqm['config_gen']
                restored = phase == 'reloaded'
                check(sqm['active'] and not sqm['game_active'] and bool(sqm['auto_demote_en']) == restored and
                      (sqm['ul_kbps'], sqm['dl_kbps']) == (100000 if restored else 20000, 300000) and not sqm['meter_pending'] and
                      sqm['active_gen'] == sqm['config_gen'] == generation and not sqm['foe_rewrite_fail'] and
                      not sqm['meter_prog_fail'], 'unexpected SQM profile')
                check(r['ready'] and not r['isolated'] and r['failures'] == base['failures'] and
                      not any(f[3] for f in flows), 'CT or echo failure')
                pairs = [bindings(lines, port, flow[2][0][1], server) if flow[2] else {}
                         for (port, server), flow in zip(seed, flows)]
                normal = all(len(pair) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                                    for b in pair.values()) for pair in pairs)
                if phase == 'limit':
                    check(not errors and pressure(sqm, 'up'), 'echo error or lost pressure')
                    extra = [bindings(lines, port, mapping[i], 47789) if i in mapping else {}
                             for i, port in enumerate(ports)]
                    try:
                        previous_neighbours, pending, bound = neighbour_snapshot(ports, extra, previous_neighbours)
                    except RuntimeError as error:
                        print(json.dumps(dict(unexpected=error.args[0], status=r)), flush=True)
                        raise
                    r.update(bound=bound, min_replies=min(replies), pending=pending)
                r.update(phase=phase, elapsed=round(time.monotonic()-start, 3), pairs=pairs, tx=sqm['wan_tx_kbps'])
                print(json.dumps(r), flush=True)
                if phase == 'warmup':
                    stable = stable + 1 if normal and pairs == prev else 0
                    prev = pairs
                    check_warmup(r['elapsed'], seed, flows)
                    if stable >= 3:
                        remote('echo 1 >ifc_auto' if persistent else 'echo 13 >ifc_test')
                        owned = True
                        enabled = time.monotonic()
                        if persistent:
                            remote('test "$(cat ifc_auto)" = 1 && ! (echo 0 >ifc_test) 2>/dev/null')
                        flows[0][0].set()
                        phase = 'bulk'
                    continue
                if restored:
                    check(not any(r.get(key) for key in ('persistent', 'scheduler', 'retryms', 'arming', 'active',
                                                         'decision', 'decision2', 'ack', 'ack2')) and
                          r['rejected'] == base['rejected'], 'lease survived reload')
                    if normal and not pressure(sqm, 'up'):
                        break
                    continue
                if persistent:
                    check(r.get('persistent') and r.get('scheduler') == 3 and r['rejected'] == base['rejected'],
                          'lost persistent scheduler')
                if phase == 'release':
                    if normal and not pressure(sqm, 'up') and r['arming'] and not r['active'] and not r['eligible']:
                        check(remote('cat ifc_auto').strip() == '1', 'lost idle observer')
                        break
                    continue
                if phase in ('bulk', 'resume'):
                    check(r.get('scheduler') == (3 if persistent else 1) and r['rejected'] == base['rejected'],
                          'lost scheduler')
                    if (r['active'] and r['groups'] == 2 and 'up' in pairs[0] and pressure(sqm, 'up') and
                            (pairs[0]['up']['qid'], pairs[0]['up']['meter']) == (1, 66) and
                            any(reading(r, suffix, pairs[0]['up'], 2) for suffix in ('', '2'))):
                        if phase == 'resume':
                            check(not r['retryms'] and r['epoch'] > retired and r['overflow'] == len(delays),
                                  'old lease or retry retained')
                            check(r['elapsed'] - delays[-1][0] >= delays[-1][1] / 1000 - 1.5, 'early recovery')
                            if reload:
                                prior = json.loads(remote('airoha-npu-audit status --json'))['stats']['uptime_ms']
                                remote('/etc/init.d/airoha-npu-audit reload')
                                current = json.loads(remote('airoha-npu-audit snapshot --json --limit 0'))
                                check(current['running'] and current['oaf']['loaded'] and
                                      current['stats']['uptime_ms'] >= prior and
                                      current['sqm']['config_gen'] != generation and remote('cat ifc_auto').strip() == '0',
                                      'reload failed or restarted audit')
                                generation = current['sqm']['config_gen']
                                owned = False
                            flows[0][0].clear()
                            phase = 'reloaded' if reload else 'release'
                            continue
                        if persistent and time.monotonic() - enabled < 65:
                            continue
                        mapping, replies, errors = extras.enter_context(neighbours(ports))
                        phase = 'limit'
                    continue
                if not r.get('overflow'):
                    check(r.get('scheduler') == (3 if persistent else 1), 'unexpected stop')
                    continue
                if persistent:
                    check(r['arming'] and not any(r[k] for k in ('active', 'decision', 'decision2', 'eligible',
                                                                'measured', 'waiting')), 'unsafe backoff')
                    if len(delays) < r['overflow']:
                        check(r['overflow'] == len(delays) + 1 and r['retryms'] == min(5000 << len(delays), 30000),
                              'wrong backoff')
                        if delays:
                            check(abs(r['elapsed'] - delays[-1][0] - delays[-1][1] / 1000) < 1.5, 'retry timing')
                        delays.append((r['elapsed'], r['retryms']))
                    if len(delays) < 5 or pending or not normal or r['bound'] < 65 or r['min_replies'] < 100:
                        continue
                    check(remote('devmem 0x1fb50200 32') == cfg, 'IFC CFG not restored during backoff')
                    retired = r['epoch']
                    bound, minimum = r['bound'], r['min_replies']
                    extras.close()
                    phase = 'resume'
                    continue
                check(r['overflow'] == 1 and r['rejected'] == base['rejected'] + 1 and
                      not any(r[k] for k in ('active', 'arming', 'scheduler', 'decision', 'decision2',
                                             'eligible', 'measured', 'waiting')), 'unsafe overflow')
                if pending or not normal or r['bound'] < 65 or r['min_replies'] < 100:
                    continue
                observer = json.loads(remote('ubus call luci.airoha_npu getSqmStatus'))['ifc_observer']
                check(observer['overflow'] == 1 and not observer['active'] and
                      all(group[k] is None for group in (observer, observer['second']) for k in ('qid', 'kbps')),
                      'stale RPC result')
                break
            else:
                raise RuntimeError('timeout in ' + phase)
        finally:
            if owned:
                remote('echo 0 >' + control)
            last = status()
            check(not last['active'] and not last['arming'] and not last['isolated'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    if persistent:
        check(remote('cat ifc_auto').strip() == '0', 'stop failed')
        print(json.dumps(dict(passed=True, bound=bound, min_replies=minimum, delays=delays, reload=reload,
                              duration=time.monotonic()-enabled, ifc=last)))
        return
    print(json.dumps(dict(passed=True, bound=r['bound'], min_replies=r['min_replies'], observer=observer)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--persistent', action='store_true')
    parser.add_argument('--reload', action='store_true', help='reload default CT service settings during recovered Q1')
    run(**vars(parser.parse_args()))
