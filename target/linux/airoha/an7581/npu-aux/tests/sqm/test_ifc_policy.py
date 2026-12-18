#!/usr/bin/env python3
"""Exercise OAF game and per-app overrides over the wired CT test path."""
import json
import re
import socket
import threading
import time
from contextlib import ExitStack, contextmanager

from test_ifc_live import check, remote
from sqm_path_probe import IP_BOUND_IF

LAN = '10.10.10.10'
WAN = '10.10.20.2'
NAT = '10.10.20.1'
GAME = 'mg.uu.163.com'
NORMAL = '4399.com'


def receive(sock, expected):
    offset = 0
    while offset < len(expected):
        data = sock.recv(len(expected) - offset)
        check(data and expected.startswith(data, offset), 'truncated or incorrect TCP payload')
        offset += len(data)


@contextmanager
def http_pair(host, interface='en6', lan=LAN, timings=None):
    with ExitStack() as stack:
        def bound(interface, ip, number):
            sock = stack.enter_context(socket.socket())
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(2)
            sock.bind((ip, number))
            return sock

        listener = bound('en4', WAN, 8080)
        listener.listen(1)
        client = bound(interface, lan, 0)
        port = client.getsockname()[1]
        client.connect((WAN, 8080))
        peer, address = listener.accept()
        stack.enter_context(peer)
        check(address[0] == NAT, ('invalid NAT peer', address))
        peer.settimeout(2)
        listener.close()
        request = f'GET / HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n'.encode()
        response = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
        stop = threading.Event()
        flow = dict(host=host, lan=lan, port=port, translated=address[1], replies=0)
        errors = []

        def pump():
            try:
                while not stop.is_set():
                    start = time.monotonic()
                    client.sendall(request)
                    receive(peer, request)
                    peer.sendall(response)
                    receive(client, response)
                    if timings is not None:
                        timings.append((start, time.monotonic()))
                    flow['replies'] += 1
                    stop.wait(.004)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=pump)
        thread.start()
        try:
            yield flow
        finally:
            stop.set()
            thread.join()
            if errors:
                raise errors[0]


def bindings(lines, port, translated, server=8080, lan=LAN):
    local, public, destination = f'{lan}:{port}', f'{NAT}:{translated}', f'{WAN}:{server}'
    keys = {'up': f'orig={local}->{destination} new={public}->{destination}',
            'down': f'orig={destination}->{public} new={destination}->{local}'}
    rows = {}
    for line in lines:
        if f'{local} ' not in line and f'{local}->' not in line:
            continue
        for side, key in keys.items():
            if key + ' ' in line:
                check(side not in rows, 'duplicate binding')
                data = int(re.search(r'\bdata=(\w+)', line)[1], 16)
                gen = int(re.search(r'\bbind_gen=(\d+)', line)[1])
                check(gen, 'missing generation')
                rows[side] = dict(slot=line.split()[0], gen=gen, qid=(data >> 8) & 7,
                                  channel=(data >> 11) & 31, dpi=bool(data & 128), meter=(data >> 16) & 255)
                ib2 = re.search(r'\bib2=(\w+)', line)
                if ib2:
                    rows[side]['pse'] = (int(ib2[1], 16) >> 5) & 15
                break
        else:
            raise RuntimeError('unexpected NAT translation')
    return rows


def observe(*flows):
    raw = remote("airoha-npu-audit snapshot --json --limit 128 && "
                 "{ grep ' BND .*10[.]10[.]20[.]2:8080' entries || :; }")
    report, *lines = raw.splitlines()
    audit = json.loads(report)
    sqm = audit['sqm']
    check(audit['running'] and audit['oaf']['loaded'] and sqm['active'] and
          sqm['config_gen'] == sqm['active_gen'] and not sqm['meter_pending'] and
          not sqm['foe_rewrite_fail'] and not sqm['meter_prog_fail'], 'unhealthy CT')
    state = {k: sqm[k] for k in ('game_active', 'game_flows', 'mode_name', 'game_hold_ms',
                                  'game_last_ms', 'auto_demote_en', 'auto_demote_sec', 'active_gen',
                                  'auto_demoted', 'wan_tx_kbps', 'wan_rx_kbps')}
    state.update(uptime=audit['stats']['uptime_ms'], cursor=audit['rings']['l7_write_idx'],
                 oaf_gen=audit['oaf']['gen'], flows=[])
    for flow in flows:
        events = [e for e in audit['events'] if e['src_ip'] == flow['lan'] and e['dst_ip'] == WAN and
                  e['src_port'] == flow['port'] and e['dst_port'] == 8080 and e['proto'] == 'TCP'
                  and e['host'] == flow['host'] and e['l7'] == 'HTTP_HOST']
        state['flows'].append(dict(flow, rows=bindings(lines, flow['port'], flow['translated'], lan=flow['lan']),
                                   matches=[[e['seq'], e['app_id'], e['cat_id']] for e in events]))
    print(json.dumps(state), flush=True)
    return state


def match(flow, cursor, app, category, qid):
    return (flow['replies'] >= 50 and any(seq > cursor and (a, c) == (app, category)
            for seq, a, c in flow['matches']) and len(flow['rows']) == 2 and
            all(r['qid'] == qid and r['meter'] == 127 for r in flow['rows'].values()))


def main():
    base = observe()
    check(base['mode_name'] == 'idle' and base['auto_demote_en'], 'use the idle CT age profile')
    with http_pair(NORMAL) as normal:
        def sample(*others):
            state = observe(normal, *others)
            check(all(state[k] == base[k] for k in ('active_gen', 'oaf_gen')), 'policy changed')
            return state

        def normal_ok(state):
            return match(state['flows'][0], base['cursor'], 2068, 1, 3)

        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            time.sleep(.3)
            ready = sample()
            check(not ready['game_active'], 'explicit Q3 entered game mode')
            if normal_ok(ready):
                break
        else:
            raise RuntimeError('no fresh Q3 override on both bindings')
        with http_pair(GAME) as game:
            since = None
            deadline = time.monotonic() + base['auto_demote_sec'] + 8
            while time.monotonic() < deadline:
                time.sleep(.3)
                state = sample(game)
                check(normal_ok(state), 'explicit Q3 lost')
                if (state['game_flows'] == 2 and state['game_active'] and state['mode_name'] == 'game'
                        and match(state['flows'][1], ready['cursor'], 2050, 10, 7)):
                    if since is None:
                        since = state
                    elif state['uptime'] - since['uptime'] >= base['auto_demote_sec'] * 1000 + 1000:
                        check(all(a['replies'] > b['replies'] for a, b in zip(state['flows'], since['flows'])),
                              'stalled HTTP flow')
                        break
                else:
                    check(since is None, 'game policy lost')
            else:
                raise RuntimeError('no sustained game protection')
        held = False
        deadline = time.monotonic() + 12 + base['game_hold_ms'] / 1000
        while time.monotonic() < deadline:
            time.sleep(.2)
            state = sample()
            check(normal_ok(state), 'Q3 lost on recovery')
            if state['game_flows']:
                continue
            age = (state['uptime'] - state['game_last_ms']) & 0xffffffff
            if not state['game_active']:
                check(held and state['mode_name'] == 'idle' and base['game_hold_ms'] <= age <=
                      base['game_hold_ms'] + 1200, ('unexpected hold duration', age))
                break
            held |= state['mode_name'] == 'game' and age < base['game_hold_ms']
        else:
            raise RuntimeError('game mode did not recover')
    print(json.dumps(dict(passed=True, hold_elapsed_ms=age, game=game, normal=normal)))


if __name__ == '__main__':
    main()
