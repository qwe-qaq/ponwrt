#!/usr/bin/env python3
"""HG5585F-CT only. Measure a local UDP game echo and ICMP during four TCP streams."""
import argparse
from contextlib import contextmanager
import ctypes
import json
import re
import select
import socket
import struct
import sys
import threading
import time

from test_ifc_live import check, endpoint, remote
from test_ifc_policy import LAN, NAT, WAN, bindings
from test_ifc_udp_policy import classify
from test_sqm_load import CLIENTS, client_address, iperf, latency, profile, result, streams
from sqm_path_probe import IP_BOUND_IF


SO_TIMESTAMP = getattr(socket, 'SO_TIMESTAMP', 0x0400)
SCM_TIMESTAMP = getattr(socket, 'SCM_TIMESTAMP', 0x02)
SO_NET_SERVICE_TYPE = getattr(socket, 'SO_NET_SERVICE_TYPE', 0x1116)
PROBE_SERVICES = {'best-effort': 0, 'responsive': 5, 'voice': 4}
QOS_CLASS_USER_INTERACTIVE = 0x21


def schedule_probe_thread():
    lib = ctypes.CDLL(None)
    error = lib.pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0)
    check(not error and lib.qos_class_self() == QOS_CLASS_USER_INTERACTIVE,
          ('probe thread scheduling failed', error))


def check_default_channels(*channels):
    for channel in channels:
        check(channel.getsockopt(socket.SOL_SOCKET, SO_NET_SERVICE_TYPE) == 0,
              'unexpected default service type')
        check(channel.getsockopt(socket.IPPROTO_IP, socket.IP_TOS) == 0,
              'unexpected default IP TOS')


def receive_delay(control, now):
    for level, kind, data in control:
        if level == socket.SOL_SOCKET and kind == SCM_TIMESTAMP and len(data) >= 12:
            seconds, micros = struct.unpack_from('=qi', data)
            delay = now - (seconds + micros / 1000000)
            check(0 <= micros < 1000000 and 0 <= delay < 2, 'invalid socket receive time')
            return delay
    raise RuntimeError('missing socket receive timestamp')


def probe_timeline(start, sent, replies, seen, delays):
    rows = {}
    for kind in ('udp', 'icmp'):
        for seq, begin in sent[kind].items():
            if not start <= begin < start + 6.5:
                continue
            row = rows.setdefault(seq, {'seq': seq})
            row[kind + '_start_ms'] = round((begin - start) * 1000, 3)
            if kind == 'udp' and seq in seen:
                row['request_ms'] = round((seen[seq] - begin) * 1000, 3)
                row['server_wait_ms'] = round(delays['server'][seq] * 1000, 3)
                row['turnaround_ms'] = round((delays['echo_start'][seq] - seen[seq]) * 1000, 3)
            if seq in replies[kind]:
                end = replies[kind][seq]
                row[kind + '_rtt_ms'] = round((end - begin) * 1000, 3)
                row[kind + '_wait_ms'] = round(delays[kind][seq] * 1000, 3)
                if kind == 'udp':
                    row['echo_from_send_ms'] = round((end - delays['echo_start'][seq]) * 1000, 3)
    return [rows[seq] for seq in sorted(rows)]


def ping_request(token, seq):
    msg = struct.pack('!BBHHH', 8, 0, 0, token, seq) + b'ct-sqm-echo-' + bytes(36)
    total = sum(struct.unpack('!28H', msg))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return msg[:2] + struct.pack('!H', 65535 - total) + msg[4:]


def send_pair(seq, sent, client, address, payload, icmp, packet, alternate_order):
    pair = (('udp', client, payload, address), ('icmp', icmp, packet, (WAN, 0)))
    if alternate_order and seq % 2:
        pair = pair[::-1]
    for kind, channel, data, peer in pair:
        sent[kind][seq] = time.monotonic()
        channel.sendto(data, peer)


def order_latency(kind, ids, sent, replies, start):
    result = {}
    for position, parity in (('first_ms', int(kind == 'icmp')), ('second_ms', int(kind == 'udp'))):
        samples = [(sent[seq], replies[seq]) for seq in ids if seq % 2 == parity and seq in replies]
        result[position] = latency(samples, start, start + 6.5, diagnostic=True)
    return result


def probe_service(client, icmp, service):
    if service is None:
        return
    if service == 'default':
        for channel in (client, icmp):
            check(channel.getsockopt(socket.SOL_SOCKET, SO_NET_SERVICE_TYPE) == 0,
                  'unexpected default service type')
        return
    value = PROBE_SERVICES[service]
    for channel in (client, icmp):
        channel.setsockopt(socket.SOL_SOCKET, SO_NET_SERVICE_TYPE, value)
        check(channel.getsockopt(socket.SOL_SOCKET, SO_NET_SERVICE_TYPE) == value,
              'probe service type not applied')


def first_arrival(records, index, stamp, kind, copies):
    if index in records:
        copies.append(dict(kind=kind, seq=index, lag_ms=round((stamp - records[index]) * 1000, 3)))
        return False
    records[index] = stamp
    return True


@contextmanager
def probes(nic, lan, port, dest, warmup, delays=None, alternate_order=False, service=None, copies=None,
           *, interactive=False):
    sent = {'udp': {}, 'icmp': {}}
    replies = {'udp': {}, 'icmp': {}}
    seen, peers, errors = {}, [], []
    duplicates = [] if copies is None else copies
    stop = threading.Event()
    with endpoint(nic, lan, port) as client, endpoint('en4', WAN, dest) as server, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as icmp:
        icmp.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(nic))
        icmp.bind((lan, 0))
        probe_service(client, icmp, service)
        if delays is not None:
            for channel in (client, server, icmp):
                channel.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMP, 1)
        address = server.getsockname()

        def payload(seq):
            return bytes.fromhex('7500730073') + struct.pack('!HH', port, seq) + bytes(87)

        def pump():
            try:
                if interactive:
                    schedule_probe_thread()
                    check_default_channels(client, server, icmp)
                deadline = time.monotonic()
                seq = 0
                while not stop.is_set():
                    now = time.monotonic()
                    if now >= deadline:
                        check(now - deadline < .05, 'missed 20 Hz transmit deadline')
                        send_pair(seq, sent, client, address, payload(seq), icmp,
                                  ping_request(port, seq), alternate_order)
                        seq += 1
                        deadline += .004 if seq < warmup else .05
                    for sock in select.select([server, client, icmp], [], [],
                                              max(0, deadline-time.monotonic()))[0]:
                        if delays is None:
                            data, peer = sock.recvfrom(512)
                        else:
                            data, control, _, peer = sock.recvmsg(512, 128)
                            received = time.time()
                        end = time.monotonic()
                        if sock is icmp:
                            offset = (data[0] & 15) * 4
                            msg = data[offset:]
                            if peer[0] != WAN or len(msg) != 56 or msg[:2] != b'\0\0':
                                continue
                            token, i = struct.unpack('!HH', msg[4:8])
                            if token != port:
                                continue
                            check(data[8] == 63 and msg[8:] == ping_request(port, i)[8:], 'unexpected echo path')
                            kind = 'icmp'
                        else:
                            i = int.from_bytes(data[7:9], 'big')
                            check(data == payload(i) and i in sent['udp'], 'unexpected UDP payload')
                            if sock is server:
                                if not peers:
                                    peers.append(peer)
                                check(peer[0] == NAT and peers[0] == peer, ('UDP NAT', peers[0], peer, i))
                                if not first_arrival(seen, i, end, 'udp_request', duplicates):
                                    continue
                                if delays is not None:
                                    delays['echo_start'][i] = time.monotonic()
                                server.sendto(data, peer)
                                if delays is not None:
                                    delays['server'][i] = receive_delay(control, received)
                                continue
                            check(peer == address and i in seen, 'unexpected UDP reply')
                            kind = 'udp'
                        check(i in sent[kind], ('unknown reply', nic, kind, port, i))
                        if not first_arrival(replies[kind], i, end, kind + '_reply', duplicates):
                            continue
                        if delays is not None:
                            delays[kind][i] = receive_delay(control, received)
                if interactive:
                    check_default_channels(client, server, icmp)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=pump)
        thread.start()
        try:
            yield sent, replies, seen, peers
        finally:
            stop.set()
            thread.join()
        if errors:
            raise errors[0]
        if copies is None:
            check(not duplicates, ('duplicate probes', nic, port, duplicates))


def unbound_game(lines, lan, port, dest, peer, sqm):
    check(not sqm['game_flows'] and not sqm['class_flows'][7], 'unexpected game binding')
    legs = [f'orig={lan}:{port}->{WAN}:{dest} ', f'orig={WAN}:{dest}->{NAT}:{peer[1]} ']
    for leg in legs:
        matches = [line for line in lines if leg in line and re.search(r'\bib1=5[01][0-9a-fA-F]{6}\b', line)]
        if len(matches) != 1 or ' UNB IPv4 5T ' not in matches[0]:
            return None
    if sqm['game_active'] and sqm['mode_name'] == 'game' and sqm['game_last_ms']:
        return {'unbound': legs}
    return None


def wait_for_idle_game_table(generation):
    deadline = time.monotonic() + 60
    while True:
        sqm = json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm']
        check(sqm['config_gen'] == sqm['active_gen'] == generation and sqm['active'], 'profile changed')
        if not sqm['game_active'] and not sqm['game_flows'] and not sqm['class_flows'][7]:
            return
        check(time.monotonic() < deadline, 'previous game bindings still present')
        time.sleep(1)


def snapshot(dest, load=None, *, other=None):
    targets = [str(port) for port in (dest, other, load) if port is not None]
    ports = '(' + '|'.join(targets) + ')' if len(targets) > 1 else targets[0]
    raw = remote('airoha-npu-audit sqm-status --json && '
                 f"{{ grep -E '10[.]10[.]20[.]2:{ports}([^0-9]|$)' entries || test $? = 1; }}")
    msg, *lines = raw.splitlines()
    game = [line for line in lines if any(f'{WAN}:{port}' in line for port in (dest, other) if port)]
    bulk = [line for line in lines if ' BND ' in line and f'{WAN}:{load}' in line] if load else []
    return json.loads(msg)['sqm'], game, bulk


def inspect(lan, port, dest, peer, gen, cold, state, *, game_flows=2):
    s, lines, _ = state
    check(s['active_gen'] == s['config_gen'] == gen and s['active'] and not s['meter_pending'] and
          not s['meter_prog_fail'] and not s['foe_rewrite_fail'], 'profile changed')
    rows = bindings([line for line in lines if ' BND ' in line], port, peer[1], dest, lan)
    print(json.dumps(dict(rows=rows, mode=s['mode_name'], tx=s['wan_tx_kbps'], rx=s['wan_rx_kbps'],
                          game_flows=s['game_flows'], last=s['game_last_ms'], demotions=s['auto_demoted'])), flush=True)
    if cold:
        check(not rows, 'unexpected hardware binding')
        return unbound_game(lines, lan, port, dest, peer, s)
    if s['mode_name'] != 'game' or s['game_flows'] != game_flows or len(rows) != 2:
        return None
    for side in ('up', 'down'):
        row = rows[side]
        expected = (1, 7) if side == 'up' else (9, 7) if lan == LAN else (3, 0)
        if (row['pse'], row['qid']) != expected or row['meter'] != 127:
            return None
    return rows


def run(nic, direction, port, warmup, rx_timing=False, alternate_order=False, service=None, *, adaptive=False,
        inherited=False):
    check(not adaptive or nic == 'en0', 'adaptive ACK requires Wi-Fi')
    interactive = sys.platform == 'darwin' and service == 'default' and not inherited
    lan = client_address(nic)
    dest, load = port + 1000, port - 42000
    before = profile()
    cold = warmup == 0
    delays = dict(server={}, udp={}, icmp={}, echo_start={}) if rx_timing else None
    if cold:
        rates = remote('cat bind_rate').splitlines()
        check(len(rates) == 2 and all(line.endswith(' l3=30') for line in rates), 'unexpected bind threshold')
        wait_for_idle_game_table(before[1])
    with classify(port, 2124, 1, server=dest, lan=lan) as confirm, \
            probes(nic, lan, port, dest, warmup, delays, alternate_order, service,
                   interactive=interactive) as (sent, replies, seen, peers):
        for _ in range(12):
            time.sleep(.35)
            if peers:
                pair = inspect(lan, port, dest, peers[0], before[1], cold, snapshot(dest))
                if pair and len(sent['udp']) >= warmup:
                    break
        else:
            print(json.dumps(dict(sent=len(sent['udp']), replied=len(replies['udp']), warmup=warmup)))
            confirm()
            raise RuntimeError('no UDP game protection')
        confirm()
        opts = ['-p', str(load)]
        with iperf('-s', '-1', '-B', WAN+'%en4', *opts) as server:
            time.sleep(.3)
            if direction == 'down':
                opts.append('-R')
            with iperf('-c', WAN, '-B', lan+'%'+nic, '-t', '7', '-P', '4',
                       '--connect-timeout', '2500', *opts) as client:
                start = time.monotonic()
                snapshots = []
                for offset in ((1.5, 3.5, 5.5) if cold else (3.5, 5.5)):
                    time.sleep(max(0, start + offset - time.monotonic()))
                    if offset >= 3.5:
                        state = snapshot(dest, load)
                        check(inspect(lan, port, dest, peers[0], before[1], cold, state) == pair,
                              'UDP protection changed')
                        snapshots.append(state[2])
                    if cold:
                        confirm()
                    check(client.poll() is None, 'load ended early')
                report = result(client)
            back = result(server)
        time.sleep(.25)
        if cold:
            confirm()
    first, second = [streams(lines, report, back, lan, load, nic == 'en0', 4,
                             software_reply=adaptive and direction == 'up',
                             download_only=adaptive and direction == 'down') for lines in snapshots]
    check(first == second, 'bulk identity changed')
    mbps = report['end']['sum_received']['bits_per_second']/1e6
    record = dict(nic=nic, lan=lan, direction=direction, port=port, warmup=warmup, mbps=round(mbps, 3), bulk=first)
    if alternate_order:
        record['alternate_order'] = True
    if service is not None:
        record['probe_service'] = service
    record['thread_qos'] = 'interactive' if interactive else 'inherited'
    for kind in ('udp', 'icmp'):
        ids = [i for i, ts in sent[kind].items() if start <= ts < start + 6.5]
        samples = [(sent[kind][i], replies[kind][i]) for i in ids if i in replies[kind]]
        stats = dict(sent=len(ids), lost=len(ids)-len(samples), ms=latency(samples, start, start+6.5))
        stats['startup_ms'] = latency(samples, start, start+2, diagnostic=True)
        stats['steady_ms'] = latency(samples, start+2, start+6.5, diagnostic=True)
        if alternate_order:
            stats.update(order_latency(kind, ids, sent[kind], replies[kind], start))
        if rx_timing:
            for endpoint_name in (('server', 'udp') if kind == 'udp' else ('icmp',)):
                waits = [(0, delays[endpoint_name][seq]) for seq in ids if seq in delays[endpoint_name]]
                key = 'server_receive_wait_ms' if endpoint_name == 'server' else 'client_receive_wait_ms'
                stats[key] = latency(waits, 0, 1, diagnostic=True)
        if kind == 'udp':
            stats['uplink_lost'] = len(set(ids) - seen.keys())
            requests = [(sent[kind][seq], seen[seq]) for seq in ids if seq in seen]
            echoes = [(seen[seq], replies[kind][seq]) for seq in ids if seq in replies[kind]]
            stats['request_ms'] = latency(requests, start, start+6.5, diagnostic=True)
            stats['echo_ms'] = latency(echoes, start, float('inf'), diagnostic=True)
        record[kind] = stats
    print(json.dumps(dict(measured=record)), flush=True)
    released = time.monotonic()
    if rx_timing:
        print(json.dumps(dict(port=port, probe_timeline=probe_timeline(start, sent, replies, seen, delays))),
              flush=True)
    previous = None
    for _ in range(135):
        time.sleep(.5)
        s = json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm']
        state = s['game_flows'], s['game_active'], s['mode_name']
        if state != previous:
            print(json.dumps(dict(seconds=round(time.monotonic()-released, 3), state=state,
                                  last=s['game_last_ms'])), flush=True)
            previous = state
        if not s['game_active'] and s['mode_name'] == 'idle':
            break
    record['recovery_s'] = round(time.monotonic()-released, 3)
    check(profile() == before, 'CT recovery')
    if cold:
        check(remote('cat bind_rate').splitlines() == rates, 'binding threshold changed')
        check(record['recovery_s'] <= s['game_hold_ms']/1000 + 1, 'unbound game hold overrun')
    record['passed'] = mbps >= (50 if direction == 'up' else 150) and all(
        129 <= record[k]['sent'] <= 131 and not record[k]['lost'] and record[k]['ms']['p95'] < 10
        for k in ('udp', 'icmp'))
    print(json.dumps(record), flush=True)
    check(record['passed'], 'load, loss or latency target missed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('direction', choices=('up', 'down'))
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--cold', action='store_true', help='start at 20 Hz without a binding burst')
    parser.add_argument('--adaptive', action='store_true', help='require only TCP data in hardware')
    parser.add_argument('--rx-timing', action='store_true', help='log paired probe times and Darwin socket delays')
    parser.add_argument('--alternate-order', action='store_true', help='send ICMP before UDP on odd sequences')
    parser.add_argument('--inherit-thread-qos', action='store_true', help='compare with inherited CPU scheduling')
    parser.add_argument('--probe-service', choices=('default', *PROBE_SERVICES),
                        help='compare Darwin service types on the two client probe sockets only')
    args = parser.parse_args()
    run(args.nic, args.direction, args.port, 0 if args.cold else 200, args.rx_timing, args.alternate_order,
        args.probe_service, adaptive=args.adaptive, inherited=args.inherit_thread_qos)
