#!/usr/bin/env python3
"""CT wired TCP calibration and IFC3 policy checks via the kernel observer."""
import argparse
from contextlib import ExitStack
from concurrent.futures import Future, ThreadPoolExecutor
import json
import os
import select
import socket
import subprocess
import struct
import threading
import time

from test_ifc_live import check, ct_ssh, remote, status
from test_ifc_policy import LAN, NAT, WAN, IP_BOUND_IF, bindings, receive


class Observer:
    """One read-only SSH channel, one fresh snapshot per request."""

    def __init__(self, stack, server):
        cmd = ("while read -r request; do cat ifc_status && airoha-npu-audit snapshot --json --limit 0 && "
               "{ grep ' BND .*10[.]10[.]20[.]2:%d' bind || test $? = 1; } && "
               "cat ifc_status && echo END || exit 1; done" % server)
        self.proc = stack.enter_context(subprocess.Popen(ct_ssh(cmd), stdin=subprocess.PIPE,
                                                        stdout=subprocess.PIPE, bufsize=0))
        stack.callback(self.close)

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()

    def read(self):
        deadline = time.monotonic() + 6
        for attempt in range(3):
            flags, report, *lines, last = self.poll(deadline)
            before, after = [dict(item.split('=') for item in text.split()) for text in (flags, last)]
            check(before['isolated'] == after['isolated'] == '0' and
                  all(before[key] == after[key] for key in ('failures', 'rejected')),
                  'IFC error during TCP snapshot')
            if before['epoch'] == after['epoch']:
                return [flags, report, *lines]
            print(json.dumps(dict(retry=attempt + 1, epoch_before=before['epoch'],
                                  epoch_after=after['epoch'], discarded=lines)), flush=True)
        raise RuntimeError('IFC epoch changed during three consecutive TCP snapshots')

    def poll(self, deadline):
        self.proc.stdin.write(b'poll\n')
        data = bytearray()
        while not data.endswith(b'\nEND\n'):
            wait = deadline - time.monotonic()
            check(wait > 0 and select.select([self.proc.stdout], [], [], wait)[0], 'CT poll timeout')
            part = os.read(self.proc.stdout.fileno(), 65536)
            check(part and len(data) < 1024 * 1024, 'incomplete CT snapshot')
            data.extend(part)
        return data[:-4].decode().splitlines()


def connection_info(sock):
    # Darwin netinet/tcp.h, struct tcp_connection_info. Check the ABI before
    # comparing endpoint counters to the calibrated hardware deltas.
    info = sock.getsockopt(socket.IPPROTO_TCP, 0x106, 112)
    check(len(info) == 112, 'unsupported TCP_CONNECTION_INFO size')
    return info


def socket_counts(sock):
    return decode_counts(connection_info(sock))


def decode_counts(info):
    names = ('tx_packets', 'tx_bytes', 'retransmit_bytes', 'rx_packets',
             'rx_bytes', 'out_of_order_bytes', 'retransmit_packets')
    return dict(zip(names, struct.unpack_from('=7Q', info, 56)))


def tcp_state(sender, receiver):
    tx, rx = connection_info(sender), connection_info(receiver)
    fields = ('flags', 'rto', 'mss', 'ssthresh', 'cwnd', 'send_window', 'pending',
              'local_rx_window', 'rtt', 'srtt', 'rttvar')
    return dict(zip(fields, struct.unpack_from('=11I', tx, 8)),
                send_scale=tx[1], peer_receive_scale=rx[2],
                peer_rx_window=struct.unpack_from('=I', rx, 36)[0],
                sndbuf=sender.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
                rcvbuf=receiver.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                tx=decode_counts(tx), rx=decode_counts(rx))


def wait_drain(sender, receiver, submitted, offset):
    # Preserve the three-second no-progress deadline. Record endpoint state
    # throughout the stall, including the final RTO and loss recovery flags.
    start = time.monotonic()
    while True:
        elapsed = time.monotonic() - start
        print(json.dumps(dict(drain_s=round(elapsed, 4), submitted=submitted, offset=offset,
                              **tcp_state(sender, receiver))), flush=True)
        check(elapsed < 3, 'TCP drain timeout')
        if select.select([receiver], [], [], min(.2, 3 - elapsed))[0]:
            return


def consume_stream(sender, receiver, chunk, done, submitted, delivered):
    padding = bytes(chunk - 4)
    while True:
        if done.is_set():
            if delivered[0] >= submitted[0]:
                return
            if not select.select([receiver], [], [], 0)[0]:
                wait_drain(sender, receiver, submitted[0], delivered[0])
        elif not select.select([receiver], [], [], .1)[0]:
            continue
        partial = delivered[0] % chunk
        expected = (delivered[0] - partial).to_bytes(4, 'big') + padding
        data = receiver.recv(chunk - partial)
        check(data and expected.startswith(data, partial), 'truncated or incorrect TCP payload')
        delivered[0] += len(data)


def raw(state):
    return (state['bhi'] << 32) | state['blo'], (state['phi'] << 32) | state['plo']


def delta(a, b, payload):
    x, p = raw(a)
    y, q = raw(b)
    check(a['epoch'] == b['epoch'] and b['samples'] > a['samples'] and
          y >= x + payload and q > p, ('invalid sample', a, b))
    return dict(payload=payload, octets=y-x, packets=q-p, overhead=(y-x-payload)/(q-p))


def check_window(window, data_packets, timestamps):
    # Use actual data segments, not writes (MSS can vary). A pure
    # ACK without options is padded by six bytes at the Ethernet minimum frame size.
    acks = window['packets'] - data_packets
    data_cost, ack_cost = (90, 90) if timestamps else (78, 84)
    check(acks >= 0 and window['octets'] == window['payload'] +
          data_packets * data_cost + acks * ack_cost, ('TCP framing mismatch', window, data_packets))


def check_delivery(sent, received, payload):
    # Darwin tx_bytes includes retransmissions. rx_bytes can count repeated
    # ranges during recovery. The verified byte stream is the delivery oracle.
    check(payload > 0 and sent['tx_bytes'] - sent['retransmit_bytes'] == payload and
          payload <= received['rx_bytes'] <= sent['tx_bytes'], 'TCP payload or retransmit accounting mismatch')


class ThresholdProbe:
    # The 12 Mbps profile puts WAN pressure below the 10 Mbps entry
    # threshold. Exercise rate hysteresis independently of queue pressure.
    rates = {'baseline': 2500, 'below': 10100, 'above': 11100, 'retain': 5600, 'release': 4900}

    def __init__(self):
        self.high = self.low = self.count = 0
        self.bulk = False
        self.last = None

    def step(self, phase, row, queue, loaded):
        if row['seq'] == self.last:
            return phase
        self.last = row['seq']
        rate = row['kbps']
        self.high = self.high + 1 if rate >= 10000 else 0
        self.low = self.low + 1 if rate <= 5000 else 0
        if self.high >= 3:
            self.bulk = True
        if self.low >= 2:
            self.bulk = False
        check(row['decision'] == (2 if self.bulk else 1), ('unexpected hysteresis', phase, rate))
        if phase in ('baseline', 'below'):
            check(queue == (3, 127) and not self.bulk, 'premature demotion')
        if phase == 'baseline' and 0 < rate <= 5000 and not loaded:
            return 'below'
        if phase == 'below':
            self.count = self.count + 1 if 9000 <= rate < 10000 and loaded else 0
            if self.count >= 3:
                self.count = 0
                return 'above'
        if phase == 'above' and self.bulk and loaded and queue == (1, 127) and row['qid'] == 1:
            return 'retain'
        if phase == 'retain':
            check(self.bulk, 'lost detection in hysteresis band')
            self.count = self.count + 1 if 5000 < rate <= 5900 and not loaded and queue == (3, 127) else 0
            if self.count >= 2:
                return 'release'
        if phase == 'release' and 4000 <= rate <= 5000 and not self.bulk and queue == (3, 127):
            return 'done'
        return phase


def counter_channel(st):
    check(st['queue_armed'][0], 'QDMA0 counters not armed')
    return st['queue_chan'][0]


def select_counters(stack, channel):
    def read():
        return counter_channel(json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm'])

    def switch(ch):
        remote('echo counters 0 %d >sqm_qos' % ch)
        check(read() == ch, ('counter selection failed', ch))

    old = read()
    if old != channel:
        stack.callback(switch, old)
        switch(channel)


def queue_delta(first, row, qid):
    check(counter_channel(first) == counter_channel(row) and first['wred'][0] == row['wred'][0],
          'counter channel or WRED changed')
    return tuple((row[key][0][qid] - first[key][0][qid]) & 0xffffffff
                 for key in ('queue_tx', 'queue_drop'))


def gdm_rates(first, last, direction):
    elapsed = (last['uptime_ms'] - first['uptime_ms']) & 0xffffffff
    check(0 < elapsed < 16000 and first['active_gen'] == last['active_gen'],
          'invalid GDM observation window')
    ingress, egress = ('lan_rx_bytes', 'wan_tx_bytes') if direction == 'up' else ('wan_rx_bytes', 'lan_tx_bytes')

    def rate(key):
        return ((last[key] - first[key]) & 0xffffffff) * 8 // elapsed

    return dict(gdm_ms=elapsed, ingress_kbps=rate(ingress), egress_kbps=rate(egress))


def burst_rates(first, last):
    duration = last[0] - first[0]
    check(2.8 <= duration <= 2.85, ('invalid overload duration', duration))
    payload = last[2] - first[2]
    return dict(seconds=duration, payload=payload, goodput_kbps=int(payload * 8 / duration / 1000),
                offered_kbps=(last[1] - first[1]) * 8 / duration / 1000)


def pace_stream(stop, deadline, interval):
    now = time.monotonic()
    deadline = max(deadline + interval, now - interval)
    sleep = deadline - now - min(.00020, interval / 2)
    if sleep > 0:
        stop.wait(sleep)
    while time.monotonic() < deadline:
        pass
    return deadline


def before_demotion(previous, current):
    return (previous is not None and current['samples'] == previous['samples'] + 1
            and previous['decision'] == current['decision'] == 1
            and min(previous['kbps'], current['kbps']) >= 10000)


def switch_confirmed(start, row, queue, direction):
    from test_ifc_auto import high, pressure
    if row['samples'] == start or queue != (1, 127):
        return False
    check(row['samples'] == start + 1 and high(row) and pressure(row, direction),
          'missed loaded Q3 to Q1 transition')
    return True


def exercise_policy(mode, direction, before, selected, sample, sender, receiver, chunk, target_kbps,
                    confirm=None, pre_switch_kbps=None):
    from test_ifc_auto import high, low, pressure, validate_lease
    from test_ifc_policy import GAME, http_pair, match, observe

    probe = ThresholdProbe() if mode == 'threshold' else None
    fast = threading.Event()
    overload = threading.Event()
    burst = Future()
    baseline = first_drop = first_reorder = None
    first_loaded = last_loaded = None
    stop = threading.Event()
    errors = []
    delivered = [0]
    loaded = mode in ('pressure', 'override')
    reverse = 'down' if direction == 'up' else 'up'
    normal, bulk = (3, 127), (1, 127)
    target = bulk if mode == 'pressure' else normal
    initial = (socket_counts(sender), socket_counts(receiver))
    sender.settimeout(5)
    receiver.settimeout(5)

    submitted = [0]
    done = threading.Event()
    warmup_kbps = min(17000, target_kbps)
    switch_start = None

    def transmit():
        first = None
        deadline = time.monotonic()
        try:
            while not stop.is_set():
                sender.sendall(submitted[0].to_bytes(4, 'big') + bytes(chunk - 4))
                submitted[0] += chunk
                if overload.is_set() and not burst.done():
                    point = time.monotonic(), submitted[0], delivered[0]
                    if first is None:
                        first = point
                    elif point[0] - first[0] >= 2.8:
                        fast.clear()
                        burst.set_result((first, point))
                rate = target_kbps if overload.is_set() else warmup_kbps
                rate = rate if fast.is_set() else 2500
                if probe:
                    rate = probe.rates[phase]
                interval = chunk * 8 / (rate * 1000)
                deadline = pace_stream(stop, deadline, interval)
        except Exception as exc:
            errors.append(exc)
        finally:
            done.set()

    def consume():
        try:
            consume_stream(sender, receiver, chunk, done, submitted, delivered)
        except Exception as exc:
            stop.set()
            errors.append(exc)

    tx_thread = threading.Thread(target=transmit)
    rx_thread = threading.Thread(target=consume)
    phase, held, seen = 'baseline', False, set()
    prev = None
    cursor = observe()['cursor'] if mode == 'game' else None
    evidence = None
    rx_thread.start()
    tx_thread.start()
    try:
        with ExitStack() as game_stack, ThreadPoolExecutor(max_workers=1) as audit:
            deadline = time.monotonic() + 16
            next_check = time.monotonic()
            while time.monotonic() < deadline:
                time.sleep(.025)
                if loaded:
                    pending_before = submitted[0] - delivered[0]
                    reordered_before = socket_counts(receiver)['out_of_order_bytes'] - initial[1]['out_of_order_bytes']
                row = sample(phase)
                if phase == 'saturate' and not burst.done():
                    first_loaded = first_loaded or row
                    last_loaded = row
                if loaded:
                    state = tcp_state(sender, receiver)
                    if first_reorder is None and state['rx']['out_of_order_bytes'] > initial[1]['out_of_order_bytes']:
                        first_reorder = row['seconds']
                    print(json.dumps(dict(offset=delivered[0], submitted=submitted[0],
                                          pending_before=pending_before, reordered_before=reordered_before,
                                          first_reorder_s=first_reorder, **state)), flush=True)
                if baseline is not None:
                    tx_delta, drops = queue_delta(baseline, row, target[0])
                    if drops and first_drop is None:
                        first_drop = row['seconds']
                    print(json.dumps(dict(queue=target[0], tx_delta=tx_delta, drop_delta=drops,
                                          first_drop_s=first_drop, first_reorder_s=first_reorder)), flush=True)
                queue = validate_lease(row, {'rows': before}, selected, direction, channel_only=True)
                check(not errors and not pressure(row, reverse), ('TCP pressure or stream error', errors))
                if mode == 'override':
                    check(queue == normal, ('explicit Q3 lost', phase, queue))
                    if time.monotonic() >= next_check and (not evidence or evidence.done()):
                        if evidence:
                            evidence.result()
                        evidence = audit.submit(confirm)
                        next_check = time.monotonic() + 2
                if mode != 'game':
                    check(not row['game_active'], 'unexpected game')
                if not loaded and not probe:
                    check(not pressure(row, direction), 'unexpected congestion')
                if not row['decision'] or row['seq'] != row['ack']:
                    continue
                check(not (row['seq'] & 1), 'odd decision')
                if prev and row['samples'] != prev['samples']:
                    dt = (row['ms'] - prev['ms']) & 0xffffffff
                    db, dp = (a - b for a, b in zip(raw(row), raw(prev)))
                    check(row['samples'] == prev['samples'] + 1, ('missed TCP window', prev['samples'], row['samples']))
                    check(500 <= dt <= 1250 and db >= 78 * dp >= 0 and
                          row['kbps'] == max(0, db - 158 * dp) * 8 // dt,
                          'TCP lower bound inconsistent with hardware')
                if pre_switch_kbps and phase == 'high':
                    if switch_start is None and before_demotion(prev, row):
                        check(queue == normal and pressure(row, direction), 'expected loaded Q3 before demotion')
                        switch_start = row['samples']
                        warmup_kbps = pre_switch_kbps
                        print(json.dumps(dict(pre_switch_kbps=warmup_kbps, start_sample=switch_start)), flush=True)
                    elif (switch_start is not None and warmup_kbps == pre_switch_kbps
                          and switch_confirmed(switch_start, row, queue, direction)):
                        warmup_kbps = 17000
                        print(json.dumps(dict(resume_kbps=warmup_kbps, end_sample=row['samples'])), flush=True)
                prev = row
                if probe:
                    next_phase = probe.step(phase, row, queue, pressure(row, direction))
                    if next_phase == 'done':
                        break
                    phase = next_phase
                    continue
                if phase == 'baseline' and low(row) and queue == normal:
                    fast.set()
                    phase = 'high'
                elif phase == 'high':
                    if mode != 'pressure':
                        check(queue == normal, 'unexpected idle demotion')
                    if high(row) and queue == target and row['qid'] == target[0] and pressure(row, direction) == loaded:
                        if pre_switch_kbps:
                            check(switch_start is not None and warmup_kbps == 17000, 'missing pre-switch interval')
                        seen.add(row['seq'])
                        if len(seen) >= (5 if mode == 'override' or target_kbps > 20000 else 2):
                            if target_kbps > 20000:
                                baseline = row
                                phase = 'saturate'
                                overload.set()
                            elif mode == 'game':
                                game = game_stack.enter_context(http_pair(GAME))
                                phase = 'protect'
                            else:
                                phase = 'slow'
                                fast.clear()
                elif phase == 'saturate':
                    check(queue == target, ('queue changed during overload', target, queue))
                    check(high(row), ('below elephant threshold', row['kbps'], row['decision']))
                    if not burst.done():
                        check(pressure(row, direction), ('WAN pressure fell during overload', row['wan_tx_kbps'],
                                                         row['wan_rx_kbps'], queue))
                    else:
                        rates = burst_rates(*burst.result())
                        check(first_loaded is not None and first_loaded is not last_loaded,
                              'missing GDM overload samples')
                        rates.update(gdm_rates(first_loaded, last_loaded, direction))
                        print(json.dumps(rates), flush=True)
                        check(tx_delta > 0, 'no target queue traffic')
                        check(23000 <= rates['offered_kbps'] <= 24500, ('invalid overload input', rates))
                        check(16000 <= rates['goodput_kbps'] <= 20500, ('unexpected 20 Mbps shaper delivery', rates))
                        phase = 'slow'
                elif phase == 'protect' and high(row) and row['game_active'] and queue == bulk and row['qid'] == 1:
                    if evidence is None:
                        evidence = audit.submit(observe, game)
                    if not evidence.done():
                        continue
                    result = evidence.result()
                    check(result['mode_name'] == 'game' and result['game_flows'] == 2 and
                          match(result['flows'][0], cursor, 2050, 10, 7), 'game not protected')
                    game_stack.close()
                    phase = 'hold'
                elif phase == 'hold':
                    check(high(row), 'TCP slowed during release')
                    if row['game_active'] and not row['game_flows'] and queue == bulk:
                        held = True
                    if not row['game_active'] and row['mode_name'] == 'idle' and queue == normal:
                        check(held, 'missing game hold')
                        phase = 'slow'
                        fast.clear()
                elif phase == 'slow' and low(row) and queue == normal and row['qid'] == 3 and not pressure(row, direction):
                    break
            else:
                raise RuntimeError('TCP policy timeout: ' + phase)
            if mode == 'override' and evidence:
                evidence.result()
    finally:
        stop.set()
        tx_thread.join()
        rx_thread.join()
        tx, rx = socket_counts(sender), socket_counts(receiver)
        sent = {k: v - initial[0][k] for k, v in tx.items()}
        received = {k: v - initial[1][k] for k, v in rx.items()}
        print(json.dumps(dict(policy=mode, target_kbps=probe.rates if probe else target_kbps,
                              held=held, sent=sent, received=received, errors=[str(exc) for exc in errors],
                              submitted=submitted[0], delivered=delivered[0])), flush=True)
    check(not errors and submitted[0] == delivered[0], (errors, submitted, delivered))
    check_delivery(sent, received, delivered[0])
    if probe or target_kbps > 20000:
        check(not sent['retransmit_packets'] and not received['out_of_order_bytes'],
              'unexpected retransmission or reordering during rate change')


def run(direction, server, rate=False, no_options=False, chunk=1200, policy=None, target_kbps=15400,
        send_kib=None, receive_kib=None, pre_switch_kbps=None):
    check(pre_switch_kbps is None or
          (policy == 'pressure' and target_kbps == 24000 and pre_switch_kbps in (15000, 16000)),
          'pre-switch comparison requires the 24 Mbps pressure test')
    base = status()
    check(not policy or 'bounded' in base, 'need CT IFC3 kernel')
    cfg = remote('devmem 0x1fb50200 32')
    check('tcp' in base and base['ready'] and not int(cfg, 16) & 1 and
          not any(base[k] for k in ('arming', 'active', 'isolated')), base)
    rev = 'up' if direction == 'down' else 'down'
    with ExitStack() as stack:
        channel = 2 if direction == 'up' else 0
        if target_kbps > 20000:
            select_counters(stack, channel)

        def bind(interface, ip, port):
            s = stack.enter_context(socket.socket())
            s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if no_options:
                s.setsockopt(socket.IPPROTO_TCP, 0x08, 1)  # Darwin TCP_NOOPT, before SYN
            s.settimeout(2)
            s.bind((ip, port))
            return s

        listener = bind('en4', WAN, server)
        listener.listen(1)
        client = bind('en6', LAN, 0)
        port = client.getsockname()[1]
        confirm = None
        if policy == 'override':
            from test_ifc_policy import NORMAL
            from test_ifc_udp_policy import classify
            confirm = stack.enter_context(classify(port, 2068, 1, proto='TCP', server=server, host=NORMAL))
            request = f'GET / HTTP/1.1\r\nHost: {NORMAL}\r\nConnection: keep-alive\r\n\r\n'.encode()
        client.connect((WAN, server))
        peer, public = listener.accept()
        stack.enter_context(peer)
        listener.close()
        check(public[0] == NAT, 'unexpected TCP peer')
        if policy:
            bound = peer.getsockopt(socket.IPPROTO_IP, IP_BOUND_IF)
            print(json.dumps(dict(accepted_if=bound, wan_if=socket.if_nametoindex('en4'))), flush=True)
            if not bound:
                peer.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
            check(peer.getsockopt(socket.IPPROTO_IP, IP_BOUND_IF) == socket.if_nametoindex('en4'),
                  'accepted socket is not scoped to the WAN endpoint')
        for sock in (peer, client):
            sock.settimeout(2)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sender, receiver = (client, peer) if direction == 'up' else (peer, client)
        if receive_kib:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_kib * 1024)
            check(receiver.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == receive_kib * 1024,
                  'requested TCP receive buffer unavailable')
        if send_kib:
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, send_kib * 1024)
            check(sender.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) >= send_kib * 1024,
                  'requested TCP send buffer unavailable')
        options = [struct.unpack_from('=I', connection_info(s), 4)[0] for s in (sender, receiver)]
        print(json.dumps(dict(no_options=no_options, options=options, chunk=chunk)), flush=True)
        check((options[0] & 1) == (options[1] & 1) and not (no_options and options[0] & 1),
              'unexpected TCP timestamp negotiation')
        timestamps = bool(options[0] & 1)
        errors = []
        stop = threading.Event()
        generation = None
        start = time.monotonic()

        def exchange(n):
            buf = bytes([n % 251]) * n
            sender.sendall(buf)
            receive(receiver, buf)
            receiver.sendall(buf)
            receive(sender, buf)

        def pump():
            try:
                while not stop.is_set():
                    if policy == 'override':
                        client.sendall(request)
                        receive(peer, request)
                        peer.sendall(b'HTTP/1.1 204 No Content\r\n\r\n')
                        receive(client, b'HTTP/1.1 204 No Content\r\n\r\n')
                    else:
                        exchange(200)
                    stop.wait(.003)
            except Exception as e:
                errors.append(e)

        observer = Observer(stack, server)

        def sample(phase):
            nonlocal generation
            poll = time.monotonic()
            info, report, *lines = observer.read()
            row = dict((k, int(v)) for k, v in (item.split('=') for item in info.split()))
            rows = bindings(lines, port, public[1], server)
            row.update(phase=phase, rows=rows, poll_ms=round((time.monotonic()-poll)*1000, 2),
                       seconds=round(time.monotonic()-start, 3))
            snapshot = json.loads(report)
            st, stats = snapshot['sqm'], snapshot['stats']
            row.update(uptime_ms=stats['uptime_ms'], lan_tx_bytes=stats['gdm_tx_bytes'][3],
                       lan_rx_bytes=stats['gdm_rx_bytes'][3], wan_tx_bytes=stats['gdm_tx_bytes'][0],
                       wan_rx_bytes=stats['gdm_rx_bytes'][0])
            if policy:
                for key in ('ul_kbps', 'dl_kbps', 'wan_tx_kbps', 'wan_rx_kbps', 'game_active',
                            'game_flows', 'mode_name', 'auto_demote_en', 'active_gen',
                            'lmgr_free_q0', 'lmgr_free_q1', 'pse_p7_oq',
                            'class_rewrites', 'auto_demoted', 'queue_chan', 'queue_armed', 'queue_drop', 'queue_tx', 'wred'):
                    row[key] = st[key]
                if target_kbps > 20000:
                    check(counter_channel(row) == channel, 'wrong QDMA0 counter channel')
                cap = {'pressure': 20000, 'override': 20000, 'threshold': 12000}.get(policy)
                limits = (cap if cap and direction == 'up' else 100000,
                          cap if cap and direction == 'down' else 300000)
                check(not row['auto_demote_en'] and (row['ul_kbps'], row['dl_kbps']) == limits,
                      'unexpected TCP policy profile')
            print(json.dumps(row), flush=True)
            if generation is None:
                generation = st['config_gen']
            check(st['active'] and (policy or st['mode_name'] == 'idle') and generation == st['config_gen'] ==
                  st['active_gen'] and not st['meter_pending'] and not st['foe_rewrite_fail'] and
                  not st['meter_prog_fail'] and not errors, ('SQM or echo failure', errors))
            check(row['ready'] and not row['isolated'] and all(row[k] == base[k] for k in
                  ('failures', 'rejected')), 'IFC rejected or failed')
            if phase in ('warmup', 'restored'):
                check(not row['arming'] and not row['active'], 'unexpected lease')
            else:
                check(row['tcp'] and row['automatic'] and row['direction'] == int(direction == 'down')
                      and (row['active'] or row['arming']) and bool(row.get('bounded')) == bool(policy),
                      'TCP lease unavailable or wrong type')
                if not policy:
                    check(not row['ack'] and not row['decision'] and not row['kbps'], 'decision in calibration')
            return row

        def stable(phase):
            last = None
            count = 0
            for _ in range(24):
                time.sleep(.25)
                rows = sample(phase)['rows']
                if len(rows) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                          for b in rows.values()):
                    count = count+1 if rows == last else 1
                    if count >= 4:
                        return rows
                last = rows
            raise RuntimeError('TCP pair did not stabilize')

        def start_echo():
            stop.clear()
            thread = threading.Thread(target=pump)
            thread.start()
            return thread

        thread = start_echo()
        owned = False
        try:
            before = stable('warmup')
            if policy == 'override':
                confirm()
            remote('echo %d >ifc_test' % ((7 if policy else 5) + int(direction == 'down')))
            owned = True
            for _ in range(21):
                time.sleep(.16)
                lease = sample('migration')
                if lease['samples'] and lease['migrated']:
                    break
            else:
                raise RuntimeError('no TCP sample')
            stop.set()
            thread.join()
            pair = lease['rows']
            check(pair[rev] == before[rev] and pair[direction]['slot'] != before[direction]['slot'],
                  'wrong TCP migration')

            windows = []
            if policy:
                exercise_policy(policy, direction, before, lease, sample, sender, receiver, chunk, target_kbps,
                                confirm, pre_switch_kbps)
            else:
                def idle(phase, after):
                    last = None
                    for _ in range(12):
                        time.sleep(.13)
                        row = sample(phase)
                        check(row['epoch'] == lease['epoch'] and row['rows'] == pair and
                              row['qid'] == 3 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                              for b in pair.values()), 'unstable TCP pair')
                        if row['samples'] <= after:
                            continue
                        after = row['samples']
                        if last and raw(last) == raw(row):
                            return row
                        last = row
                    raise RuntimeError('TCP counters did not settle')

                prior = idle('base', lease['samples'])
                for size in ((0,) if rate else (0, 80, 600, chunk)):
                    tx = socket_counts(sender)
                    rx = socket_counts(receiver)
                    for _ in range(80):
                        if size:
                            exchange(size)
                        else:
                            receiver.sendall(bytes(800))
                            receive(sender, bytes(800))
                    time.sleep(.15)
                    end = idle('ack' if not size else 'echo%d' % size, status()['samples'])
                    windows.append(delta(prior, end, 80 * size))
                    print(json.dumps(windows[-1]), flush=True)
                    tx_end, rx_end = socket_counts(sender), socket_counts(receiver)
                    data_packets = tx_end['tx_packets'] - tx['tx_packets']
                    received = rx_end['rx_packets'] - rx['rx_packets']
                    print(json.dumps(dict(data_packets=data_packets, received=received)), flush=True)
                    check(data_packets == received, 'echo segment mismatch')
                    check(tx_end['tx_bytes'] - tx['tx_bytes'] == rx_end['rx_bytes'] - rx['rx_bytes'] == 80 * size
                          and tx_end['retransmit_packets'] == tx['retransmit_packets'] and
                          rx_end['out_of_order_bytes'] == rx['out_of_order_bytes'], 'echo counter mismatch')
                    check_window(windows[-1], data_packets, timestamps)
                    prior = end
                if rate:
                    sockets = (sender, receiver)
                    initial = [socket_counts(sock) for sock in sockets]
                    counter = [0]
                    slow = threading.Event()
                    high = 0
                    low = 0

                    def stream():
                        buf = bytes(chunk)
                        try:
                            while not stop.is_set():
                                seq = (counter[0] // chunk).to_bytes(4, 'big') + buf[4:]
                                sender.sendall(seq)
                                receive(receiver, seq)
                                counter[0] += len(buf)
                                if slow.is_set():
                                    stop.wait(.003)
                                elif chunk == 1200:
                                    stop.wait(.00032)
                        except Exception as exc:
                            errors.append(exc)

                    stop.clear()
                    thread = threading.Thread(target=stream)
                    thread.start()
                    last = prior
                    overhead = 90 if timestamps else 78
                    for _ in range(28):
                        time.sleep(.12)
                        row = sample('slow' if slow.is_set() else 'fast')
                        check(row['epoch'] == lease['epoch'] and row['rows'] == pair and row['qid'] == 3,
                              'lost Q3 during rate calibration')
                        if row['samples'] == last['samples']:
                            continue
                        dt = (row['ms'] - last['ms']) & 0xffffffff
                        check(row['samples'] == last['samples'] + 1 and 500 <= dt <= 1250, 'sample gap')
                        octets = raw(row)[0] - raw(last)[0]
                        packets = raw(row)[1] - raw(last)[1]
                        kbps = int((octets - packets * overhead) * 8 / dt)
                        check(kbps >= 0, 'invalid TCP sample')
                        print(json.dumps(dict(dt=dt, kbps=kbps, octets=octets, packets=packets)), flush=True)
                        last = row
                        if not slow.is_set():
                            high = high + 1 if kbps >= 10000 else 0
                            if high >= 5:
                                slow.set()
                        else:
                            low = low + 1 if 0 < kbps <= 5000 else 0
                            if low >= 3:
                                break
                    stop.set()
                    thread.join()
                    check(high >= 5 and low >= 3, ('missing rate transition', high, low))
                    end = idle('drain', status()['samples'])
                    diffs = [{k: v - initial[i][k] for k, v in socket_counts(sock).items()}
                             for i, sock in enumerate(sockets)]
                    print(json.dumps(dict(sender=diffs[0], receiver=diffs[1], delivered=counter[0])), flush=True)
                    check(diffs[0]['tx_bytes'] == counter[0] == diffs[1]['rx_bytes'] and
                          not diffs[0]['retransmit_packets'] and not diffs[1]['out_of_order_bytes'],
                          'TCP retransmission, reordering or endpoint discrepancy')
                    windows.append(delta(prior, end, counter[0]))
                    print(json.dumps(windows[-1]), flush=True)
                    check(diffs[0]['tx_packets'] == diffs[1]['rx_packets'] == windows[-1]['packets'],
                          'packet count differs across endpoints or IFC')
                    check_window(windows[-1], diffs[0]['tx_packets'], timestamps)
            thread = start_echo()
            remote('echo 0 >ifc_test')
            owned = False
            after = stable('restored')
            if policy == 'override':
                confirm()
            check(after[rev] == before[rev] and after[direction]['slot'] != pair[direction]['slot']
                  and after[direction] != before[direction], 'TCP rebind not observed')
        finally:
            stop.set()
            thread.join()
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['isolated'] and not last['active'] and not last['arming'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
        check(not errors, errors)
    print(json.dumps(dict(direction=direction, windows=windows, restored=True, passed=True)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('direction', choices=('up', 'down'))
    p.add_argument('--server', type=int, default=47771, choices=range(47770, 47790), metavar='47770..47789')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--policy', choices=('idle', 'pressure', 'game', 'override', 'threshold'), help='IFC3 policy with age disabled')
    mode.add_argument('--rate', action='store_true', help='measure a sustained high to low TCP transition')
    p.add_argument('--no-options', action='store_true', help='disable TCP options on these two Darwin sockets')
    p.add_argument('--chunk', type=int, choices=(512, 1200), default=1200)
    p.add_argument('--target-kbps', type=int, choices=(15400, 17000, 24000), default=15400)
    p.add_argument('--send-kib', type=int, choices=(256, 4096), help='override only the test sender buffer')
    p.add_argument('--receive-kib', type=int, choices=(256, 512, 1024), help='override only the test receiver buffer')
    p.add_argument('--pre-switch-kbps', type=int, choices=(15000, 16000),
                   help='ease the 17 Mbps sender for the last window before Q3 to Q1 in a 24 Mbps pressure test')
    args = p.parse_args()
    if args.policy == 'threshold' and (args.target_kbps != 15400 or args.no_options or args.chunk != 1200):
        p.error('threshold requires the default socket profile and uses its own rates')
    if args.target_kbps > 20000 and args.policy not in ('pressure', 'override'):
        p.error('overload requires a 20 Mbps pressure or override profile')
    if (args.send_kib or args.receive_kib) and args.target_kbps != 24000:
        p.error('buffer comparison requires the overload profile')
    run(args.direction, args.server, args.rate, args.no_options, args.chunk, args.policy, args.target_kbps,
        args.send_kib, args.receive_kib, args.pre_switch_kbps)
