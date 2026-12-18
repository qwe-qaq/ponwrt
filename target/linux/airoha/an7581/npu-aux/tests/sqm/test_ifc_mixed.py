#!/usr/bin/env python3
"""Check CT persistent TCP and UDP leases on identical wired endpoints."""
import argparse
import errno
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import re
import socket
import threading
import time

from test_ifc_auto import traffic
from test_ifc_dual import fresh_ports
from test_ifc_limit import neighbours
from test_ifc_live import check, remote, status
from test_ifc_policy import IP_BOUND_IF, LAN, NAT, WAN, bindings
from test_ifc_tcp import Observer, consume_stream, counter_channel, pace_stream, select_counters, tcp_state


def endpoints(direction, client, peer, more_acks):
    sender, receiver = (client, peer) if direction == 'up' else (peer, client)
    sender.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if more_acks:
        option = getattr(socket, 'TCP_SENDMOREACKS', 0x103)
        receiver.setsockopt(socket.IPPROTO_TCP, option, 1)
        check(receiver.getsockopt(socket.IPPROTO_TCP, option) == 1, 'TCP_SENDMOREACKS not enabled')
    return sender, receiver


class SendGaps:
    threshold_ms = 10

    def __init__(self):
        self.previous = self.started = None
        self.count = self.peak = 0
        self.recent = ()

    def send(self, sender, offset):
        payload = offset.to_bytes(4, 'big') + bytes(1196)
        self.started = time.monotonic()
        sender.sendall(payload)
        end = time.monotonic()
        if self.previous is not None:
            gap = end - self.previous
            if gap >= self.threshold_ms / 1000:
                self.count += 1
                self.peak = max(self.peak, gap)
                self.recent = self.recent[-7:] + ((end, gap, end - self.started, offset),)
        self.previous = end
        self.started = None

    def snapshot(self, offset, final):
        previous, started = self.previous, self.started
        count, peak, events = self.count, self.peak, self.recent
        now = time.monotonic()
        recent = [dict(age_ms=round((now - end) * 1000, 3), gap_ms=round(gap * 1000, 3),
                       sendall_ms=round(blocked * 1000, 3), offset=position)
                  for end, gap, blocked, position in events]
        result = dict(threshold_ms=self.threshold_ms, count=count,
                      peak_ms=round(peak * 1000, 3), recent=recent)
        if not final and previous is not None and now - previous >= self.threshold_ms / 1000:
            result['ongoing'] = dict(offset=offset, gap_ms=round((now - previous) * 1000, 3),
                                     sendall_ms=round((now - started) * 1000, 3) if started is not None else 0)
        return result


def tcp_sampler(sender, receiver, submitted, delivered, more_acks, gaps):
    seen = False

    def sample(final=False):
        nonlocal seen
        sent, received = submitted[0], delivered[0]
        state = tcp_state(sender, receiver)
        tx, rx = state['tx'], state['rx']
        detail = dict(submitted=sent, delivered=received, more_acks=more_acks,
                      rx_extra_bytes=rx['rx_bytes'] - received)
        first = not seen and tx['retransmit_packets']
        if final or first:
            detail['send_gaps'] = gaps.snapshot(submitted[0], final)
        row = dict(tx=tx, rx=rx, **detail) if final else dict(
            retransmits=tx['retransmit_packets'], reordered=rx['out_of_order_bytes'])
        if first:
            row['first_retransmit'] = dict(**detail, **state)
            seen = True
        return row

    return sample


def tcp_target(fast, now, dip_until):
    if not fast:
        return 1800
    return 10000 if now < dip_until else 15400


def bind_tcp(channel, device, address, number):
    channel.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(device))
    channel.settimeout(3)
    channel.bind((address, number))


def reserve_client(stack, records):
    busy = set()
    while True:
        ports = fresh_ports(records, exclude=busy)
        client = stack.enter_context(socket.socket())
        try:
            bind_tcp(client, 'en6', LAN, ports[0][0])
            return client, ports
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            client.close()
            busy.add(ports[0][0])


@contextmanager
def stream(direction, client, listener, more_acks=False):
    with ExitStack() as stack:
        client.connect(listener.getsockname())
        peer, public = listener.accept()
        stack.enter_context(peer)
        check(public[0] == NAT, 'unexpected TCP peer')
        peer.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
        peer.settimeout(3)
        sender, receiver = endpoints(direction, client, peer, more_acks)
        fast, stop, done = threading.Event(), threading.Event(), threading.Event()
        dip_until = [0]
        submitted, delivered = [0], [0]
        gaps = SendGaps()
        sample = tcp_sampler(sender, receiver, submitted, delivered, more_acks, gaps)

        def transmit():
            deadline = time.monotonic()
            try:
                while not stop.is_set():
                    gaps.send(sender, submitted[0])
                    submitted[0] += 1200
                    rate = tcp_target(fast.is_set(), deadline, dip_until[0])
                    deadline = pace_stream(stop, deadline, 9.6 / rate)
            finally:
                done.set()

        with ThreadPoolExecutor(max_workers=2) as pool:
            reader = pool.submit(consume_stream, sender, receiver, 1200, done, submitted, delivered)
            writer = pool.submit(transmit)
            try:
                yield fast, public[1], reader, writer, sample, dip_until
            finally:
                stop.set()
                writer.result()
                reader.result()
                result = sample(final=True)
                print(json.dumps(result), flush=True)
        check(submitted[0] == delivered[0] and not result['tx']['retransmit_packets'] and
              not result['rx']['out_of_order_bytes'], 'TCP loss, reordering or incomplete delivery')


def split_pairs(lines, port, server, tcp_public, udp_public):
    legs = {'tcp': [], 'udp': []}
    for line in lines:
        bits = int(re.search(r'\bib1=([0-9a-fA-F]+)', line)[1], 16)
        legs['udp' if bits & (1 << 30) else 'tcp'].append(line)
    return {proto: bindings(legs[proto], port, public, server)
            for proto, public in [('tcp', tcp_public), ('udp', udp_public)]}


def reverse_ready(pairs, reverse, initial):
    allowed = (0, 3) if initial is None else (3,)
    for proto, pair in pairs.items():
        leg = pair[reverse]
        check(leg['meter'] == 127 and leg['qid'] in allowed, 'reverse path changed')
        if initial is not None:
            check(leg == initial[proto][reverse], 'reverse binding changed')
    return all(pair[reverse]['qid'] == 3 for pair in pairs.values())


def check_tcp_hold(row, pairs, stable, direction, suffix):
    check(row['active'] and row['groups'] == 2 and row['direction'] == int(direction == 'down')
          and not row['overflow'] and pairs['tcp'] == stable['tcp'] and len(pairs['udp']) == 2,
          'lost TCP lease or mixed bindings')
    bulk = pairs['tcp'][direction]
    probe = pairs['udp'][direction]
    check((bulk['qid'], bulk['meter']) == (1, 127) and (probe['qid'], probe['meter']) == (3, 127),
          'mixed queues changed during TCP hold')
    tcp = row['peertcp'] if suffix else row['tcp'] and row['bounded']
    check(tcp and row['migrated' + suffix] and
          row['slot' + suffix] == int(bulk['slot'], 16) and row['qid' + suffix] == 1,
          'TCP counter changed during probe rotation')
    seq = row['seq' + suffix]
    if not seq or seq % 2 or seq != row['ack' + suffix]:
        return None
    check(row['decision' + suffix] == 2 and row['kbps' + suffix] >= 10000, 'lost TCP bulk decision')
    return seq


def trace_hold_failure(monitor, port, server, public, udp_public, sample):
    start = time.monotonic()
    while time.monotonic() - start < 15:
        flags, report, *lines = monitor.read()
        sqm = json.loads(report)['sqm']
        print(json.dumps(dict(after_failure=round(time.monotonic() - start, 3),
                              state={key: int(value) for key, value in (item.split('=') for item in flags.split())},
                              pairs=split_pairs(lines, port, server, public, udp_public),
                              queue_drop=sqm['queue_drop'][0], wan_rx=sqm['wan_rx_kbps'], wan_tx=sqm['wan_tx_kbps'],
                              queue_tx=sqm['queue_tx'][0], **sample())), flush=True)
        time.sleep(.25)


def run(direction, server, hold=0, rotate_probe=False, more_acks=False, pressure_dips=False):
    check(not rotate_probe or (hold >= 20 and server != 47789),
          'probe rotation requires a hold of at least 20 seconds and a free UDP port 47789')
    check(not pressure_dips or hold >= 10, 'pressure dips require a hold of at least 10 seconds')
    base = status()
    check(base.get('persistent') and base['arming'] and not base['active'], base)
    config = json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm']
    rates = (20000, 300000) if direction == 'up' else (100000, 20000)
    check((config['ul_kbps'], config['dl_kbps']) == rates and config['wred'][0] and
          not config['auto_demote_en'] and config['active'], 'unexpected SQM profile')
    records = remote("grep 'src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 ' /proc/net/nf_conntrack || :")
    reverse = 'down' if direction == 'up' else 'up'
    with ExitStack() as stack, ExitStack() as extra:
        listener = stack.enter_context(socket.socket())
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        bind_tcp(listener, 'en4', WAN, server)
        listener.listen(1)
        client, ports = reserve_client(stack, records)
        port = ports[0][0]
        channel = 2 if direction == 'up' else 0
        select_counters(stack, channel)
        monitor = Observer(stack, server)
        udp, counts, peers, errors = stack.enter_context(traffic(port, server_port=server))
        tcp, public, reader, writer, sample, dip_until = stack.enter_context(
            stream(direction, client, listener, more_acks))
        dips, observed = 0, set()
        rate_key = 'wan_tx_kbps' if direction == 'up' else 'wan_rx_kbps'
        start = time.monotonic()
        initial = selected = None
        for phase in ('warmup', 'tcp', 'udp', 'release'):
            tcp.clear()
            udp.clear()
            if phase == 'tcp':
                tcp.set()
            elif phase == 'udp':
                udp.set()
            duration = hold if phase == 'tcp' else 0
            end = time.monotonic() + 18 + duration
            steady = None
            seen = set()
            while time.monotonic() < end:
                exercise_dips = pressure_dips and phase == 'tcp' and steady is not None
                next_dip = 2 * (dips + 1)
                if exercise_dips and next_dip < hold and time.monotonic() - steady >= next_dip:
                    dips += 1
                    dip_until[0] = time.monotonic() + .14
                    print(json.dumps(dict(dip=dips, seconds=round(time.monotonic() - start, 3))), flush=True)
                time.sleep(.025 if steady is None or exercise_dips else .25)
                check(not errors and not reader.done() and not writer.done(), 'traffic stopped')
                flags, report, *lines = monitor.read()
                sqm = json.loads(report)['sqm']
                check(sqm['active'] and sqm['config_gen'] == sqm['active_gen'] == config['active_gen']
                      and not any(sqm[key] for key in ('meter_pending', 'meter_prog_fail', 'foe_rewrite_fail'))
                      and counter_channel(sqm) == channel and sqm['wred'][0], 'SQM state changed')
                row = dict((key, int(value)) for key, value in (item.split('=') for item in flags.split()))
                check(row.get('persistent') and not row['isolated'] and row['failures'] == base['failures']
                      and row['rejected'] == base['rejected'], row)
                if not peers:
                    continue
                pairs = split_pairs(lines, port, server, public, peers[0][1])
                print(json.dumps(dict(phase=phase, seconds=round(time.monotonic() - start, 3),
                                      state=row, pairs=pairs, counts=counts[:],
                                      queue_tx=sqm['queue_tx'][0], queue_drop=sqm['queue_drop'][0],
                                      wan_rx=sqm['wan_rx_kbps'], wan_tx=sqm['wan_tx_kbps'],
                                      **sample())), flush=True)
                if exercise_dips:
                    check(not sqm['game_active'], 'game protection masked the pressure dip')
                    if dips and time.monotonic() < dip_until[0] + .2 and sqm[rate_key] < 15000:
                        observed.add(dips)
                rotating = rotate_probe and phase == 'tcp' and steady is not None
                if rotating:
                    try:
                        seq = check_tcp_hold(row, pairs, stable_pairs, direction, tcp_suffix)
                    except RuntimeError:
                        try:
                            trace_hold_failure(monitor, port, server, public, peers[0][1], sample)
                        except Exception as error:
                            print(json.dumps(dict(trace_error=str(error))), flush=True)
                        raise
                    check(not probe_errors, probe_errors)
                    if not displaced and probe_replies[0] >= 50 and row['rotations'] > rotations:
                        probe_lines = remote("grep ' BND .*10[.]10[.]20[.]2:47789' entries || :").splitlines()
                        probe = bindings(probe_lines, ports[1][0], mapping[0], 47789)
                        if len(probe) == 2 and int(probe[direction]['slot'], 16) == row[probe_slot] and \
                                row['migrated' + probe_suffix] and not row['peertcp' if probe_suffix else 'tcp']:
                            check(all((leg['qid'], leg['meter']) == (3, 127) for leg in probe.values()),
                                  'low-rate probe changed queue')
                            displaced = True
                            print(json.dumps(dict(probe=probe, rotations=row['rotations'])), flush=True)
                            extra.close()
                    if seq and seq != last_seq:
                        last_seq, refreshed = seq, time.monotonic()
                    check(time.monotonic() - refreshed < 2, 'stale TCP counter during hold')
                elif steady is not None:
                    check(row['active'] and row['epoch'] == epoch and pairs == stable_pairs,
                          'lease or queue changed during sustained load')
                    if exercise_dips:
                        check_tcp_hold(row, pairs, stable_pairs, direction, tcp_suffix)
                if any(len(pair) != 2 for pair in pairs.values()):
                    continue
                check(len({leg['slot'] for pair in pairs.values() for leg in pair.values()}) == 4, 'shared slot')
                if not reverse_ready(pairs, reverse, initial):
                    continue
                if phase in ('warmup', 'release'):
                    if not row['arming'] or not all((leg['qid'], leg['meter'], leg['dpi']) == (3, 127, False)
                                                    for pair in pairs.values() for leg in pair.values()):
                        continue
                    if phase == 'warmup':
                        initial = pairs
                    elif not all(pair[direction]['slot'] != selected[proto][direction]['slot']
                                 and pair[direction] != initial[proto][direction] for proto, pair in pairs.items()):
                        continue
                    break
                if not row['active'] or row['groups'] != 2 or row['measured'] != 2:
                    continue
                if any(row['seq' + key] != row['ack' + key] or not row['migrated' + key] for key in ('', '2')):
                    continue
                if rotating and row[probe_slot] != int(pairs['udp'][direction]['slot'], 16):
                    continue
                check(row['direction'] == int(direction == 'down') and row['tcp'] != row['peertcp'] and
                      row['tcp'] == row['bounded'], 'wrong protocol or direction')
                suffix = '' if row['tcp'] == (phase == 'tcp') else '2'
                other = '' if suffix else '2'
                slow = 'udp' if phase == 'tcp' else 'tcp'
                high, low = pairs[phase][direction], pairs[slow][direction]
                check(int(high['slot'], 16) == row['slot' + suffix] and
                      int(low['slot'], 16) == row['slot' + other], 'protocol/slot mismatch')
                meter = 127 if phase == 'tcp' else (66 if direction == 'up' else 64)
                if (high['qid'], high['meter'], low['qid'], low['meter']) != (1, meter, 3, 127):
                    continue
                if (row['qid' + suffix], row['qid' + other]) != (1, 3):
                    continue
                if row['decision' + suffix] != 2 or row['kbps' + suffix] < 10000 or \
                        row['decision' + other] != 1 or not 0 < row['kbps' + other] <= 5000:
                    continue
                seen.add(row['seq' + suffix])
                if len(seen) >= 2:
                    if steady is None:
                        steady, epoch, stable_pairs = time.monotonic(), row['epoch'], pairs
                        if phase == 'tcp':
                            tcp_suffix = suffix
                        if rotate_probe and phase == 'tcp':
                            last_seq, refreshed = row['seq' + suffix], steady
                            probe_suffix, probe_slot = other, 'slot' + other
                            displaced, rotations = False, row['rotations']
                            mapping, probe_replies, probe_errors = extra.enter_context(neighbours([ports[1][0]]))
                    if time.monotonic() - steady < duration:
                        continue
                    if pressure_dips and phase == 'tcp':
                        print(json.dumps(dict(pressure_dips=dips, observed=sorted(observed))), flush=True)
                        check(len(observed) >= 2, 'too few sub-threshold pressure samples')
                    if rotate_probe and phase == 'tcp':
                        check(displaced, 'low-rate probe never occupied the peer counter')
                    report = json.loads(remote('ubus call luci.airoha_npu getSqmStatus'))
                    observer = report['ifc_observer']
                    check(report['status']['sqm']['active_gen'] == config['active_gen']
                          and observer['persistent'] and observer['active']
                          and observer['tcp'] == row['tcp'] and observer['second']['tcp'] == row['peertcp'],
                          'RPC protocol mismatch')
                    check(all(pair[direction]['slot'] != initial[proto][direction]['slot']
                              for proto, pair in pairs.items()), 'missing IFC migration')
                    selected = pairs
                    print(json.dumps(dict(rpc=observer, held=time.monotonic() - steady)), flush=True)
                    break
            else:
                raise RuntimeError('mixed lease timeout: ' + phase)
    print(json.dumps(dict(direction=direction, passed=True, port=port, server=server)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    parser.add_argument('--server', type=int, choices=range(47770, 47790), default=47784)
    parser.add_argument('--hold', type=int, choices=range(301), default=0, metavar='0..300',
                        help='seconds to keep the TCP lease under steady pressure')
    parser.add_argument('--rotate-probe', action='store_true',
                        help='rotate a third UDP flow through the peer counter during a TCP hold of at least 20s')
    parser.add_argument('--more-acks', action='store_true',
                        help='enable Darwin TCP_SENDMOREACKS on the TCP receiver')
    parser.add_argument('--pressure-dips', action='store_true',
                        help='lower TCP to 10 Mbps for 140 ms every two seconds during a hold of at least 10s')
    run(**vars(parser.parse_args()))
