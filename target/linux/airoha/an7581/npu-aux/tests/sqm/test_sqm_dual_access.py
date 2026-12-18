#!/usr/bin/env python3
"""Compare default-service wired and Wi-Fi probes during one CT TCP upload."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import errno
import json
import select
import socket
import time

from test_ifc_live import check, remote
from test_ifc_policy import IP_BOUND_IF, NAT, WAN
from test_ifc_tcp import counter_channel, queue_delta, socket_counts, tcp_state
from test_ifc_udp_policy import classify, policy_events
from test_sqm_datagrams import inspect, probes, snapshot, wait_for_idle_game_table
from test_sqm_load import CLIENTS, client_address, iperf, latency, profile, result, streams


def summarize(start, probe):
    sent, replies, seen, _ = probe
    stats = {}
    for kind in ('udp', 'icmp'):
        times = {seq: stamp for seq, stamp in sent[kind].items() if start <= stamp < start + 7}
        samples = [(stamp, replies[kind][seq]) for seq, stamp in times.items() if seq in replies[kind]]
        stats[kind] = dict(sent=len(times), lost=len(times) - len(samples),
                           ms=latency(samples, start, start + 7, diagnostic=True),
                           startup_ms=latency(samples, start, start + 3, diagnostic=True),
                           steady_ms=latency(samples, start + 3, start + 7, diagnostic=True))
        if kind == 'udp':
            requests = [(stamp, seen[seq]) for seq, stamp in times.items() if seq in seen]
            echoes = [(seen[seq], replies[kind][seq]) for seq in times if seq in replies[kind]]
            stats[kind].update(uplink_lost=len(times) - len(requests),
                               request_ms=latency(requests, start, start + 7, diagnostic=True),
                               echo_ms=latency(echoes, start, float('inf'), diagnostic=True))
    return stats


def delivery(submitted, delivered, tx, rx):
    check(delivered == submitted > 0, 'incomplete TCP drain')
    check(tx['tx_bytes'] - tx['retransmit_bytes'] == submitted and rx['rx_bytes'] >= delivered,
          ('TCP byte counters', submitted, tx, rx))
    return dict(payload=delivered, tx=tx, rx=rx, extra_rx_bytes=rx['rx_bytes'] - delivered,
                excess_over_tx=max(0, rx['rx_bytes'] - tx['tx_bytes']))


def uplink_window(first, last):
    check(first['active_gen'] == last['active_gen'] and counter_channel(first) == 2,
          'expected stable CT WAN channel 2')
    return {qid: dict(zip(('tx', 'drop'), queue_delta(first, last, qid))) for qid in (1, 3, 7)}


def simultaneous(listener, senders, stack):
    # All connects precede the first accept. On Darwin a backlog of four
    # left the last two WAN peers with frozen TSvals and stalled recovery
    # after a single lost segment. Leave room for the full burst (up to 8).
    listener.listen(32)
    for sender in senders:
        sender.setblocking(False)
        check(sender.connect_ex(listener.getsockname()) in (0, errno.EINPROGRESS), 'TCP connect failed')
    for index, sender in enumerate(senders):
        sender.settimeout(3)
        check(select.select([], [sender], [], 3)[1] and not sender.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR),
              'incomplete TCP handshake')
        sender.sendall(bytes([index]))
    # NAT can change the port and accept order. Pair by the one-byte label.
    connections = {}
    for _ in senders:
        receiver, peer = listener.accept()
        stack.enter_context(receiver)
        receiver.settimeout(3)
        label = receiver.recv(1)
        check(label and label[0] < len(senders) and label[0] not in connections, 'invalid TCP label')
        connections[label[0]] = (receiver, peer)
    return connections


@contextmanager
def socket_upload(nic, lan, load, side, kib, count=4, *, monitor=None, step=False,
                  reverse=None, download_kib=None, resume=False, downloads=1):
    check(count in (1, 2, 4, 8), 'unexpected TCP stream count')
    check(not step or count > 1 and (kib is None or kib % count == 0), 'invalid step budget')
    check(reverse is None or (step and side == 'default' and reverse in (0, 10, 20, 40)),
          'invalid mixed load')
    mixed = reverse is not None
    check(downloads == 1 or (mixed and 1 < downloads < count), 'invalid number of downloads')
    first_download = count - downloads
    check(not resume or mixed, 'resume requires a reversing socket')
    check(download_kib is None or (mixed and 8 <= download_kib <= 256), 'invalid download buffer')
    duration = 15 if step else 7
    with ExitStack() as stack:
        def channel(interface, address, port):
            sock = stack.enter_context(socket.socket())
            sock.settimeout(3)
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((address, port))
            return sock

        listener = channel('en4', WAN, load)
        pairs, local, public = [], [], []
        senders = [channel(nic, lan, 0) for _ in range(count)]
        if step:
            connections = simultaneous(listener, senders, stack)
        else:
            listener.listen(count)
        for index, sender in enumerate(senders):
            if step:
                receiver, peer = connections[index]
            else:
                sender.connect((WAN, load))
                receiver, peer = listener.accept()
                stack.enter_context(receiver)
            check(peer[0] == NAT, 'unexpected WAN peer')
            receiver.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
            receiver.settimeout(13 if mixed else 9 if step else 4)
            sender.setblocking(False)
            if download_kib and index >= first_download:
                sender.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, download_kib * 1024)
            if side == 'send':
                sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, kib * 1024)
            if side == 'receive':
                request = kib // count if step and index else kib
                receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, request * 1024)
            local.append(dict(local_host=lan, local_port=sender.getsockname()[1], remote_host=WAN))
            public.append(dict(remote_host=peer[0], remote_port=peer[1], local_host=WAN, local_port=load))
            pairs.append((sender, receiver))

        def drain(receiver):
            received = int(step)
            measured = [0] * (3 if step else 1)
            while True:
                data = receiver.recv(131072)
                if not data:
                    return received, measured
                received += len(data)
                now = time.monotonic()
                if now < end:
                    measured[int((now - start) / 5) if step else 0] += len(data)

        def upload(index, sender):
            data = bytes(131072)
            submitted = int(step)
            spans = [(start, end)]
            if mixed and index >= first_download:
                spans = [(start, start + 5)]
                if resume:
                    spans.append((start + 10, end))
            elif not mixed and step and index:
                spans = [(start + 5, start + 10)]
            for begin, until in spans:
                time.sleep(max(0, begin - time.monotonic()))
                while time.monotonic() < until:
                    if select.select([], [sender], [], .05)[1]:
                        if time.monotonic() >= until:
                            break
                        try:
                            submitted += sender.send(data)
                        except BlockingIOError:
                            continue
            if step and index:
                time.sleep(max(0, end - time.monotonic()))
            sender.shutdown(socket.SHUT_WR)
            return submitted

        def download(index):
            rx, tx = pairs[index]
            submitted = received = measured = 0
            data = bytes(4096 if reverse else 65536)
            begin = start + 5
            time.sleep(max(0, begin - time.monotonic()))
            while time.monotonic() < begin + 5:
                ready, writable, _ = select.select([rx], [tx], [], .05)
                if time.monotonic() >= begin + 5:
                    break
                if writable and (not reverse or submitted <= (time.monotonic() - begin) * reverse * 125000):
                    try:
                        submitted += tx.send(data, socket.MSG_DONTWAIT)
                    except BlockingIOError:
                        pass
                if ready:
                    chunk = rx.recv(131072)
                    check(chunk, 'early download EOF')
                    received += len(chunk)
                    if time.monotonic() < begin + 5:
                        measured += len(chunk)
                elif reverse:
                    time.sleep(.0005)
            def progress():
                print(json.dumps(dict(stream=index, download_s=round(time.monotonic() - begin, 4),
                                      submitted=submitted, received=received,
                                      **tcp_state(tx, rx))), flush=True)

            progress()
            while received < submitted:
                if time.monotonic() >= start + 14:
                    progress()
                    raise RuntimeError('download drain timeout')
                if select.select([rx], [], [], .1)[0]:
                    chunk = rx.recv(131072)
                    check(chunk, 'early drain EOF')
                    received += len(chunk)
            return submitted, received, round(measured * 8 / 5e6, 3)

        def resize():
            for offset, size in ((5, kib // count), (10, kib)):
                time.sleep(max(0, start + offset - time.monotonic()))
                pairs[0][1].setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size * 1024)
                check(time.monotonic() - start - offset < .1, 'late receiver resize')

        with ThreadPoolExecutor(2 * count + downloads + 1) as pool:
            start = time.monotonic()
            end = start + duration
            adjustment = pool.submit(resize) if step and side == 'receive' else None
            jobs = [(pool.submit(drain, rx), pool.submit(upload, i, tx)) for i, (tx, rx) in enumerate(pairs)]
            if mixed:
                reverse_jobs = {i: pool.submit(download, i) for i in range(first_download, count)}
            if monitor:
                trace = pool.submit(monitor, start, pairs, duration)
            buffers = []
            windows = {i: [] for i in range(first_download, count)}

            def running():
                states = [tcp_state(*pair) for pair in pairs]
                if mixed:
                    for i, samples in windows.items():
                        samples.append(tcp_state(*reversed(pairs[i]))['send_window'])
                buffers.append([dict(sndbuf=state['sndbuf'], rcvbuf=state['rcvbuf'], pending=state['pending'],
                                     scales=[state['send_scale'], state['peer_receive_scale']],
                                     send_window=state['send_window'], retransmit=state['tx']['retransmit_bytes'],
                                     unordered=state['rx']['out_of_order_bytes']) for state in states])
                return all(not job.done() for group in jobs for job in group)

            report = dict(start=dict(connected=local))
            yield start, running, report, dict(start=dict(connected=public))
            totals = [0] * (3 if step else 1)
            counters = {}
            for (consumer, producer), (sender, receiver), stream in zip(jobs, pairs, local):
                submitted = producer.result(timeout=5)
                delivered, measured = consumer.result(timeout=5)
                check(measured[int(step and not mixed)] > 0, 'no TCP data during measurement')
                counters[stream['local_port']] = delivery(submitted, delivered, socket_counts(sender),
                                                          socket_counts(receiver))
                counters[stream['local_port']]['measured'] = measured if step else measured[0]
                totals = [a + b for a, b in zip(totals, measured)]
            if adjustment:
                adjustment.result()
            if monitor:
                report['trace'] = trace.result()
                print(json.dumps(dict(load=load, trace=report['trace'])), flush=True)
            report['end'] = dict(sum_received=dict(bits_per_second=sum(totals) * 8 / duration))
            if step:
                report['phase_mbps'] = [round(v * 8 / 5e6, 3) for v in totals]
            if mixed:
                records = []
                for i, job in reverse_jobs.items():
                    sent, received, mbps = job.result()
                    tx, rx = socket_counts(pairs[i][1]), socket_counts(pairs[i][0])
                    check(mbps > 0, ('no download during measurement', i))
                    records.append(dict(stream=i, mbps=mbps, receive_kib=download_kib,
                                        window=windows[i], **delivery(sent, received, tx, rx)))
                    if resume:
                        resumed = counters[local[i]['local_port']]['measured'][2]
                        check(resumed >= 65536, ('no bulk data after resuming upload', i))
                        records[-1]['resumed_mbps'] = round(resumed * 8 / 5e6, 3)
                if resume:
                    report['resumed_mbps'] = round(sum(r['resumed_mbps'] for r in records), 3)
                report['downloads'] = records
                if len(records) == 1:
                    report['download'] = records[0]
            report['tcp_samples'] = buffers
            report['retransmit_packets'] = sum(row['tx']['retransmit_packets'] for row in counters.values())
            print(json.dumps(dict(side=side, kib=kib, buffers=buffers, counters=counters)), flush=True)


def run(nic, port, tcp_window=None, buffer_side=None, kib=None, write_bytes=None):
    addresses = {name: client_address(name) for name in CLIENTS}
    before = profile()
    dest, load = port + 1000, port - 42000
    initial = snapshot(dest, load, other=dest + 1)
    check(not initial[1] and not initial[2], 'test ports in use')
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'expected default CT configuration')
    copies = {name: [] for name in CLIENTS}
    with classify(port, 2124, 1, server=dest) as confirm, ExitStack() as stack:
        base = json.loads(remote('airoha-npu-audit snapshot --json --limit 0'))
        active = {name: stack.enter_context(probes(name, addresses[name], port + index, dest + index,
                                                  200, service='default', copies=copies[name]))
                  for index, name in enumerate(CLIENTS)}

        def games(state):
            return {name: inspect(addresses[name], port + index, dest + index, active[name][3][0],
                                  before[1], False, state, game_flows=4)
                    for index, name in enumerate(CLIENTS)}

        for _ in range(12):
            time.sleep(.35)
            if all(probe[3] and len(probe[0]['udp']) >= 200 for probe in active.values()):
                pairs = games(snapshot(dest, other=dest + 1))
                if all(pairs.values()):
                    break
        else:
            raise RuntimeError('both game pairs must bind before load')
        confirm()
        events = policy_events(base['rings']['l7_write_idx'], base['oaf']['gen'])
        matches = {(event['app_id'], event['cat_id']) for event in events if event['proto'] == 'UDP'
                   and event['src_ip'] == addresses['en0'] and event['src_port'] == port + 1
                   and event['dst_ip'] == WAN and event['dst_port'] == dest + 1}
        check(matches == {(2124, 1)}, ('Wi-Fi game classification', matches))
        bulk = []
        windows = []
        baseline = snapshot(dest, other=dest + 1)[0]

        def sample(start, running):
            previous = baseline
            for offset in (1, 4, 6):
                time.sleep(max(0, start + offset - time.monotonic()))
                state = snapshot(dest, load, other=dest + 1)
                check(games(state) == pairs, 'game bindings changed')
                check(running(), 'load ended early')
                windows.append(dict(seconds=round(time.monotonic() - start, 3),
                                    queues=uplink_window(previous, state[0])))
                previous = state[0]
                if offset >= 4:
                    bulk.append(state[2])
            return previous

        if buffer_side:
            with socket_upload(nic, addresses[nic], load, buffer_side, kib) as session:
                start, running, report, back = session
                previous = sample(start, running)
        else:
            options = ['-w', tcp_window] if tcp_window else []
            if write_bytes:
                options = ['-b', '22M', '-l', str(write_bytes)]
            with iperf('-s', '-1', '-B', WAN + '%en4', '-p', str(load)) as server:
                time.sleep(.3)
                with iperf('-c', WAN, '-B', addresses[nic] + '%' + nic, '-t', '7', '-P', '4',
                           '--connect-timeout', '2500', '-p', str(load), *options) as client:
                    start = time.monotonic()
                    previous = sample(start, lambda: client.poll() is None)
                    report = result(client)
                back = result(server)
        final = snapshot(dest, other=dest + 1)[0]
        windows.append(dict(seconds=round(time.monotonic() - start, 3), queues=uplink_window(previous, final)))
        time.sleep(1)
    stats = {name: summarize(start, probe) for name, probe in active.items()}
    mbps = report['end']['sum_received']['bits_per_second'] / 1e6
    print(json.dumps(dict(upload=nic, tcp_window=tcp_window or 'default', buffer_side=buffer_side,
                          kib=kib, write_bytes=write_bytes, mbps=round(mbps, 3),
                          probes=stats, duplicates=copies, uplink=windows)), flush=True)
    first, second = [streams(lines, report, back, addresses[nic], load, nic == 'en0', 4) for lines in bulk]
    check(first == second, 'bulk identity changed')
    check(all(139 <= sample['sent'] <= 141 for pair in stats.values() for sample in pair.values()),
          'incomplete probe schedule')
    wait_for_idle_game_table(before[1])
    check(profile() == before, 'CT recovery')
    print(json.dumps(dict(upload=nic, bulk=first, recovered=True)), flush=True)
    check(not any(copies.values()), ('duplicate probes', copies))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('port', type=int, choices=range(47600, 47679), metavar='47600..47678')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--tcp-window', choices=('8K', '10K', '11K', '12K', '13K', '14K', '16K', '32K'),
                      help='set iperf3 socket buffers at both ends')
    mode.add_argument('--buffer-side', choices=('default', 'send', 'receive'),
                      help='use native sockets and vary just one end of each TCP stream')
    mode.add_argument('--write-bytes', type=int, choices=(1448, 4096, 131072),
                      help='compare TCP write sizes at a fixed target of 22 Mbps per stream')
    parser.add_argument('--kib', type=int, choices=range(8, 129), metavar='8..128')
    args = parser.parse_args()
    if (args.buffer_side in ('send', 'receive')) != bool(args.kib):
        parser.error('use --kib only with --buffer-side send or receive')
    run(args.nic, args.port, args.tcp_window, args.buffer_side, args.kib, args.write_bytes)
