"""Measure a routed UDP echo path between two macOS interfaces."""

import argparse
import collections
from contextlib import ExitStack
import json
import math
import socket
import struct
import sys
import threading
import time

# Darwin ip.h. Some Python builds omit the symbolic socket options.
IP_BOUND_IF = getattr(socket, 'IP_BOUND_IF', 25)
IP_RECVTOS = getattr(socket, 'IP_RECVTOS', 27)


def endpoint(interface, address, port):
    channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    channel.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
    channel.bind((address, port))
    channel.settimeout(0.2)
    return channel


def test_tos(base, sequence, cycle, offset=0):
    if not cycle:
        return base
    return (base & 0xfc) | ((sequence - 100 + offset) & 3)


def packet_tos(args, sequence, down=False):
    base = args.tos if down else args.client_tos
    if args.alternate_dscp is not None and (sequence - 100) & 4:
        base = args.alternate_dscp << 2
    return test_tos(base, sequence, args.ecn_cycle or args.cold_ecn, 2 if down else 0)


def record_tos(control, sent, counts, pairs):
    for level, kind, value in control:
        if level == socket.IPPROTO_IP and kind in (IP_RECVTOS, socket.IP_TOS) and value:
            counts[value[0]] += 1
            pairs[f'{sent}->{value[0]}'] += 1
            return
    pairs[f'{sent}->missing'] += 1


def cold_ecn(args):
    """Keep all source ports reserved so each request starts a new tuple."""
    pairs = collections.Counter(), collections.Counter()
    with ExitStack() as stack:
        server = stack.enter_context(endpoint(args.wan, args.server, args.port))
        server.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
        for index in range(args.count):
            client = stack.enter_context(endpoint(args.lan, args.client, 0))
            client.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
            up = packet_tos(args, 100 + index)
            down = packet_tos(args, 100 + index, down=True)
            packet = b'sqmcheck' + struct.pack('!I', index)
            client.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, up)
            client.sendto(packet, server.getsockname())
            request, control, _, peer = server.recvmsg(256, 128)
            if request != packet or peer[0] != args.nat:
                raise RuntimeError('Unexpected cold-flow request or NAT peer')
            record_tos(control, up, collections.Counter(), pairs[0])
            server.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, down)
            server.sendto(packet, peer)
            response, control, _, source = client.recvmsg(256, 128)
            if response != packet or source != server.getsockname():
                raise RuntimeError('Unexpected cold-flow response or source')
            record_tos(control, down, collections.Counter(), pairs[1])
            time.sleep(args.interval)
    return dict(tuples=args.count, uplink_pairs=dict(pairs[0]), downlink_pairs=dict(pairs[1]))


def measure(args):
    stop = threading.Event()
    peers = set()
    samples = []
    received = collections.Counter()
    up_pairs, down_pairs = collections.Counter(), collections.Counter()
    seen = set()
    duplicates = 0
    with endpoint(args.wan, args.server, args.port) as server, endpoint(args.lan, args.client, 0) as client:
        client.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
        initial = args.initial_client_tos if args.initial_client_tos is not None else args.client_tos
        client.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, initial)
        server.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
        uplink = collections.Counter()

        def echo():
            nonlocal duplicates
            while not stop.is_set():
                try:
                    packet, control, _, peer = server.recvmsg(256, 128)
                except socket.timeout:
                    continue
                if len(packet) != 12 or packet[:8] != b'sqmcheck' or peer[0] != args.nat:
                    continue
                peers.add(peer[0])
                sequence = struct.unpack('!I', packet[8:])[0]
                if sequence >= 100 + args.count:
                    continue
                tos = args.initial_tos
                if sequence >= 100:
                    tos = packet_tos(args, sequence, down=True)
                    if sequence in seen:
                        duplicates += 1
                    else:
                        seen.add(sequence)
                        sent = packet_tos(args, sequence)
                        record_tos(control, sent, uplink, up_pairs)
                server.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
                server.sendto(packet, peer)

        worker = threading.Thread(target=echo)
        worker.start()
        try:
            for sequence in range(100 + args.count):
                if sequence == 100 or (args.ecn_cycle and sequence > 100):
                    tos = packet_tos(args, sequence)
                    client.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
                packet = b'sqmcheck' + struct.pack('!I', sequence)
                begin = time.monotonic()
                client.sendto(packet, (args.server, args.port))
                try:
                    while True:
                        remaining = begin + 0.2 - time.monotonic()
                        if remaining <= 0:
                            raise socket.timeout
                        client.settimeout(remaining)
                        reply, control, _, peer = client.recvmsg(256, 128)
                        if reply == packet and peer == (args.server, args.port):
                            break
                    if sequence >= 100:
                        samples.append((time.monotonic() - begin) * 1000)
                        sent = packet_tos(args, sequence, down=True)
                        record_tos(control, sent, received, down_pairs)
                except socket.timeout:
                    if not peers and sequence >= 4:
                        raise RuntimeError('Expected NAT peer did not reach the WAN socket')
                time.sleep(max(0, args.interval - (time.monotonic() - begin)))
        finally:
            stop.set()
            worker.join()
    samples.sort()
    if not samples:
        raise RuntimeError('No matching UDP responses')
    return dict(nat=sorted(peers), replies=len(samples), lost=args.count - len(samples),
                uplink_tos=dict(uplink), downlink_tos=dict(received),
                uplink_pairs=dict(up_pairs), downlink_pairs=dict(down_pairs),
                uplink_duplicates=duplicates,
                milliseconds={str(percent): round(samples[math.ceil(len(samples) * percent / 100) - 1], 3)
                                                for percent in (50, 95, 99)})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('wan', 'lan', 'server', 'client', 'nat'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--port', type=int, default=55339)
    parser.add_argument('--count', type=int, default=300)
    parser.add_argument('--interval', type=float, default=0.01)
    parser.add_argument('--tos', type=int, choices=range(256), default=0)
    parser.add_argument('--initial-tos', type=int, choices=range(256))
    parser.add_argument('--client-tos', type=int, choices=range(256), default=0)
    parser.add_argument('--ecn-cycle', action='store_true',
                        help='cycle ECN per packet after warmup, uplink 0/1/2/3 and downlink 2/3/0/1')
    parser.add_argument('--cold-ecn', action='store_true',
                        help='cycle ECN on separate UDP tuples without warmup (4..128 packets)')
    parser.add_argument('--alternate-dscp', type=int, choices=range(64), metavar='0..63',
                        help='use a second DSCP for every other four-packet ECN cycle in both directions')
    parser.add_argument('--initial-client-tos', type=int, choices=range(256),
                        help='uplink TOS during warmup (defaults to --client-tos)')
    args = parser.parse_args()
    if sys.platform != 'darwin':
        parser.error('This probe uses macOS IP_BOUND_IF')
    if args.count < 1 or not 0 < args.port <= 65535 or not 0 <= args.interval < math.inf:
        parser.error('Invalid count, port or interval')
    if args.cold_ecn and (args.ecn_cycle or args.initial_client_tos is not None or args.initial_tos is not None or
                          not 4 <= args.count <= 128 or args.count % 4):
        parser.error('Cold ECN needs a multiple of four from 4 to 128 and no warmup options')
    if args.alternate_dscp is not None and (not (args.ecn_cycle or args.cold_ecn) or args.count % 8 or
                                            args.alternate_dscp in (args.client_tos >> 2, args.tos >> 2)):
        parser.error('Alternate DSCP needs an ECN cycle, a distinct DSCP and a multiple of eight packets')
    if args.initial_tos is None:
        args.initial_tos = 0
    print(json.dumps(cold_ecn(args) if args.cold_ecn else measure(args)))
