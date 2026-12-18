#!/usr/bin/env python3
"""Exercise TCP ACK-first binding on the HG5585F CT with Darwin endpoints."""
import argparse
from contextlib import contextmanager, ExitStack
import socket
import struct
import subprocess
import time

from test_ifc_live import check, ct_ssh, remote
from test_ifc_policy import IP_BOUND_IF, NAT, WAN, bindings, receive
from test_ifc_tcp import connection_info, tcp_state
from test_sqm_load import CLIENTS, client_address, profile


@contextmanager
def preserve(enabled):
    command = f'''set -e
test "$(cat preserve_ecn ifc_auto audit_dpi_mode | tr -d '\\n')" = 001
trap 'echo 0 >preserve_ecn' EXIT
trap 'exit 1' HUP INT TERM
echo {int(enabled)} >preserve_ecn
test "$(cat preserve_ecn)" = {int(enabled)}
echo ready
read -t 30 request || exit 2'''
    with subprocess.Popen(ct_ssh(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as proc:
        check(proc.stdout.readline().strip() == 'ready', 'ECN setup failed')
        try:
            yield
        finally:
            proc.communicate('done\n', timeout=5)
            check(remote('cat preserve_ecn').strip() == '0', 'ECN restore failed')
        check(proc.returncode == 0, 'ECN test expired')


def exercise(nic, port, enabled, offer, accept, single_segment=False):
    lan = client_address(nic)
    negotiated = offer and accept
    software = enabled and negotiated
    with ExitStack() as stack:
        def endpoint(interface, address, number, ecn):
            channel = stack.enter_context(socket.socket())
            channel.settimeout(3)
            channel.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
            channel.setsockopt(socket.IPPROTO_TCP, 0x104, int(ecn))
            channel.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            channel.bind((address, number))
            return channel

        listener = endpoint('en4', WAN, port, accept)
        listener.listen(1)
        client = endpoint(nic, lan, 0, offer)
        client.connect((WAN, port))
        peer, address = listener.accept()
        stack.enter_context(peer)
        check(address[0] == NAT, 'unexpected NAT address')
        peer.settimeout(3)
        peer.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
        peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for channel in (peer, client):
            options = struct.unpack_from('=I', connection_info(channel), 4)[0]
            check(bool(options & 8) == negotiated, ('ECN negotiation', offer, accept, options))
        source = client.getsockname()[1]
        query = (f'conntrack -L -p tcp -s {lan} -d {WAN} --sport {source} --dport {port} 2>/dev/null; '
                 f"grep -F '{WAN}:{port}' bind || :")
        for stage, (sender, receiver) in enumerate(((client, peer), (peer, client))):
            count, size = (160, 1200) if stage == 0 else (16, 8192)
            if single_segment:
                count, size = 300, 1200
            for seq in range(count):
                data = struct.pack('!HH', stage, seq) * (size // 4)
                try:
                    sender.sendall(data)
                    receive(receiver, data)
                except socket.timeout:
                    print(nic, port, stage, seq, tcp_state(sender, receiver), remote(query), flush=True)
                    raise
                time.sleep(.002)
            flow, *lines = remote(query).splitlines()
            rows = bindings(lines, source, address[1], port, lan)
            print(nic, port, enabled, offer, accept, stage, 'BND', sorted(rows),
                  'HW', '[HW_OFFLOAD]' in flow, 'SW', '[OFFLOAD]' in flow, flush=True)
            if software:
                check(not rows and '[OFFLOAD]' in flow and '[HW_OFFLOAD]' not in flow,
                      'negotiated ECN reached hardware')
            else:
                check(set(rows) == {'up', 'down'} and '[HW_OFFLOAD]' in flow,
                      'missing control bindings')


def run(nic, single_segment):
    before = profile()
    port = 55890 if nic == 'en6' else 55900
    try:
        for enabled in (False, True):
            with preserve(enabled):
                for offer, accept in ((False, False), (True, False), (False, True), (True, True)):
                    exercise(nic, port, enabled, offer, accept, single_segment)
                    port += 1
    finally:
        check(profile() == before, 'CT profile changed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('--single-segment', action='store_true',
                        help='send one 1200-byte record at a time in both directions')
    run(**vars(parser.parse_args()))
