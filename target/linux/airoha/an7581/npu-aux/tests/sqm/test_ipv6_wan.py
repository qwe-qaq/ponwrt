#!/usr/bin/env python3
"""Exercise a single translated UDP pair on CT without a delegated prefix."""
import argparse
from contextlib import contextmanager
import ipaddress
import socket
import struct
import subprocess
import time

from test_ifc_live import check, ct_ssh, remote
from test_sqm_load import CLIENTS, profile


def router_address(interface, scope):
    text = remote(f'ip -6 -o addr show dev {interface} scope {scope}')
    line, = text.splitlines()
    return ipaddress.IPv6Interface(line.split()[3])


def host_address(interface, network):
    text = subprocess.check_output(['ifconfig', interface], text=True, timeout=3)
    for line in text.splitlines():
        fields = line.split()
        if fields[:1] != ['inet6'] or set(fields) & {'temporary', 'tentative', 'deprecated'}:
            continue
        address = ipaddress.IPv6Address(fields[1].split('%')[0])
        if address in network:
            return address
    raise RuntimeError(f'no stable address on {interface} in the CT prefix')


@contextmanager
def mapping(lan, target, wan, router, source, dest, test_timeout):
    flow = f'-f ipv6 -p udp -s {lan} -d {target} --sport {source} --dport {dest}'
    state = f'''set -e
test -z "$(ip -6 route show exact {wan}/128)"
test -z "$(conntrack -L {flow} 2>/dev/null)"
if nft list table ip6 sqm_ct_udp6 >/dev/null 2>&1; then exit 1; fi
test -z "$(uci changes)"
sha256sum /etc/config/network /etc/config/wireless /etc/config/firewall /etc/config/airoha_npu_audit
'''
    before = remote(state)
    script = f'''set -e
command -v conntrack >/dev/null
ip -6 route add {wan}/128 dev lan4 metric 529 expires 30
installed=0
cleanup() {{
    set +e
    if [ "$installed" = 1 ]; then
        nft delete table ip6 sqm_ct_udp6
        conntrack -D {flow} >/dev/null 2>&1
    fi
    ip -6 route del {wan}/128 dev lan4 metric 529
}}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
nft -f - <<'EOF'
create table ip6 sqm_ct_udp6
add chain ip6 sqm_ct_udp6 rx {{ type nat hook prerouting priority -101; }}
add rule ip6 sqm_ct_udp6 rx iifname "br-lan" ip6 saddr {lan} ip6 daddr {target} udp sport {source} udp dport {dest} dnat to {wan}
add chain ip6 sqm_ct_udp6 tx {{ type nat hook postrouting priority 99; }}
add rule ip6 sqm_ct_udp6 tx oifname "lan4" ip6 saddr {lan} ip6 daddr {wan} udp sport {source} udp dport {dest} snat to {router}
EOF
installed=1
echo ready
read -t 15 request || exit 42
conntrack -L {flow} 2>/dev/null | grep -oE 'packets=[0-9]+|HW_OFFLOAD|OFFLOAD|ASSURED'
grep 'IPv6 5T' bind | grep ':{dest}' | grep -c ':{source}' || :
'''
    try:
        with subprocess.Popen(ct_ssh(script), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as proc:
            try:
                check(proc.stdout.readline().strip() == 'ready', 'CT mapping failed')
                yield
            finally:
                output, _ = proc.communicate('finish\n', timeout=18)
            check(proc.returncode == (42 if test_timeout else 0), ('CT mapping exit', proc.returncode))
            if not test_timeout:
                print('conntrack and PPE pair count', output.splitlines())
    finally:
        check(remote(state) == before, 'CT cleanup or configuration mismatch')


def configure(channel, interface, address, port):
    channel.setsockopt(socket.IPPROTO_IPV6, 125, socket.if_nametoindex(interface))
    channel.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
    channel.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 64)
    channel.bind((str(address), port))
    channel.settimeout(2)


def receive(channel, payload, address, port):
    message, control, flags, peer = channel.recvmsg(1500, 128)
    check(message == payload and not flags, 'UDP payload mismatch or truncation')
    check(peer[:2] == (str(address), port), 'unexpected IPv6 peer')
    hops = [struct.unpack('=i', raw)[0] for level, kind, raw in control
            if level == socket.IPPROTO_IPV6 and kind == socket.IPV6_HOPLIMIT]
    check(hops == [63], ('expected one routed hop', hops))
    return peer


def run(nic, test_timeout=False):
    before = profile()
    target = router_address('br-lan', 'global')
    uplink = router_address('lan4', 'global')
    router = router_address('lan4', 'link').ip
    lan = host_address(nic, target.network)
    wan = host_address('en4', uplink.network)
    source = 47639 if nic == 'en6' else 47640
    dest = source + 1000
    session = mapping(lan, target.ip, wan, router, source, dest, test_timeout)
    if test_timeout:
        with session:
            time.sleep(16)
        check(profile() == before, 'CT profile changed')
        print(nic, 'CT timer expired and removed the test route and mapping')
        return
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client, \
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as server:
        configure(client, nic, lan, source)
        configure(server, 'en4', wan, dest)
        with session:
            for seq in range(300):
                payload = struct.pack('!I', seq) + bytes(1448)
                client.sendto(payload, (str(target.ip), dest))
                peer = receive(server, payload, router, source)
                server.sendto(payload, peer)
                receive(client, payload, target.ip, dest)
                time.sleep(.005)
    check(profile() == before, 'CT profile changed')
    print(nic, 'CT lan4 en4 IPv6 NAT, 300 round trips, 1500 bytes, hop limit 63 each way')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('--test-timeout', action='store_true')
    args = parser.parse_args()
    run(args.nic, args.test_timeout)
