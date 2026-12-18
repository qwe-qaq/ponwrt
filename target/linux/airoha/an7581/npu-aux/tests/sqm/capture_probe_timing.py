#!/usr/bin/env python3
"""Record only CT Wi-Fi game probe timestamps for analyze_probe_timing.py --ap."""
import argparse
import json
import socket
import struct
import subprocess

from test_ifc_live import ct_ssh
from test_ifc_policy import WAN
from test_sqm_load import client_address


def probe_filter(lan, port):
    return (f'ip and host {lan} and host {WAN} and ip[0] = 0x45 and '
            f'((udp and port {port} and port {port + 1000} and udp[8:4] = 0x75007300 '
            f'and udp[12] = 0x73 and udp[13:2] = {port}) or '
            f'(icmp and (icmp[0] = 8 or icmp[0] = 0) and icmp[4:2] = {port} '
            'and icmp[8:4] = 0x63742d73 and icmp[12:4] = 0x716d2d65 and icmp[16:4] = 0x63686f2d))')


def events(data, lan, port, *, peer=WAN, include_id=False):
    if len(data) < 24 or data[:4] != b'\xd4\xc3\xb2\xa1' or struct.unpack_from('<I', data, 20)[0] != 1:
        raise ValueError('expected a CT Ethernet capture with microsecond timestamps')
    outgoing = socket.inet_aton(lan) + socket.inet_aton(peer)
    incoming = outgoing[4:] + outgoing[:4]
    offset = 24
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError('incomplete probe record header')
        seconds, micros, size, original = struct.unpack_from('<4I', data, offset)
        offset += 16
        frame = data[offset:offset + size]
        offset += size
        if len(frame) != size or not 54 <= size <= original or micros >= 1000000:
            raise ValueError('invalid probe record')
        if frame[12:15] != b'\x08\x00\x45' or frame[26:34] not in (outgoing, incoming):
            continue
        request = frame[26:34] == outgoing
        if frame[23] == socket.IPPROTO_UDP:
            endpoints = (port, port + 1000) if request else (port + 1000, port)
            if struct.unpack_from('!HH', frame, 34) != endpoints or frame[42:47] != b'u\0s\0s':
                continue
            proto = 'udp'
            token, seq = struct.unpack('!HH', frame[47:51])
        elif frame[23] == socket.IPPROTO_ICMP:
            if frame[34] != (8 if request else 0) or frame[42:54] != b'ct-sqm-echo-':
                continue
            proto = 'icmp'
            token, seq = struct.unpack('!HH', frame[38:42])
        else:
            continue
        if token == port:
            event = dict(port=port, proto=proto, seq=seq, edge='in' if request else 'out',
                         ts_us=seconds * 1000000 + micros)
            if include_id:
                event['ip_id'] = int.from_bytes(frame[18:20], 'big')
            yield event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    args = parser.parse_args()
    lan = client_address('en0')
    command = ("timeout -s INT 18 tcpdump -p -n -i phy1-ap0 -s 64 -c 2048 -U -w - "
               f"'{probe_filter(lan, args.port)}'")
    result = subprocess.run(ct_ssh(command), stdout=subprocess.PIPE, timeout=25, check=True)
    rows = list(events(result.stdout, lan, args.port))
    if not rows:
        raise RuntimeError('no matching CT probes on phy1-ap0')
    for row in rows:
        print(json.dumps(row))


if __name__ == '__main__':
    main()
