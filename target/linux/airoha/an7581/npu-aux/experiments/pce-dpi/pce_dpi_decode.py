import argparse
import ipaddress
import json
import struct
from pathlib import Path


def decode(data):
    def words(offset, count):
        return list(struct.unpack_from('<' + 'I' * count, data, offset))

    header = words(0, 10)
    result = dict(zip(['magic', 'version', 'bytes', 'state', 'error', 'mode',
                      'polls', 'elapsed_ms', 'captured', 'restored'], header))
    assert header[0] == 0x50434532, header
    result['original'] = [hex(value) for value in words(40, 5)]
    result['after'] = [hex(value) for value in words(60, 5)]
    result['tcam'] = [[words(80 + bank * 72 + page * 8, 2)
                       for page in range(9)] for bank in range(2)]
    result['action'] = [words(224 + page * 12, 3) for page in range(3)]
    result['acnt_before'] = words(260, 4)
    result['acnt_now'] = words(276, 4)
    result['rings'] = []
    for number in range(2):
        offset = 292 + number * 132
        values = words(offset, 13)
        ring = dict(zip(['base', 'size', 'cpu', 'dma', 'ctrl', 'index',
                         'captured', 'current_dma'], values[:8]))
        ring['status'] = [hex(value) for value in values[8:]]
        ring['irq'] = [[hex(value) for value in words(offset + 52 + bank * 20, 5)]
                       for bank in range(4)]
        result['rings'].append(ring)
    events = []
    for index in range(16):
        offset = 556 + index * 248
        values = words(offset, 14)
        if not values[0]:
            continue
        event = dict(zip(['sequence', 'qdma', 'index', 'length', 'msg0', 'msg1',
                          'crsn', 'sport', 'src_ip', 'dst_ip', 'src_port',
                          'dst_port', 'proto', 'ip_offset'], values))
        for field in ['src_ip', 'dst_ip']:
            event[field] = str(ipaddress.IPv4Address(event[field]))
        event['raw'] = data[offset + 56:offset + 120].hex()
        event['qname'] = data[offset + 120:offset + 248].split(b'\0')[0].decode('ascii')
        events.append(event)
    result['events'] = sorted(events, key=lambda event: event['sequence'])
    if header[2] >= 4692:
        result['foe_hash'], result['foe_error'] = words(4524, 2)
        result['foe_before'] = [hex(value) for value in words(4532, 20)]
        result['foe_after'] = [hex(value) for value in words(4612, 20)]
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('shm', type=Path)
    arguments = parser.parse_args()
    print(json.dumps(decode(arguments.shm.read_bytes()), indent=2))
