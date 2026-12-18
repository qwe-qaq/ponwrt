import argparse
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'experiments/pce-dpi'))
from pce_dpi_decode import decode


def ssh(command):
    return subprocess.run(['ssh', 'root@10.10.10.1', command], check=True,
                          capture_output=True).stdout


def restore_snapshot(snapshot):
    if snapshot['mode'] & 0x200:
        index = snapshot['foe_hash']
        assert 0 <= index < 16384
        base = 0x1fb50c00 if index < 8192 else 0x1fb51c00
        read_commands = [f'devmem {base + 0x31c:#x} 32 {(index << 8) | 1:#x}']
        read_commands += [f'devmem {base + 0x320 + word * 4:#x} 32' for word in range(20)]
        current = [int(value, 16) for value in ssh('\n'.join(read_commands)).split()]
        before = [int(value, 16) for value in snapshot['foe_before']]
        if current[1:4] == before[1:4] and (current[0] >> 28) & 3 == 2:
            current[10] = (current[10] & ~0x80) | (before[10] & 0x80)
            write_commands = [f'devmem {base + 0x320 + word * 4:#x} 32 {value:#x}'
                              for word, value in enumerate(current)]
            write_commands.append(f'devmem {base + 0x31c:#x} 32 {(index << 8) | 3:#x}')
            write_commands.append(f'devmem {base + 0x31c:#x} 32')
            ssh('\n'.join(write_commands))
    commands = ['set -e', f'devmem 0x1fb50200 32 {int(snapshot["original"][0], 16) & ~1:#x}']
    for bank in range(3):
        pages = snapshot['tcam'][bank] if bank < 2 else snapshot['action']
        for page, values in enumerate(pages):
            count = 2 if bank < 2 else [2, 3, 1][page]
            for word, value in enumerate(values[:count]):
                commands.append(f'devmem {0x1fb50210 + word * 4:#x} 32 {value:#x}')
            commands.append(f'devmem 0x1fb50204 32 {(50 << 16) | (page << 8) | (bank << 4) | 3:#x}')
            commands.append('devmem 0x1fb50204 32')
    for address, value in zip([0x1fb501f4, 0x1fb50428, 0x1fb51428, 0x1fb50200],
                              snapshot['original'][1:4] + snapshot['original'][:1]):
        commands.append(f'devmem {address:#x} 32 {value}')
    return ssh('\n'.join(commands))


def trial(output, source_port):
    stop = threading.Event()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex('en4'))
    server.bind(('10.10.20.2', 53535))
    server.settimeout(.1)
    peers = set()

    def echo():
        while not stop.is_set():
            try:
                packet, peer = server.recvfrom(4096)
                peers.add(peer)
                server.sendto(packet, peer)
            except socket.timeout:
                pass

    thread = threading.Thread(target=echo)
    thread.start()
    result = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex('en6'))
            client.bind(('10.10.10.10', source_port))
            client.settimeout(.3)

            def query(count):
                replies = 0
                for index in range(count):
                    packet = b'npu-pce-dpi-bound-test' + index.to_bytes(2, 'big')
                    client.sendto(packet, ('10.10.20.2', 53535))
                    try:
                        response, peer = client.recvfrom(4096)
                        if response == packet:
                            replies += 1
                    except socket.timeout:
                        pass
                    time.sleep(.015)
                return replies

            result['warmup_replies'] = query(120)
            entries = ssh('cat /sys/kernel/debug/ppe/bind').decode()
            (output / 'bound-foe-before.txt').write_text(entries)
            target = f'BND IPv4 5T orig=10.10.10.10:{source_port}->10.10.20.2:53535'
            matching = [line for line in entries.splitlines() if target in line]
            assert len(matching) == 1, entries
            index = int(matching[0].split()[0], 16)
            result['foe_slot'] = index
            print('warmup:', result, flush=True)
            for name, mode, count in [('bound-ifc-mib', 0x500, 6),
                                      ('bound-foe', (index << 16) | 0x700, 6),
                                      ('bound-foe-only', (index << 16) | 0xb00, 6),
                                      ('bound-forcecpu', 0x501, 1)]:
                try:
                    (output / (name + '-interrupts-before.txt')).write_bytes(ssh('cat /proc/interrupts'))
                    ssh(f'echo "run 5 84420000 {mode:x}" > /sys/kernel/debug/airoha_npu_aux/ctrl')
                    time.sleep(.1)
                    active = decode(ssh('dd if=/sys/kernel/debug/airoha_npu_aux/shm bs=8192 count=1 2>/dev/null'))
                    assert active['state'] == 2 and not active['error'] and not active['foe_error'], active
                    result[name + '_replies'] = query(count)
                    (output / (name + '-active.bin')).write_bytes(ssh(
                        'dd if=/sys/kernel/debug/airoha_npu_aux/shm bs=8192 count=1 2>/dev/null'))
                finally:
                    ssh('echo "stop 5" > /sys/kernel/debug/airoha_npu_aux/ctrl')
                    time.sleep(.1)
                    data = ssh('dd if=/sys/kernel/debug/airoha_npu_aux/shm bs=8192 count=1 2>/dev/null')
                    (output / (name + '-stopped.bin')).write_bytes(data)
                    decoded = decode(data)
                    (output / (name + '-stopped.json')).write_text(json.dumps(decoded, indent=2))
                    if decoded['state'] != 4 or decoded['restored'] != 1:
                        (output / (name + '-recovery.txt')).write_bytes(restore_snapshot(decoded))
                        raise RuntimeError('Probe fault; FE/IFC/CDM restored from host snapshot')
                    assert decoded['original'] == decoded['after'], decoded
                    assert decoded['restored'] == 1 and not decoded['foe_error'], decoded
                    result[name + '_captured'] = decoded['captured']
                    (output / (name + '-interrupts-after.txt')).write_bytes(ssh('cat /proc/interrupts'))
                print(name, result, flush=True)
            result['restored_replies'] = query(3)
            result['server_peers'] = sorted(peers)
            (output / 'bound-foe-after.txt').write_bytes(ssh(
                'cat /sys/kernel/debug/ppe/bind; cat /sys/kernel/debug/airoha_npu_aux/status'))
    finally:
        stop.set()
        thread.join()
        server.close()
        (output / 'bound-result.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output', type=Path)
    parser.add_argument('--source-port', type=int, default=55303)
    arguments = parser.parse_args()
    arguments.output.mkdir(parents=True, exist_ok=True)
    trial(arguments.output, arguments.source_port)
