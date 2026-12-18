#!/usr/bin/env python3
"""Observe a single CT test tuple before, during and after an IFC lease."""
import argparse
import json
import re
import subprocess
import threading
import time

from sqm_path_probe import endpoint


def verify(frames, direction, delta, counts):
    if counts[0] != counts[1] or not 0 < delta[1] <= counts[0] or \
            delta != [386 * delta[1], delta[1], 0, 0]:
        raise ValueError('echo, packet length or negative control failed')
    phases = []
    for frame in frames:
        if not phases or phases[-1][0]['ifc'] != frame['ifc']:
            phases.append([])
        phases[-1].append(frame)
    if [phase[0]['ifc'] for phase in phases] != [0, 1, 0]:
        raise ValueError('missing or repeated IFC transition')
    for side in ('up', 'down'):
        identities = []
        for phase in phases:
            stable = []
            for frame in phase[1:]:
                rows = [row for row in frame['rows'] if row[1] == side]
                if len(rows) != 1 or not rows[0][5]:
                    raise ValueError(f'{side}: missing generation or ambiguous binding')
                if not rows[0][6]:
                    raise ValueError(f'{side}: invalid Ethernet rewrite')
                stable.append(rows[0])
            if len(stable) < 2 or stable[0][2] == stable[-1][2] or \
                    len({(row[0], row[5]) for row in stable}) != 1:
                raise ValueError(f'{side}: unstable or idle binding')
            identities.append((stable[0][0], stable[0][5]))
        if side == direction:
            if len(set(identities)) != 3 or identities[0][0] == identities[1][0] or \
                    identities[1][0] == identities[2][0]:
                raise ValueError('binding identity reused across migration')
        elif len(set(identities)) != 1:
            raise ValueError('reverse binding changed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=['up', 'down', 'dpi'])
    parser.add_argument('--stress', action='store_true')
    args = parser.parse_args()
    port = 8443 if args.direction == 'dpi' else 47611
    frames = []
    ssh = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=4',
           '-B', 'en6', '-b', '10.10.10.10', 'root@10.10.10.1']

    def remote(cmd):
        return subprocess.check_output(ssh + [cmd], text=True, timeout=6)

    assert_board = 'test "$(cat /tmp/sysinfo/board_name)" = fiberhome,hg5585f-ct'
    baseline = remote(assert_board + ' && /tmp/ct-measure').splitlines()[-1].split()[1:]
    if args.direction == 'dpi':
        before = remote("airoha-npu-audit status | grep '^RX16='")
        clears = int(re.search(r'clears=(\d+)', before)[1])
    initial = int(remote('devmem 0x1fb50200 32'), 16)
    stop = threading.Event()
    counts = [0, 0]
    errors = []
    start = time.monotonic()
    with endpoint('en6', '10.10.10.10', 47601) as client, \
            endpoint('en4', '10.10.20.2', port) as server:
        def pump():
            try:
                while not stop.is_set():
                    payload = counts[0].to_bytes(4, 'big') + bytes(316)
                    client.sendto(payload, server.getsockname())
                    counts[0] += 1
                    packet, peer = server.recvfrom(512)
                    if packet != payload or peer != ('10.10.20.1', 47601):
                        raise ValueError('NAT endpoint or sequence mismatch')
                    server.sendto(packet, peer)
                    if client.recvfrom(512) != (payload, server.getsockname()):
                        raise ValueError('echo mismatch')
                    counts[1] += 1
                    time.sleep(.004)
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=pump)
        worker.start()
        proc = None
        try:
            for i in range(12 if args.stress else 22):
                if errors:
                    raise errors[0]
                if i == (3 if args.stress else 4):
                    flag = '--measure' if args.direction == 'up' else '--' + args.direction
                    duration = 5 if args.stress else 8
                    proc = subprocess.Popen(ssh + [assert_board +
                        f' && timeout {duration} /tmp/ct-measure ' + flag],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                time.sleep(.8)
                if args.stress:
                    remote('for pass in 1 2; do cat /sys/kernel/debug/ppe/entries >/dev/null || exit 1; done')
                data = remote("devmem 0x1fb50200 32; airoha-npu-audit status | grep '^RX16='; "
                              f"grep -E ' BND .*10[.]10[.]20[.]2:{port}( |->)' "
                              "/sys/kernel/debug/ppe/entries || :")
                cfg, status, *lines = data.splitlines()
                rows = []
                for line in lines:
                    if '10.10.10.10:47601' not in line:
                        continue
                    ib1 = int(re.search(r'ib1=(\w+)', line)[1], 16)
                    word = int(re.search(r'data=(\w+)', line)[1], 16)
                    generation = re.search(r'\bbind_gen=(\d+)', line)
                    valid = bool(re.search(r'etype=(0800|8010) ', line)) and \
                        '00:00:00:00:00:00' not in line
                    rows.append([line.split()[0], 'up' if 'orig=10.10.10.' in line else 'down',
                                 ib1 & 32767, bool(word & 128), (word >> 8) & 7,
                                 generation[1] if generation else None, valid])
                frames.append(dict(seconds=round(time.monotonic()-start, 3),
                                   ifc=int(cfg, 16) & 1, counts=counts[:], rows=rows,
                                   audit=list(map(int, re.match(r'RX16=(\d+) clears=(\d+)', status).groups()))))
                print(json.dumps(frames[-1]), flush=True)
        finally:
            stop.set()
            worker.join()
            if proc:
                out, err = proc.communicate(timeout=12)
                if proc.returncode or 'result=0 ' not in err or \
                        int(remote('devmem 0x1fb50200 32'), 16) != initial:
                    raise RuntimeError(err)
                samples = [line.split() for line in out.splitlines()]
                final = remote(assert_board + ' && /tmp/ct-measure').splitlines()
                end = final[-1].split()[1:]
                if baseline != samples[0][1:] or end != final[-2].split()[1:]:
                    raise ValueError('unexpected counter activity outside IFC lease')
                delta = [int(last)-int(first) for last, first in zip(end, baseline)]
                tail = [int(last)-int(previous) for last, previous in zip(end, samples[-1][1:])]
                print(json.dumps(dict(delta=delta, tail=tail, restored=True, counts=counts)))
        if errors:
            raise errors[0]
        verify(frames, 'down' if args.direction == 'down' else 'up', delta, counts)
        if args.direction == 'dpi':
            if any(frame['audit'][1] != clears + 1 or
                   any(row[3] for row in frame['rows'] if row[1] == 'up')
                   for frame in frames):
                raise ValueError('expected exactly one completed DPI sample on an isolated CT')


if __name__ == '__main__':
    main()
