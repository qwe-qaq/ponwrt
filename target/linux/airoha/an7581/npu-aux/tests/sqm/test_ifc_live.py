#!/usr/bin/env python3
"""Opt-in HG5585F-CT debugfs test. Never run with the direct IFC probe."""
import argparse
import json
import subprocess
import threading
import time

from sqm_path_probe import endpoint


def ct_ssh(cmd):
    return ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=4',
            '-B', 'en6', '-b', '10.10.10.10', 'root@10.10.10.1',
            'test "$(cat /tmp/sysinfo/board_name)" = fiberhome,hg5585f-ct && '
            'cd /sys/kernel/debug/ppe && ' + cmd]


def remote(cmd):
    return subprocess.check_output(ct_ssh(cmd), text=True, timeout=6)


def status():
    return dict((key, int(value)) for key, value in
                (word.split('=') for word in remote('cat ifc_status').split()))


def check(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    parser.add_argument('--expire', action='store_true')
    args = parser.parse_args()
    before = status()
    check(before['ready'] and not before['isolated'] and not before['active'], before)
    cfg = remote('devmem 0x1fb50200 32')
    check(not int(cfg, 16) & 1, cfg)
    stop = threading.Event()
    fast = threading.Event()
    errors = []
    counts = [0, 0]
    with endpoint('en6', '10.10.10.10', 47601) as client, endpoint('en4', '10.10.20.2', 47611) as server:
        def pump():
            try:
                while not stop.is_set():
                    payload = counts[0].to_bytes(4, 'big') + bytes(1196)
                    client.sendto(payload, server.getsockname())
                    counts[0] += 1
                    data, peer = server.recvfrom(1500)
                    check(data == payload and peer == ('10.10.20.1', 47601), 'unexpected NAT or payload')
                    server.sendto(data, peer)
                    check(client.recvfrom(1500) == (payload, server.getsockname()), 'bad echo')
                    counts[1] += 1
                    if not fast.is_set():
                        time.sleep(.005)
            except Exception as err:
                errors.append(err)

        thread = threading.Thread(target=pump)
        thread.start()
        owned = False
        bulk = released = False
        try:
            time.sleep(3)
            check(counts[1] > 100 and not errors, errors)
            command = 'echo %d >ifc_test' % (1 if args.direction == 'up' else 2)
            remote(command)
            owned = True
            start = time.monotonic()
            remote('if ' + command + ' 2>/dev/null; then exit 1; fi')
            while True:
                elapsed = time.monotonic() - start
                if elapsed > 6:
                    fast.clear()
                elif elapsed > 1:
                    fast.set()
                time.sleep(.38)
                row = status()
                print(json.dumps(dict(row, echoes=counts[1], seconds=round(time.monotonic()-start, 3))), flush=True)
                check(not errors and row['failures'] == before['failures'] and not row['isolated'], (errors, row))
                if not row['active']:
                    check(args.expire and time.monotonic()-start >= 15, 'early exit')
                    owned = False
                    break
                check(elapsed < 18, 'timeout missing')
                if row['decision'] == 2 and row['kbps'] >= 10000:
                    bulk = True
                if elapsed > 7 and bulk and row['decision'] == 1 and 0 < row['kbps'] <= 5000:
                    released = True
                if not args.expire and elapsed > 10:
                    break
        finally:
            stop.set()
            thread.join()
            if owned:
                remote('echo 0 >ifc_test')
            end = status()
            check(not end['active'] and not end['isolated'] and end['failures'] == before['failures']
                  and remote('devmem 0x1fb50200 32') == cfg, end)
        check(bulk and released and not errors and counts[0] == counts[1], (bulk, released, errors, counts))
        print(json.dumps(dict(end, restored=True, counts=counts, direction=args.direction, expired=args.expire)))


if __name__ == '__main__':
    main()
