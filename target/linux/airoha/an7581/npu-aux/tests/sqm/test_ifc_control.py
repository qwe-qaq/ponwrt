#!/usr/bin/env python3
"""Verify installed LuCI RPC against a fast neighbour and a short target burst."""
import json
import threading
import time
from test_ifc_live import check, endpoint, remote, status


def observe():
    return json.loads(remote('ubus call luci.airoha_npu getSqmStatus'))['ifc_observer']


def main():
    before = status()
    check(before['ready'] and not before['active'] and not before['isolated'], before)
    cfg = remote('devmem 0x1fb50200 32')
    check(not int(cfg, 16) & 1, cfg)
    stop = threading.Event()
    counts = [0, 0]
    errors = []
    start = None
    with endpoint('en6', '10.10.10.10', 47601) as target, \
            endpoint('en6', '10.10.10.10', 47603) as other, \
            endpoint('en4', '10.10.20.2', 47611) as server:
        def pump():
            try:
                while not stop.is_set():
                    elapsed = time.monotonic() - start if start else -1
                    i = 0 if 3 <= elapsed < 3.35 or 6 <= elapsed < 10 else 1
                    client = (target, other)[i]
                    payload = counts[i].to_bytes(4, 'big') + bytes(1196)
                    client.sendto(payload, server.getsockname())
                    data, peer = server.recvfrom(1500)
                    check(data == payload and peer == ('10.10.20.1', client.getsockname()[1]), 'NAT mismatch')
                    server.sendto(data, peer)
                    check(client.recvfrom(1500) == (payload, server.getsockname()), 'echo mismatch')
                    counts[i] += 1
            except Exception as err:
                errors.append(err)

        worker = threading.Thread(target=pump)
        worker.start()
        rows = []
        try:
            time.sleep(2)
            check(not errors and counts[1] > 100, errors)
            remote('echo 1 >ifc_test')
            start = time.monotonic()
            while time.monotonic() - start < 12:
                row = observe()
                row.update(seconds=round(time.monotonic() - start, 3), echoes=counts[:])
                print(json.dumps(row), flush=True)
                check(not errors and row['active'] and row['failures'] == before['failures'], (errors, row))
                rows.append(row)
                time.sleep(.18)
        finally:
            stop.set()
            worker.join()
            if start:
                remote('echo 0 >ifc_test')
            last = observe()
            check(not last['active'] and not last['isolated'] and last['kbps'] is None and
                  last['failures'] == before['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
        quiet = [r for r in rows if 1 < r['seconds'] < 2.9 and r['decision']]
        check(len(quiet) >= 2 and all(r['kbps'] == 0 for r in quiet), quiet)
        check(any(r['seconds'] < 6 and (r['kbps'] or 0) > 0 for r in rows), 'no burst sample')
        check(all(r['decision'] != 2 for r in rows if r['seconds'] < 6), 'false positive')
        check(any(r['decision'] == 2 for r in rows if 7 < r['seconds'] < 10), 'missed sustained flow')
        check(rows[-1]['decision'] == 1 and rows[-1]['kbps'] == 0 and not errors, rows[-1])
        print(json.dumps(dict(last, restored=True, echoes=counts)))


if __name__ == '__main__':
    main()
