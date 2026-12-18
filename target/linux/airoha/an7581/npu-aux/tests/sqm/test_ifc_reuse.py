#!/usr/bin/env python3
"""CT: classify, wait for conntrack and FOE expiry, then reuse the exact UDP tuple."""
import argparse
from contextlib import nullcontext
import json
import time

from test_ifc_auto import pressure, traffic
from test_ifc_live import check, remote, status
from test_ifc_policy import bindings
from test_ifc_udp_policy import classify


def run(port):
    server = 47769
    cfg = remote('devmem 0x1fb50200 32')
    base = status()
    check(base['ready'] and not int(cfg, 16) & 1 and not any(
        base[k] for k in ('active', 'arming', 'isolated')), base)
    start = time.monotonic()
    gen = None

    def absent():
        return not remote(f"grep -F 'src=10.10.10.10 dst=10.10.20.2 sport={port} dport={server} ' "
                          "/proc/net/nf_conntrack || :; grep ' BND .*10[.]10[.]20[.]2:47769' entries || :").strip()

    def sample(phase, flow):
        nonlocal gen
        time.sleep(.25)
        raw = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                     "{ grep ' BND .*10[.]10[.]20[.]2:47769' entries || :; }")
        flags, report, *lines = raw.splitlines()
        row = {k: int(v) for k, v in (item.split('=') for item in flags.split())}
        sqm = json.loads(report)['sqm']
        if gen is None:
            gen = sqm['config_gen']
        check(sqm['active'] and not sqm['game_active'] and not sqm['auto_demote_en'] and
              (sqm['ul_kbps'], sqm['dl_kbps']) == (20000, 300000) and
              sqm['config_gen'] == sqm['active_gen'] == gen and not sqm['meter_pending'] and
              not sqm['meter_prog_fail'] and not sqm['foe_rewrite_fail'], 'SQM profile changed')
        check(not flow[3] and flow[2] and flow[2][0][1] == port, 'changed NAT or echo error')
        pair = bindings(lines, port, port, server)
        row.update(phase=phase, elapsed=round(time.monotonic()-start, 3), pair=pair,
                   tx=sqm['wan_tx_kbps'], pressure=pressure(sqm, 'up'), replies=flow[1][2])
        print(json.dumps(row), flush=True)
        check(row['ready'] and not row['isolated'] and row['failures'] == base['failures'] and
              row['rejected'] == base['rejected'], 'IFC failure')
        return row

    check(absent(), 'test tuple still present')
    for first in (True, False):
        if not first:
            while not absent():
                check(time.monotonic() - start < 250, 'no natural expiry within policy lifetime')
                time.sleep(2)
            print(json.dumps(dict(expired=time.monotonic() - start)), flush=True)
        with (classify(port, 3008, 3, server=server) if first else nullcontext()) as confirm:
            with traffic(port, bytes.fromhex('4100000023') if first else b'', server) as flow:
                prev = None
                for _ in range(16):
                    pair = sample('warmup', flow)['pair']
                    if len(pair) == 2 and pair == prev and all(not b['dpi'] and (b['qid'], b['meter']) == (3, 127)
                                                               for b in pair.values()):
                        break
                    prev = pair
                else:
                    raise RuntimeError('no stable hardware binding')
                if first:
                    confirm()
                    original = pair
                else:
                    check(all(pair[d] != original[d] for d in pair), 'old hardware generation')
                remote('echo 13 >ifc_test')
                try:
                    flow[0].set()
                    hits = 0
                    for _ in range(25):
                        r = sample('classified' if first else 'reuse', flow)
                        check(r.get('scheduler') == 1 and r['pair'].get('down') == pair['down'], 'lost reverse')
                        if first:
                            check(r['pair'] == pair and not r['active'] and not r['eligible'], 'lost explicit Q3')
                            hits += int(r['pressure'])
                            if hits >= 7:
                                break
                        elif (r['pressure'] and r['active'] and r['migrated'] and r['seq'] == r['ack'] and
                              r['decision'] == 2 and r['kbps'] >= 10000 and r['qid'] == 1 and 'up' in r['pair']):
                            b = r['pair']['up']
                            check((b['qid'], b['meter']) == (1, 66) and b['slot'] != pair['up']['slot'], 'bad queue')
                            check(time.monotonic() - start < 290, 'policy expired by TTL')
                            break
                    else:
                        raise RuntimeError('missing pressure or reused flow not selected')
                finally:
                    remote('echo 0 >ifc_test')
                    last = status()
                    check(not last['active'] and not last['arming'] and not last['isolated'] and
                          last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
    print(json.dumps(dict(passed=True, port=port, elapsed=time.monotonic()-start)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int, choices=range(47830, 47860))
    run(**vars(parser.parse_args()))
