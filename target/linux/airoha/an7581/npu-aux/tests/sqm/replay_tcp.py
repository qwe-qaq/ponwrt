#!/usr/bin/env python3
"""Replay only complete TCP rate runs, with independently checked raw counters."""
import json
from pathlib import Path
import subprocess
import sys

from test_ifc_tcp import check, raw


def intervals(rows):
    outcome = rows[-1]
    check(outcome.get('passed') and outcome['restored'], 'incomplete run')
    ack, data = outcome['windows']
    check(ack['packets'] > 0 and ack['payload'] == 0, 'missing ACK calibration')
    # Older traces have no endpoint option metadata. Accept their measured
    # timestamped framing only. A padded ACK cannot calibrate data segments.
    options = rows[0].get('options', [1, 1])
    check(len(options) == 2 and (options[0] & 1) == (options[1] & 1), 'option mismatch')
    overhead, ack_cost = (90, 90) if options[0] & 1 else (78, 84)
    check(ack['octets'] == ack_cost * ack['packets'], 'ACK framing mismatch')
    check(data['octets'] == data['payload'] + data['packets'] * overhead,
          'payload mismatch')
    endpoints = [r for r in rows if 'delivered' in r]
    check(len(endpoints) == 1, 'missing TCP endpoint sample')
    flow = endpoints[0]
    src, dst = flow['sender'], flow['receiver']
    check(src['tx_packets'] == dst['rx_packets'] == data['packets'] and
          src['tx_bytes'] == dst['rx_bytes'] == flow['delivered'] == data['payload'] and
          not src['retransmit_packets'] and not dst['out_of_order_bytes'], 'endpoint mismatch')
    last = None
    batch = [str(overhead)]
    for row in rows:
        if row.get('phase') == 'ack':
            last = row
        if row.get('phase') not in ('fast', 'slow'):
            continue
        check(last and row['epoch'] == last['epoch'] and row['rows'] == last['rows'] and
              row['tcp'] and row['active'] and not row['decision'], 'invalid TCP lease')
        if row['samples'] == last['samples']:
            check(raw(row) == raw(last), 'inconsistent repeated sample')
            continue
        dt = (row['ms'] - last['ms']) & 0xffffffff
        db, dp = (a - b for a, b in zip(raw(row), raw(last)))
        check(row['samples'] == last['samples'] + 1 and 500 <= dt <= 1250 and dp >= 0 and
              db >= dp * overhead, 'invalid interval')
        batch.append(f'{dt} {db} {dp} {(db - dp * overhead) * 8 // dt}')
        last = row
    return '\n'.join(batch) + '\n'


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit('Usage: replay_tcp.py REPLAY_BINARY rate.jsonl ...')
    for file in sys.argv[2:]:
        print(Path(file).name, flush=True)
        with open(file) as f:
            subprocess.run([sys.argv[1]], input=intervals(list(map(json.loads, f))), text=True, check=True)
