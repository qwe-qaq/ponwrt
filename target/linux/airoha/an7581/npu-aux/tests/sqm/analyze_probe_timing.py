"""Compare one test_sqm_datagrams --rx-timing run with optional same-run AP events.

Normalized AP JSONL, one event per line on a single AP clock:
{"port":47666,"proto":"udp","seq":135,"edge":"in","ts_us":123456}
Use in for client requests and out for replies on the AP interface.
Decode port and seq as network-order uint16 pairs at UDP payload offset 5
(7500730073 prefix) or ICMP header offset 4 (ct-sqm-echo- payload).

Assuming a constant AP clock offset over the measurement window, each
paired exchange bounds the offset between AP egress minus client receive
and AP ingress minus client send. Intersect these intervals to report
minimum pre-AP and post-AP delays. Hardware-offloaded frames may bypass
the AP capture.
"""

import argparse
import json
import math
from collections import Counter, defaultdict
from pathlib import Path


def records(path):
    with path.open() as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def ap_index(events, port):
    index = defaultdict(dict)
    for event in events:
        if event['port'] != port:
            raise ValueError('AP port differs from timeline')
        proto, edge, stamp = event['proto'], event['edge'], event['ts_us']
        if proto not in ('udp', 'icmp') or edge not in ('in', 'out') or type(stamp) is not int:
            raise ValueError('invalid AP event')
        pair = index[proto, event['seq']]
        pair[edge] = None if edge in pair else stamp
    return index


def align(timeline, events=None):
    port = timeline['port']
    index = ap_index(events, port) if events is not None else None
    seen = set()
    for row in timeline['probe_timeline']:
        seq = row['seq']
        if seq in seen:
            raise ValueError('duplicate timeline sequence')
        seen.add(seq)
        for proto in ('udp', 'icmp'):
            start = row.get(proto + '_start_ms')
            if start is None:
                continue
            sample = dict(port=port, proto=proto, seq=seq, start_ms=start)
            if proto == 'udp':
                for field in ('request_ms', 'server_wait_ms', 'turnaround_ms', 'echo_from_send_ms'):
                    if field in row:
                        sample[field] = row[field]
            rtt = row.get(proto + '_rtt_ms')
            if rtt is not None:
                wait = row[proto + '_wait_ms']
                sample.update(rtt_ms=rtt, wait_ms=wait, kernel_rx_ms=round(start + rtt - wait, 3))
                if proto == 'icmp' or 'server_wait_ms' in sample:
                    receive_wait = wait + sample.get('server_wait_ms', 0)
                    sample['receive_wait_ms'] = round(receive_wait, 3)
                    sample['rtt_minus_receive_wait_ms'] = round(rtt - receive_wait, 3)
            if index is not None:
                pair = index.get((proto, seq), {})
                if None in pair.values():
                    sample['ap'] = 'duplicate'
                elif len(pair) != 2:
                    sample['ap'] = 'incomplete'
                elif pair['out'] < pair['in']:
                    sample['ap'] = 'reversed'
                else:
                    span = (pair['out'] - pair['in']) / 1000
                    sample.update(ap='paired', ap_in_us=pair['in'], ap_out_us=pair['out'],
                                  ap_ms=span)
                    if rtt is not None:
                        sample['outside_ms'] = round(rtt - wait - span, 3)
            yield sample


def bound_delays(samples):
    paired = [sample for sample in samples if sample.get('ap') == 'paired' and 'kernel_rx_ms' in sample]
    if not paired:
        return
    latest = min(sample['ap_in_us'] - round(sample['start_ms'] * 1000) for sample in paired)
    earliest = max(sample['ap_out_us'] - round(sample['kernel_rx_ms'] * 1000) for sample in paired)
    if latest < earliest:
        raise ValueError('no consistent clock offset for this AP capture and timeline')
    for sample in paired:
        sample['pre_ap_min_ms'] = (sample['ap_in_us'] - round(sample['start_ms'] * 1000) - latest) / 1000
        sample['post_ap_min_ms'] = (earliest - sample['ap_out_us'] + round(sample['kernel_rx_ms'] * 1000)) / 1000
        sample['uncertainty_ms'] = (latest - earliest) / 1000


def summary(samples):
    result = {'sent': len(samples)}
    replies = [sample for sample in samples if 'rtt_ms' in sample]
    result['lost'] = len(samples) - len(replies)
    result['slow_seq'] = [sample['seq'] for sample in replies if sample['rtt_ms'] >= 10]
    for field in ('rtt_ms', 'request_ms', 'echo_from_send_ms', 'wait_ms', 'server_wait_ms',
                  'receive_wait_ms', 'rtt_minus_receive_wait_ms', 'ap_ms', 'outside_ms',
                  'pre_ap_min_ms', 'post_ap_min_ms'):
        values = sorted(sample[field] for sample in samples if field in sample)
        if values:
            result[field] = dict(count=len(values), p95=values[math.ceil(.95 * len(values))-1],
                                 maximum=values[-1])
    counts = Counter(sample['ap'] for sample in samples if 'ap' in sample)
    if counts:
        result['ap'] = counts
    for sample in samples:
        if 'uncertainty_ms' in sample:
            result['uncertainty_ms'] = sample['uncertainty_ms']
            break
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('timeline', type=Path, nargs='+')
    parser.add_argument('--ap', type=Path, help='normalized events for exactly one timeline')
    parser.add_argument('--rows', action='store_true', help='print per-probe JSONL instead of summaries')
    args = parser.parse_args()
    if args.ap and len(args.timeline) != 1:
        parser.error('use one timeline per AP recording')
    for path in args.timeline:
        runs = [record for record in records(path) if 'probe_timeline' in record]
        if len(runs) != 1:
            parser.error(f'{path}: expected one probe_timeline')
        samples = list(align(runs[0], records(args.ap) if args.ap else None))
        bound_delays(samples)
        if args.rows:
            for sample in samples:
                print(json.dumps(sample))
        else:
            report = {'port': runs[0]['port']}
            for proto in ('udp', 'icmp'):
                report[proto] = summary([sample for sample in samples if sample['proto'] == proto])
            print(json.dumps(report))


if __name__ == '__main__':
    main()
