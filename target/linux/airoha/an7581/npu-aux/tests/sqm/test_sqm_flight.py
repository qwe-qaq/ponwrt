"""Darwin TCP flight measurements for the CT wireless upload lab."""
import math
import socket
import struct
import time

from test_ifc_live import check
from test_ifc_tcp import socket_counts


def layout(info, before, after):
    # Match the private TCP_INFO counters to public TCP_CONNECTION_INFO.
    # Darwin variants align the first uint64_t to four or eight bytes.
    keys = ('tx_packets', 'tx_bytes', 'retransmit_bytes')
    matches = [offset for offset in (68, 72)
               if all(before[k] <= value <= after[k] for k, value in
                      zip(keys, struct.unpack_from('=3Q', info, offset)))]
    check(len(matches) == 1, ('unsupported TCP_INFO layout', matches))
    return matches[0]


def decode(info, offset):
    # XNU tcp_private.h, tcp_usrreq.c: tcpi_txunacked = snd_max - snd_una.
    # SACKed ranges beyond a hole remain in this span.
    rtt, srtt, _, _, _, cwnd, _, window = struct.unpack_from('=8I', info, 20)
    pending, = struct.unpack_from('=I', info, 64)
    _, sent, resent, unacked = struct.unpack_from('=4Q', info, offset)
    check(unacked <= pending and unacked + resent <= sent, ('invalid TCP_INFO counters', unacked, pending))
    return dict(unacked=unacked, unsent=pending - unacked, window=window, cwnd=cwnd,
                rtt=rtt, srtt=srtt, sent=sent - resent)


def distribution(values):
    ordered = sorted(values)
    return {f'p{p}': ordered[math.ceil(p * len(ordered) / 100) - 1] for p in (50, 95, 100)}


def summarize(rows):
    # Sum simultaneous samples before taking quantiles.
    groups = [r['flows'] for r in rows]
    totals = {key: distribution([sum(flow[key] for flow in group) for group in groups])
              for key in ('unacked', 'unsent', 'window', 'cwnd')}
    flows = [{key: distribution([flow[key] for flow in series]) for key in series[0] if key != 'sent'}
             for series in zip(*groups)]
    return dict(samples=len(rows), totals=totals, flows=flows)


def measure(start, pairs, duration=7):
    rows = []
    offset = None
    for tick in range(1, 10 * duration):
        target = start + tick / 10
        time.sleep(max(0, target - time.monotonic()))
        begin = time.monotonic()
        flows = []
        for sender, _ in pairs:
            if offset is None:
                before = socket_counts(sender)
            info = sender.getsockopt(socket.IPPROTO_TCP, 0x200, 104)
            check(len(info) == 104, 'short Darwin TCP_INFO')
            if offset is None:
                offset = layout(info, before, socket_counts(sender))
            flows.append(decode(info, offset))
        end = time.monotonic()
        check(end - target < .1, 'late TCP flight sample')
        rows.append(dict(ms=round((begin - start) * 1000, 2), span_ms=round((end - begin) * 1000, 2),
                         flows=flows))
    return rows
