import socket
import struct
import unittest

from analyze_probe_timing import align, bound_delays, summary
from capture_probe_timing import WAN, events
from test_wifi_rx_duplicate import AP, count_edges, scan_summary


def event(edge, stamp, proto='udp', seq=135):
    return dict(port=47666, proto=proto, seq=seq, edge=edge, ts_us=stamp)


class ProbeCaptureTest(unittest.TestCase):
    def test_scan_and_driver_delta(self):
        self.assertEqual(scan_summary(1.245, 7, 9), dict(scan_ms=1245, echo_recovered=2))
        self.assertEqual(scan_summary(1.2, 9, 9)['echo_recovered'], 0)
        for args in ((.01, 7, 9), (1.2, 7, 0), (float('nan'), 0, 0)):
            with self.assertRaises(RuntimeError):
                scan_summary(*args)

    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 64, 1)
    lan = '10.10.10.11'

    def record(self, proto, request, token=47666):
        frame = bytearray(64)
        frame[12:15] = b'\x08\x00\x45'
        frame[23] = proto
        addresses = (self.lan, WAN) if request else (WAN, self.lan)
        frame[26:34] = b''.join(map(socket.inet_aton, addresses))
        if proto == socket.IPPROTO_UDP:
            ports = (47666, 48666) if request else (48666, 47666)
            struct.pack_into('!HH4x5sHH', frame, 34, *ports, b'u\0s\0s', token, 135)
        else:
            struct.pack_into('!B3xHH12s', frame, 34, 8 if request else 0, token, 135, b'ct-sqm-echo-')
        return struct.pack('<4I', 5, 23, len(frame), 98) + frame

    def test_flow_and_sequence(self):
        capture = self.header
        expected = []
        for proto, name in ((socket.IPPROTO_UDP, 'udp'), (socket.IPPROTO_ICMP, 'icmp')):
            for request in (True, False):
                capture += self.record(proto, request) + self.record(proto, request, 47667)
                expected.append(event('in' if request else 'out', 5000023, name))
        self.assertEqual(list(events(capture, self.lan, 47666)), expected)
        self.assertEqual(list(events(capture, '10.10.10.10', 47666)), [])

    def test_truncation(self):
        frame = self.record(socket.IPPROTO_UDP, True)
        for capture in (self.header[:10], self.header + frame[:15], self.header + frame[:-1]):
            with self.assertRaises(ValueError):
                list(events(capture, self.lan, 47666))

    def test_same_request_and_two_distinct_ap_replies(self):
        frames = []
        for request, ip_id in ((True, 17), (False, 25), (True, 17), (False, 26)):
            frame = bytearray(self.record(socket.IPPROTO_ICMP, request))
            struct.pack_into('!H', frame, 16 + 18, ip_id)
            frames.append(frame.replace(socket.inet_aton(WAN), socket.inet_aton(AP)))
        capture = self.header + b''.join(frames)
        rows = events(capture, self.lan, 47666, peer=AP, include_id=True)
        stats = count_edges({135, 136}, {137}, {135: 2}, rows)
        self.assertEqual(stats['duplicates'][135]['requests'], [(5000023, 17)] * 2)
        self.assertEqual(stats['duplicates'][135]['responses'], [(5000023, 25), (5000023, 26)])
        self.assertEqual(stats['extra_replies'], 1)
        self.assertEqual(stats['send_errors'], [137])
        self.assertEqual(stats['missing_at_ap'], 1)
        self.assertEqual(stats['missing_response'], 1)
        self.assertEqual(stats['missing_request_seq'], [136])
        self.assertEqual(stats['missing_response_seq'], [136])
        self.assertEqual(stats['missing_client_seq'], [136])
        self.assertEqual(stats['missing_at_client'], 1)

    def test_direct_loss_after_ap_and_failed_send(self):
        rows = [dict(event(edge, 42, 'icmp', seq), ip_id=seq) for seq in (135, 136) for edge in ('in', 'out')]
        stats = count_edges({135}, {136}, {}, rows)
        self.assertEqual(stats['failed_seen'], [136])
        self.assertEqual(stats['missing_at_ap'], 0)
        self.assertEqual(stats['missing_at_client'], 1)
        self.assertEqual(stats['duplicates'], {})


class ProbeTimingTest(unittest.TestCase):
    def setUp(self):
        self.run_data = dict(port=47666, probe_timeline=[
            dict(seq=135, udp_start_ms=5623.473, udp_rtt_ms=270.44, udp_wait_ms=.851,
                 icmp_start_ms=5623.556, icmp_rtt_ms=270.696, icmp_wait_ms=1.122),
            dict(seq=136, icmp_start_ms=5673),
        ])

    def test_independent_clocks_and_protocols(self):
        events = [event('out', 9000001000), event('in', 9000000000, 'icmp'),
                  event('out', 9000002500, 'icmp'), event('in', 9000000000),
                  event('in', 9000005000, 'icmp', 136)]
        udp, icmp, missing = align(self.run_data, events)
        self.assertEqual(udp['kernel_rx_ms'], 5893.062)
        self.assertEqual(udp['outside_ms'], 268.589)
        self.assertEqual(icmp['ap_ms'], 2.5)
        self.assertEqual(missing['ap'], 'incomplete')
        self.assertNotIn('outside_ms', missing)

    def test_no_capture_and_partial_window(self):
        udp, icmp, lost = align(self.run_data)
        self.assertNotIn('ap', udp)
        self.assertNotIn('receive_wait_ms', udp)
        self.assertNotIn('rtt_minus_receive_wait_ms', lost)
        self.assertEqual(icmp['rtt_minus_receive_wait_ms'], 269.574)
        report = summary([icmp, lost])
        self.assertEqual(report['lost'], 1)
        self.assertEqual(report['slow_seq'], [135])
        self.assertEqual(report['rtt_ms']['p95'], 270.696)

    def test_waits_are_paired_before_percentiles(self):
        timeline = dict(port=47666, probe_timeline=[
            dict(seq=1, udp_start_ms=0, udp_rtt_ms=21, udp_wait_ms=5, server_wait_ms=10),
            dict(seq=2, udp_start_ms=50, udp_rtt_ms=9, udp_wait_ms=.5, server_wait_ms=.5),
        ])
        report = summary(list(align(timeline)))
        self.assertEqual(report['slow_seq'], [1])
        self.assertEqual(report['rtt_ms']['p95'], 21)
        self.assertEqual(report['receive_wait_ms']['p95'], 15)
        self.assertEqual(report['rtt_minus_receive_wait_ms']['p95'], 8)

    def test_clock_bounds_across_protocols(self):
        timeline = dict(port=47666, probe_timeline=[
            dict(seq=135, udp_start_ms=0, udp_rtt_ms=53, udp_wait_ms=1,
                 icmp_start_ms=1, icmp_rtt_ms=43, icmp_wait_ms=1),
        ])
        for offset in (0, 1797088000000000):
            records = [event('in', offset + 1000), event('out', offset + 2000),
                       event('in', offset + 42000, 'icmp'), event('out', offset + 43000, 'icmp')]
            samples = list(align(timeline, records))
            bound_delays(samples)
            udp, icmp = samples
            self.assertEqual((udp['pre_ap_min_ms'], udp['post_ap_min_ms']), (0, 50))
            self.assertEqual((icmp['pre_ap_min_ms'], icmp['post_ap_min_ms']), (40, 0))
            self.assertEqual(summary(samples)['uncertainty_ms'], 1)
            for sample in samples:
                self.assertEqual(sample['pre_ap_min_ms'] + sample['post_ap_min_ms'] +
                                 sample['uncertainty_ms'], sample['outside_ms'])

    def test_inconsistent_clocks(self):
        records = [event('in', 0), event('out', 1000),
                   event('in', 900000, 'icmp'), event('out', 901000, 'icmp')]
        with self.assertRaisesRegex(ValueError, 'clock offset'):
            bound_delays(list(align(self.run_data, records)))

    def test_ambiguous_or_reversed(self):
        for reason, stamps in [('duplicate', [1, 2]), ('reversed', [4])]:
            events = [event('in', stamp) for stamp in stamps] + [event('out', 3)]
            sample = next(align(self.run_data, events))
            self.assertEqual(sample['ap'], reason)
            self.assertNotIn('ap_ms', sample)

    def test_wrong_port_or_duplicate_sequence(self):
        with self.assertRaises(ValueError):
            list(align(self.run_data, [dict(event('in', 1), port=47667)]))
        self.run_data['probe_timeline'] *= 2
        with self.assertRaises(ValueError):
            list(align(self.run_data))


if __name__ == '__main__':
    unittest.main()
