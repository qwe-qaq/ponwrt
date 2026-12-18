import socket
import threading
import unittest
from contextlib import nullcontext
from unittest.mock import Mock, call, patch

from test_sqm_datagrams import (NAT, WAN, check_default_channels, schedule_probe_thread,
                                first_arrival, order_latency, probe_service, probe_timeline,
                                probes, send_pair, snapshot)
from test_sqm_dual_access import delivery, summarize, uplink_window
from test_sqm_oneway import pump, summarize as summarize_oneway
from sqm_path_probe import packet_tos


class ProbeTosTests(unittest.TestCase):
    def test_cold_and_bound_cycles(self):
        from types import SimpleNamespace
        for cold in (False, True):
            args = SimpleNamespace(client_tos=35, tos=66, alternate_dscp=46,
                                   cold_ecn=cold, ecn_cycle=not cold)
            self.assertEqual([packet_tos(args, seq) for seq in range(100, 116)],
                             [32, 33, 34, 35, 184, 185, 186, 187] * 2)
            self.assertEqual([packet_tos(args, seq, down=True) for seq in range(100, 116)],
                             [66, 67, 64, 65, 186, 187, 184, 185] * 2)
            args.alternate_dscp = 0
            self.assertEqual(packet_tos(args, 104), 0)

    def test_original_tos_modes(self):
        from types import SimpleNamespace
        args = SimpleNamespace(client_tos=35, tos=66, alternate_dscp=None, cold_ecn=False, ecn_cycle=False)
        self.assertEqual([packet_tos(args, seq) for seq in range(100, 108)], [35] * 8)
        args.ecn_cycle = True
        self.assertEqual([packet_tos(args, seq) for seq in range(100, 108)], [32, 33, 34, 35] * 2)


class ProbeTimelineTests(unittest.TestCase):
    def test_cpu_scheduling_readback(self):
        with patch('ctypes.CDLL') as library:
            lib = library.return_value
            lib.pthread_set_qos_class_self_np.return_value = 0
            lib.qos_class_self.return_value = 33
            schedule_probe_thread()
            lib.pthread_set_qos_class_self_np.assert_called_once_with(33, 0)
            for error, actual in ((0, 21), (1, 33)):
                lib.pthread_set_qos_class_self_np.return_value = error
                lib.qos_class_self.return_value = actual
                with self.assertRaisesRegex(RuntimeError, 'scheduling failed'):
                    schedule_probe_thread()

    def test_cpu_scheduling_preserves_all_three_sockets(self):
        channels = [Mock() for _ in range(3)]
        for channel in channels:
            channel.getsockopt.return_value = 0
        check_default_channels(*channels)
        for channel in channels:
            channel.setsockopt.assert_not_called()
            self.assertEqual(channel.getsockopt.call_count, 2)
        for bad_read in ((5,), (0, 32)):
            channels[1].getsockopt.side_effect = bad_read
            with self.assertRaisesRegex(RuntimeError, 'unexpected default'):
                check_default_channels(*channels)

    def test_oneway_window_uses_send_time(self):
        stats = summarize_oneway({0: 9, 1: 10, 2: 11, 3: 16.99, 4: 17},
                                 {0: 10.1, 1: 10.003, 3: 17.09, 4: 17.3},
                                 {1: .002, 3: .0005}, 10, 17)
        self.assertEqual((stats['sent'], stats['missing']), (3, [2]))
        self.assertEqual((stats['path_ms']['p95'], stats['socket_wait_ms']['p95']), (100, 2))

    def test_oneway_downstream_needs_no_uplink_reply(self):
        client, server, stop = Mock(), Mock(), threading.Event()
        client.getsockname.return_value = ('10.10.10.20', 47617)
        server.getsockname.return_value = (WAN, 48617)
        peer = (NAT, 55172)
        client.recvmsg.side_effect = lambda *_: (server.sendto.call_args.args[0], [], 0, (WAN, 48617))

        def ready(*args):
            stop.set()
            return [client, client], [], []

        with patch('select.select', side_effect=ready), patch('test_sqm_oneway.receive_delay', return_value=0):
            records, copies = pump(client, server, [peer], stop)
        self.assertEqual(server.sendto.call_args.args[1], peer)
        self.assertEqual(records['up'][1], {})
        self.assertEqual(list(records['down'][1]), [0])
        self.assertEqual([(item['kind'], item['seq']) for item in copies], [('down', 0)])

    def test_dual_access_uplink_window(self):
        first = dict(active_gen=4, queue_armed=[True], queue_chan=[2], wred=[True],
                     queue_tx=[[0] * 8], queue_drop=[[0, 0xfffffffe, 0, 3, 0, 0, 0, 0]])
        last = dict(first, queue_tx=[[0, 20, 0, 10, 0, 0, 0, 5]], queue_drop=[[0, 1, 0, 4, 0, 0, 0, 0]])
        self.assertEqual(uplink_window(first, last),
                         {1: dict(tx=20, drop=3), 3: dict(tx=10, drop=1), 7: dict(tx=5, drop=0)})
        for change in (dict(active_gen=5), dict(queue_chan=[0]), dict(wred=[False])):
            with self.assertRaises(RuntimeError):
                uplink_window(first, dict(last, **change))

    def test_dual_access_repeated_ranges(self):
        for retry, extra, excess in ((0, 0, 0), (0, 1360, 1360), (1360, 0, 0),
                                     (1360, 1360, 0), (1360, 4080, 2720)):
            tx = dict(tx_bytes=13600 + retry, retransmit_bytes=retry)
            rx = dict(rx_bytes=13600 + extra)
            result = delivery(13600, 13600, tx, rx)
            self.assertEqual((result['extra_rx_bytes'], result['excess_over_tx']), (extra, excess))

    def test_dual_access_incomplete_counters(self):
        for delivered, sent, received in ((999, 1000, 1000), (1000, 999, 1000), (1000, 1000, 999)):
            with self.assertRaises(RuntimeError):
                delivery(1000, delivered, dict(tx_bytes=sent, retransmit_bytes=0), dict(rx_bytes=received))

    def test_duplicate_request_echo_and_exit(self):
        for mode in ('strict', 'record', 'interrupted'):
            client, server = Mock(), Mock()
            server.recvfrom.side_effect = lambda size: (client.sendto.call_args.args[0], (NAT, 50000))
            done = threading.Event()

            def ready(*args):
                if not server.recvfrom.called:
                    return [server, server], [], []
                done.set()
                return [], [], []

            copies = [] if mode == 'record' else None
            expected = nullcontext() if copies is not None else self.assertRaisesRegex(
                RuntimeError, 'load failed' if mode == 'interrupted' else 'duplicate probes')
            with patch('test_sqm_datagrams.endpoint', side_effect=[nullcontext(client), nullcontext(server)]), \
                    patch('socket.socket'), patch('socket.if_nametoindex', return_value=1), \
                    patch('select.select', side_effect=ready), expected, \
                    probes('en0', '10.10.10.20', 47600, 48600, 0, copies=copies):
                self.assertTrue(done.wait(1))
                if mode == 'interrupted':
                    raise RuntimeError('load failed')
            server.sendto.assert_called_once()
            if copies is not None:
                self.assertEqual([(item['kind'], item['seq']) for item in copies], [('udp_request', 0)])

    def test_retries_keep_first_timestamp(self):
        copies = []
        for kind in ('udp_request', 'udp_reply', 'icmp_reply'):
            records = {}
            self.assertTrue(first_arrival(records, 12, 1.0, kind, copies))
            self.assertFalse(first_arrival(records, 12, 1.003, kind, copies))
            self.assertFalse(first_arrival(records, 12, 1.007, kind, copies))
            self.assertTrue(first_arrival(records, 13, 1.008, kind, copies))
            self.assertEqual(records, {12: 1.0, 13: 1.008})
            self.assertEqual(copies[-2:], [dict(kind=kind, seq=12, lag_ms=lag) for lag in (3, 7)])
        self.assertEqual(len(copies), 6)

    def test_dual_access_snapshot(self):
        games = [f'00101 BND orig={WAN}:48620->one', f'00102 BND orig=two->{WAN}:48621']
        bulk = [f'00103 BND orig={WAN}:5620->three']
        with patch('test_sqm_datagrams.remote', return_value='\n'.join(['{"sqm":{}}', *games, *bulk])) as read:
            self.assertEqual(snapshot(48620, 5620, other=48621), ({}, games, bulk))
            read.assert_called_once()
            self.assertIn(':(48620|48621|5620)([^0-9]|$)', read.call_args.args[0])

    def test_dual_access_loss_and_late_reply(self):
        sent = {'udp': {1: 9.99, 2: 10, 3: 13, 4: 15, 5: 16.99, 6: 17}, 'icmp': {1: 11}}
        replies = {'udp': {1: 10, 2: 10.005, 5: 17.09}, 'icmp': {}}
        seen = {1: 9.995, 2: 10.003, 3: 13.005, 5: 17.05}
        result = summarize(10, (sent, replies, seen, []))
        stats = result['udp']
        self.assertEqual((stats['sent'], stats['lost'], stats['uplink_lost']), (4, 2, 1))
        self.assertEqual((stats['startup_ms']['p95'], stats['steady_ms']['p95']), (5, 100))
        self.assertEqual((stats['request_ms']['p95'], stats['echo_ms']['p95']), (60, 40))
        self.assertEqual(result['icmp']['lost'], 1)
        self.assertEqual(result['icmp']['ms'], {'count': 0})

    def test_default_service_is_read_only(self):
        channels = [Mock(), Mock()]
        for channel in channels:
            channel.getsockopt.return_value = 0
        probe_service(*channels, 'default')
        for channel in channels:
            channel.setsockopt.assert_not_called()
            channel.getsockopt.assert_called_once_with(socket.SOL_SOCKET, 0x1116)
        channels[1].getsockopt.return_value = 5
        with self.assertRaisesRegex(RuntimeError, 'default service'):
            probe_service(*channels, 'default')

    def test_single_dump_for_probe_and_bulk(self):
        probe = [f'000e1 UNB orig={WAN}:48661->other', f'000e2 BND orig=other->{WAN}:48661']
        bulk = [f'000e3 BND orig={WAN}:5661->other', f'000e4 BND orig=other->{WAN}:5661']
        text = '\n'.join(['{"sqm":{"active":true}}', *probe, *bulk, f'000e5 UNB orig=other->{WAN}:5661'])
        with patch('test_sqm_datagrams.remote', return_value=text) as read:
            self.assertEqual(snapshot(48661, 5661), ({'active': True}, probe, bulk))
            read.assert_called_once()
            self.assertIn(':(48661|5661)([^0-9]|$)', read.call_args.args[0])
            self.assertEqual(snapshot(48661), ({'active': True}, probe, []))

    def test_probe_service(self):
        udp, ping = Mock(), Mock()
        probe_service(udp, ping, None)
        for channel in (udp, ping):
            self.assertEqual(channel.mock_calls, [])
            channel.getsockopt.return_value = 0
        probe_service(udp, ping, 'default')
        for channel in (udp, ping):
            channel.setsockopt.assert_not_called()
            channel.getsockopt.assert_called_once_with(socket.SOL_SOCKET, 0x1116)
        for name, value in (('best-effort', 0), ('responsive', 5), ('voice', 4)):
            for channel in (udp, ping):
                channel.reset_mock()
                channel.getsockopt.return_value = value
            probe_service(udp, ping, name)
            for channel in (udp, ping):
                channel.setsockopt.assert_called_once_with(socket.SOL_SOCKET, 0x1116, value)
                channel.getsockopt.assert_called_once_with(socket.SOL_SOCKET, 0x1116)
        with self.assertRaisesRegex(RuntimeError, 'service type'):
            probe_service(udp, ping, 'best-effort')

    def test_order_summary(self):
        sent = {4: 10, 5: 10.05, 6: 10.1}
        replies = {4: 10.003, 5: 10.09}
        for kind, expected in (('udp', (3, 40)), ('icmp', (40, 3))):
            result = order_latency(kind, sent.keys(), sent, replies, 10)
            for key, value in zip(('first_ms', 'second_ms'), expected):
                self.assertEqual(result[key]['p95'], value)
                self.assertEqual(result[key]['count'], 1)

    def test_send_order_and_timestamps(self):
        peer = (WAN, 48660)
        udp = call.client.sendto(b'game', peer)
        icmp = call.ping.sendto(b'probe', (WAN, 0))
        for alternate, seq in ((False, 0), (False, 1), (True, 0), (True, 1)):
            sockets = Mock()
            sent = {'udp': {}, 'icmp': {}}
            with patch('test_sqm_datagrams.time.monotonic', side_effect=[1.5, 1.501]):
                send_pair(seq, sent, sockets.client, peer, b'game', sockets.ping, b'probe', alternate)
            if alternate and seq == 1:
                self.assertEqual(sockets.mock_calls, [icmp, udp])
                self.assertEqual(sent, {'udp': {seq: 1.501}, 'icmp': {seq: 1.5}})
            else:
                self.assertEqual(sockets.mock_calls, [udp, icmp])
                self.assertEqual(sent, {'udp': {seq: 1.5}, 'icmp': {seq: 1.501}})

    def test_pair_by_sequence_and_split_echo(self):
        sent = dict(udp={8: 10, 9: 10.05}, icmp={8: 10.001, 9: 10.051})
        replies = dict(udp={9: 10.056, 8: 10.194}, icmp={9: 10.057, 8: 10.245})
        seen = {8: 10.002, 9: 10.052}
        delays = dict(server={8: .0001, 9: .0002}, echo_start={8: 10.003, 9: 10.053},
                      udp={9: .0003, 8: .0007}, icmp={9: .0004, 8: .001})
        first, second = probe_timeline(10, sent, replies, seen, delays)
        self.assertEqual(first, dict(seq=8, udp_start_ms=0, icmp_start_ms=1, request_ms=2,
                                     server_wait_ms=.1, turnaround_ms=1, echo_from_send_ms=191,
                                     udp_rtt_ms=194, udp_wait_ms=.7, icmp_rtt_ms=244, icmp_wait_ms=1))
        self.assertEqual(second['seq'], 9)
        self.assertEqual(second['udp_rtt_ms'], 6)
        self.assertEqual(second['icmp_wait_ms'], .4)

    def test_missing_request_reply_and_icmp(self):
        sent = dict(udp={1: 10, 2: 10.05}, icmp={1: 10.001, 2: 10.051})
        replies = dict(udp={}, icmp={1: 10.006})
        delays = dict(server={2: .0003}, echo_start={2: 10.053}, udp={}, icmp={1: .0002})
        rows = probe_timeline(10, sent, replies, {2: 10.052}, delays)
        self.assertEqual(rows, [dict(seq=1, udp_start_ms=0, icmp_start_ms=1, icmp_rtt_ms=5,
                                     icmp_wait_ms=.2),
                                dict(seq=2, udp_start_ms=50, icmp_start_ms=51, request_ms=2,
                                     server_wait_ms=.3, turnaround_ms=1)])

    def test_window_uses_each_send_time_and_keeps_late_reply(self):
        sent = dict(udp={1: 9.999, 2: 16.499, 3: 16.55}, icmp={1: 10, 2: 16.5, 3: 16.551})
        replies = dict(udp={2: 16.64}, icmp={})
        delays = dict(server={2: .001}, echo_start={2: 16.503}, udp={2: .002}, icmp={})
        first, second = probe_timeline(10, sent, replies, {2: 16.502}, delays)
        self.assertEqual(first, dict(seq=1, icmp_start_ms=0))
        self.assertNotIn('icmp_start_ms', second)
        self.assertEqual(second['udp_rtt_ms'], 141)


if __name__ == '__main__':
    unittest.main()
