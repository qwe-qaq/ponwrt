"""Offline CT upload controls and measurement invariants."""
from contextlib import ExitStack
import struct
import unittest
from unittest.mock import MagicMock, Mock, patch

import test_sqm_flight as flight
import test_sqm_dual_access as upload
import test_sqm_oneway as probes
import test_sqm_wifi_rate as wifi
import test_sqm_reversals as reversals


class MeasurementTest(unittest.TestCase):
    def test_queue_reset_and_wrap(self):
        def state(tx):
            return dict(active_gen=1, queue_armed=[1], queue_chan=[2], wred=[1],
                        queue_tx=[[0] * 7 + [tx]], queue_drop=[[0] * 8])

        self.assertEqual(probes.queue_window(state(0xfffffff0), state(8))[7]['tx'], 24)
        for value in (0, 200):
            with self.assertRaises(RuntimeError):
                probes.queue_window(state(200), state(value))

    def test_delivery(self):
        result = dict(probes={side: dict(sent=140, missing=[]) for side in ('up', 'down')}, copies=[])
        self.assertTrue(probes.complete(result))
        self.assertFalse(probes.complete(dict(result, copies=[dict(kind='up', seq=150)])))
        result['probes']['down']['missing'] = [305]
        self.assertFalse(probes.complete(result))
        del result['probes']['down']
        self.assertFalse(probes.complete(result))

    def test_scales_and_windows(self):
        samples = [dict(send_window=[65535, 0], scales=[[0, 0], [0, 0]]) for _ in range(3)]
        self.assertTrue(wifi.unscaled(samples, 2))
        self.assertFalse(wifi.unscaled(samples, 4))
        self.assertFalse(wifi.unscaled(samples[1:], 2))
        samples[1]['scales'][0][0] = 6
        self.assertFalse(wifi.unscaled(samples, 2))
        samples[1]['scales'][0][0] = 0
        samples[2]['send_window'][0] = 65536
        self.assertFalse(wifi.unscaled(samples, 2))


class FlightTest(unittest.TestCase):
    @staticmethod
    def info(offset, unacked=5000):
        info = bytearray(104)
        struct.pack_into('=8I', info, 20, 9, 8, 0, 0, 0, 32000, 0, 64000)
        struct.pack_into('=I', info, 64, 8000)
        struct.pack_into('=4Q', info, offset, 11, 15000, 1000, unacked)
        return info

    def test_counter_layout(self):
        before = dict(tx_packets=10, tx_bytes=14000, retransmit_bytes=0)
        after = dict(tx_packets=11, tx_bytes=15000, retransmit_bytes=1000)
        for offset in (68, 72):
            info = self.info(offset)
            self.assertEqual(flight.layout(info, before, after), offset)
            self.assertEqual(flight.decode(info, offset), dict(
                unacked=5000, unsent=3000, window=64000, cwnd=32000, rtt=9, srtt=8, sent=14000))
            with self.assertRaises(RuntimeError):
                flight.layout(info, before, before)
            with self.assertRaises(RuntimeError):
                flight.decode(self.info(offset, 8001), offset)
        zero = dict.fromkeys(before, 0)
        with self.assertRaises(RuntimeError):
            flight.layout(bytes(104), zero, zero)

    def test_concurrent_totals(self):
        a, b = [flight.decode(self.info(68, n), 68) for n in (1000, 6000)]
        data = flight.summarize([dict(flows=[a, b]), dict(flows=[b, a])])
        self.assertEqual(data['totals']['unacked']['p95'], 7000)
        self.assertEqual(data['totals']['unsent']['p50'], 9000)
        self.assertEqual([row['unacked']['p95'] for row in data['flows']], [6000, 6000])

    def test_step_boundaries(self):
        sent = {i: i / 20 for i in range(300)}
        record = (sent, sent, dict.fromkeys(sent, 0))
        trace = [dict(ms=ms, flows=[flight.decode(self.info(68, n), 68)])
                 for n, ms in enumerate((100, 5000, 10000), 1)]
        phases = probes.phase_stats(dict(up=record, down=record),
                                    dict(phase_mbps=[90, 92, 93], trace=trace), 0, 8)
        self.assertEqual([p['active'] for p in phases], [1, 8, 1])
        self.assertEqual([p['flight']['totals']['unacked']['p50'] for p in phases], [1, 2, 3])
        result = dict(phases=phases, probes={k: dict(sent=300, missing=[]) for k in ('up', 'down')}, copies=[])
        self.assertTrue(probes.complete(result))
        phases[1]['probes']['down']['sent'] = 98
        self.assertFalse(probes.complete(result))

    @patch.object(upload.select, 'select', return_value=([], [True], []))
    def test_accept_order(self, _):
        listener = Mock()
        senders = [Mock(), Mock()]
        for sender in senders:
            sender.connect_ex.return_value = upload.errno.EINPROGRESS
            sender.getsockopt.return_value = 0
        for second in (b'\x00', b'\x01', b'\x02', b''):
            with ExitStack() as stack:
                a, b = MagicMock(), MagicMock()
                a.recv.return_value = b'\x01'
                b.recv.return_value = second
                listener.accept.side_effect = [(a, 100), (b, 101)]
                if second == b'\x00':
                    result = upload.simultaneous(listener, senders, stack)
                    listener.listen.assert_called_once_with(32)
                    self.assertEqual(result, {0: (b, 101), 1: (a, 100)})
                else:
                    with self.assertRaises(RuntimeError):
                        upload.simultaneous(listener, senders, stack)


class ScopeTest(unittest.TestCase):
    def test_reversal_loss_scope(self):
        peer = (reversals.NAT, 50123)
        rule = reversals.loss_rule(6243, peer)
        self.assertIn('hook ingress device "lan4"', rule)
        self.assertIn(f'ip saddr {reversals.WAN} ip daddr {peer[0]} tcp sport 6243 tcp dport 50123 '
                      'ip length 1500 numgen inc mod 1000000000 0 counter drop', rule)
        self.assertIn("trap 'nft delete table netdev ct_reversal_loss || exit 1' EXIT", rule)
        for load, addr in [(6199, peer), (6300, peer), (6243, (reversals.WAN, 50123)),
                           (6243, (peer[0], 22)), (6243, (peer[0], '50123'))]:
            with self.assertRaises(RuntimeError):
                reversals.loss_rule(load, addr)

    @patch.object(reversals, 'remote')
    @patch.object(reversals, 'socket_counts')
    @patch('builtins.print')
    def test_reversal_recovery(self, _, counters, remote):
        sender = Mock()
        sender.getpeername.return_value = (reversals.NAT, 50123)
        for drops, delta in [(0, 1448), (2, 1448), (1, 0), (1, 1448)]:
            remote.return_value = f'counter packets {drops} bytes {drops * 1500} drop'
            counters.side_effect = [dict(retransmit_bytes=n) for n in (1448, 1448 + delta)]
            if drops == 1 and delta:
                reversals.check_recovery(sender, 6243)
            else:
                with self.assertRaises(RuntimeError):
                    reversals.check_recovery(sender, 6243)

    def test_first_tuple_and_retries(self):
        rule = wifi.syn_control('10.10.10.20', 5630, keep_first=True)
        self.assertLess(rule.index('tcp sport @first return'), rule.index('ip saddr @seen counter'))
        self.assertLess(rule.index('reset tcp option window return'), rule.index('add @first'))
        self.assertEqual(rule.count('ip saddr 10.10.10.20 ip daddr ' + wifi.WAN + ' tcp dport 5630 '), 3)
        samples = [dict(send_window=[131072, 65535], scales=[[6, 6], [0, 0]]) for _ in range(3)]
        self.assertTrue(wifi.unscaled(samples, 2, keep_first=True))
        for scales in ([[0, 0], [0, 0]], [[6, 6], [6, 6]], [[6, 0], [0, 0]]):
            samples[0]['scales'] = scales
            self.assertFalse(wifi.unscaled(samples, 2, keep_first=True))

    def test_syn_scope(self):
        rule = wifi.syn_control('10.10.10.20', 5630)
        self.assertIn(f'ip saddr 10.10.10.20 ip daddr {wifi.WAN} tcp dport 5630', rule)
        self.assertIn('tcp flags & (syn|ack) == syn', rule)
        self.assertIn('nft delete table ip ct_wifi_syn', rule)
        self.assertNotIn('sqm_qos', rule)
        for addr, port in [('10.10.20.2', 5630), ('10.10.10.20', 5680)]:
            with self.assertRaises(RuntimeError):
                wifi.syn_control(addr, port)

    def test_channel_scope(self):
        for args in [(39, 256), (101, 256), (80, 0)]:
            with self.assertRaises(RuntimeError):
                wifi.command(*args)
        shell = wifi.command(80, 16)
        self.assertIn('chan 0 2 100000 256 3', shell)
        self.assertLess(shell.index('trap cleanup EXIT'), shell.index('chan 0 2 80000 16 3'))

    def test_cleanup_on_upload_error(self):
        with patch.object(wifi.subprocess, 'check_output', return_value='ether 00:11:22:33:44:55'), \
                patch.object(wifi, 'radio'), patch.object(wifi, 'remote', return_value=wifi.status(*wifi.DEFAULT)), \
                patch.object(wifi.subprocess, 'Popen') as spawn:
            process = spawn.return_value.__enter__.return_value
            process.stdout.readline.return_value = 'ready\n'
            process.communicate.return_value = ('', None)
            process.returncode = 0
            with wifi.shape(100, 256, [], 4):
                spawn.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, 'upload stopped'), wifi.shape(65, 16, [], 4):
                raise RuntimeError('upload stopped')
            process.communicate.assert_called_once_with('done\n', timeout=22)


if __name__ == '__main__':
    unittest.main()
