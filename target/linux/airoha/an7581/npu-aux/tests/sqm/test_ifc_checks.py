import copy
import unittest

from test_ifc_auto import high, low, pressure, validate_lease
from test_ifc_policy import LAN, NAT, WAN, bindings, match


class IfcChecks(unittest.TestCase):
    def setUp(self):
        self.lines = [
            f'abc BND orig={LAN}:47839->{WAN}:47731 new={NAT}:60001->{WAN}:47731 data=007f0300 bind_gen=3',
            f'def BND orig={WAN}:47731->{NAT}:60001 new={WAN}:47731->{LAN}:47839 data=007f0300 bind_gen=7',
        ]
        self.before = dict(rows=bindings(self.lines, 47839, 60001, 47731))

    def test_nat(self):
        for lines in (self.lines * 2, [self.lines[0].replace('60001', '47839')],
                      [self.lines[1].replace('60001', '47839')], [self.lines[1].replace('gen=7', 'gen=0')]):
            with self.assertRaises(RuntimeError):
                bindings(lines, 47839, 60001, 47731)

    def test_rotation_snapshot(self):
        from unittest.mock import patch
        from test_ifc_rotate import rotation_snapshot

        flags = 'isolated=0 failures=0 rejected=0 epoch='
        report = '{"sqm":{"active":true}}'
        crossed = '\n'.join([flags + '4', report, *self.lines, *self.lines, flags + '6'])
        stable = '\n'.join([flags + '6', report, *self.lines, flags + '6'])
        with patch('test_ifc_rotate.remote', side_effect=[crossed, stable]):
            state, sqm, lines = rotation_snapshot()
            self.assertEqual((state['epoch'], sqm, lines), (6, {'active': True}, self.lines))
        with patch('test_ifc_rotate.remote', return_value=crossed) as command:
            with self.assertRaisesRegex(RuntimeError, 'three consecutive'):
                rotation_snapshot()
            self.assertEqual(command.call_count, 3)
        with patch('test_ifc_rotate.remote', return_value=crossed.replace('epoch=4', 'epoch=6')):
            with self.assertRaisesRegex(RuntimeError, 'duplicate binding'):
                bindings(rotation_snapshot()[2], 47839, 60001, 47731)
        with patch('test_ifc_rotate.remote', return_value=crossed.replace('failures=0', 'failures=1', 1)):
            with self.assertRaisesRegex(RuntimeError, 'IFC error'):
                rotation_snapshot()

    def test_neighbour_first_bind(self):
        from test_ifc_limit import neighbour_snapshot
        pair = self.before['rows']
        fresh = dict(pair['up'], qid=0)
        initial = dict(pair, up=fresh)
        previous, pending, bound = neighbour_snapshot([47839], [initial], {})
        self.assertEqual((pending, bound), ([(47839, 'up', fresh)], 0))
        settled = dict(pair, up=dict(pair['up'], channel=2))
        current, pending, bound = neighbour_snapshot([47839], [settled], previous)
        self.assertEqual((pending, bound), ([], 1))
        for old in (previous, current):
            for bad in (initial, {}, dict(pair, up=dict(pair['up'], gen=4)),
                        dict(pair, up=dict(pair['up'], slot='fff'))):
                with self.assertRaises(RuntimeError):
                    neighbour_snapshot([47839], [bad], old)

    def test_neighbour_wrong_policy(self):
        from test_ifc_limit import neighbour_snapshot
        leg = self.before['rows']['up']
        for fields in (dict(qid=1), dict(meter=66), dict(dpi=True), dict(qid=0, meter=66),
                       dict(qid=0, dpi=True), dict(qid=0, channel=2)):
            with self.assertRaises(RuntimeError):
                neighbour_snapshot([47839], [dict(up=dict(leg, **fields))], {})

    def test_mixed_nat(self):
        from test_ifc_mixed import split_pairs
        tcp = [line + ' ib1=21000000' for line in self.lines]
        udp = [line.replace('bind_gen=3', 'bind_gen=4') + ' ib1=61000000' for line in self.lines]
        pairs = split_pairs(tcp + udp, 47839, 47731, 60001, 60001)
        self.assertEqual(pairs['tcp']['up']['gen'], 3)
        self.assertEqual(pairs['udp']['up']['gen'], 4)
        with self.assertRaisesRegex(RuntimeError, 'duplicate binding'):
            split_pairs(tcp + tcp, 47839, 47731, 60001, 60001)

    def test_mixed_pressure_dips(self):
        from test_ifc_mixed import run, tcp_target
        self.assertEqual(tcp_target(False, 1, 2), 1800)
        self.assertEqual(tcp_target(True, 1.999, 2), 10000)
        self.assertEqual(tcp_target(True, 2, 2), 15400)
        with self.assertRaisesRegex(RuntimeError, 'at least 10 seconds'):
            run('up', 47782, 9, pressure_dips=True)

    def test_mixed_more_acks(self):
        import socket
        from unittest.mock import Mock
        from test_ifc_mixed import endpoints
        for direction in ('up', 'down'):
            for enabled in (False, True):
                client, peer = Mock(), Mock()
                client.getsockopt.return_value = peer.getsockopt.return_value = 1
                sender, receiver = endpoints(direction, client, peer, enabled)
                self.assertIs(receiver, peer if direction == 'up' else client)
                sender.setsockopt.assert_called_once_with(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if enabled:
                    receiver.setsockopt.assert_called_once_with(socket.IPPROTO_TCP, 0x103, 1)
                    receiver.getsockopt.return_value = 0
                    with self.assertRaisesRegex(RuntimeError, 'TCP_SENDMOREACKS'):
                        endpoints(direction, client, peer, enabled)
                else:
                    receiver.setsockopt.assert_not_called()
                    receiver.getsockopt.assert_not_called()

    def test_mixed_send_gaps(self):
        from unittest.mock import Mock, call, patch
        from test_ifc_mixed import SendGaps
        sender, gaps = Mock(), SendGaps()
        with patch('test_ifc_mixed.time.monotonic', side_effect=[
                1, 1.001, 1.0063, 1.0064, 1.026, 1.0264, 1.027, 1.0414, 1.0454]):
            for offset in (0, 1200, 2400, 3600):
                gaps.send(sender, offset)
            report = gaps.snapshot(4800, False)
        self.assertEqual(sender.sendall.call_args_list,
                         [call(offset.to_bytes(4, 'big') + bytes(1196)) for offset in range(0, 4800, 1200)])
        self.assertEqual(report, dict(threshold_ms=10, count=2, peak_ms=20, recent=[
            dict(age_ms=19, gap_ms=20, sendall_ms=.4, offset=2400),
            dict(age_ms=4, gap_ms=15, sendall_ms=14.4, offset=3600)]))

    def test_mixed_open_gap_and_drain(self):
        from unittest.mock import Mock, patch
        from test_ifc_mixed import SendGaps
        sender, gaps = Mock(), SendGaps()
        with patch('test_ifc_mixed.time.monotonic', side_effect=[0, .001, .021, .022, .034, .041, .3]):
            gaps.send(sender, 0)
            self.assertEqual(gaps.snapshot(1200, False)['ongoing'], dict(offset=1200, gap_ms=20, sendall_ms=0))
            sender.sendall.side_effect = lambda payload: self.assertEqual(
                gaps.snapshot(1200, False)['ongoing'], dict(offset=1200, gap_ms=33, sendall_ms=12))
            gaps.send(sender, 1200)
            report = gaps.snapshot(2400, True)
        self.assertNotIn('ongoing', report)
        self.assertEqual(report['count'], 1)

    def test_mixed_recent_gaps_at_retransmit(self):
        from unittest.mock import Mock, patch
        from test_ifc_mixed import SendGaps, tcp_sampler
        sender, gaps = Mock(), SendGaps()
        state = dict(tx=dict(retransmit_packets=1), rx=dict(rx_bytes=13200, out_of_order_bytes=0))
        with patch('test_ifc_mixed.time.monotonic') as clock, patch('test_ifc_mixed.tcp_state', return_value=state):
            for index in range(11):
                clock.return_value = 0 if not index else .1 + index * .02
                gaps.send(sender, index * 1200)
            sample = tcp_sampler(sender, None, [13200], [13200], False, gaps)
            report = sample()['first_retransmit']['send_gaps']
            clock.return_value = .5
            gaps.send(sender, 13200)
            self.assertNotIn('first_retransmit', sample())
            self.assertEqual(sample(final=True)['send_gaps']['count'], 11)
        self.assertEqual((report['count'], report['peak_ms']), (10, 120))
        self.assertEqual([event['offset'] for event in report['recent']], list(range(3600, 13200, 1200)))

    def test_mixed_first_retransmit(self):
        from unittest.mock import patch
        from test_ifc_mixed import SendGaps, tcp_sampler
        gaps = SendGaps()
        state = dict(tx=dict(retransmit_packets=2, retransmit_bytes=2400),
                     rx=dict(rx_bytes=156627600, out_of_order_bytes=0), rto=200, peer_rx_window=65535)
        clean = dict(state, tx=dict(retransmit_packets=0))
        with patch('test_ifc_mixed.tcp_state', side_effect=[clean, clean, state, state, state, state]):
            control = tcp_sampler(None, None, [156625200], [156625200], False, gaps)(final=True)
            self.assertEqual(control['send_gaps']['count'], 0)
            self.assertNotIn('first_retransmit', control)
            sample = tcp_sampler(None, None, [156625200], [156625200], True, gaps)
            self.assertEqual(sample(), dict(retransmits=0, reordered=0))
            first = sample()['first_retransmit']
            self.assertEqual(first, dict(state, submitted=156625200, delivered=156625200,
                                         more_acks=True, rx_extra_bytes=2400,
                                         send_gaps=dict(threshold_ms=10, count=0, peak_ms=0, recent=[])))
            self.assertEqual(sample(), dict(retransmits=2, reordered=0))
            self.assertNotIn('first_retransmit', sample(final=True))
            late = tcp_sampler(None, None, [156625200], [156625200], False, gaps)(final=True)
            self.assertEqual(late['rx_extra_bytes'], 2400)
            self.assertFalse(late['first_retransmit']['more_acks'])
            self.assertEqual(late['first_retransmit']['send_gaps'], first['send_gaps'])

    def test_mixed_reverse_initial_queue(self):
        from test_ifc_mixed import reverse_ready
        initial = dict(tcp=copy.deepcopy(self.before['rows']), udp=copy.deepcopy(self.before['rows']))
        for reverse in ('up', 'down'):
            pairs = copy.deepcopy(initial)
            self.assertTrue(reverse_ready(pairs, reverse, None))
            self.assertTrue(reverse_ready(pairs, reverse, initial))
            pairs['udp'][reverse]['qid'] = 0
            self.assertFalse(reverse_ready(pairs, reverse, None))
            with self.assertRaisesRegex(RuntimeError, 'reverse path'):
                reverse_ready(pairs, reverse, initial)
            for changes in (dict(qid=1), dict(qid=7), dict(qid=0, meter=66)):
                pairs['udp'][reverse].update(changes)
                with self.assertRaisesRegex(RuntimeError, 'reverse path'):
                    reverse_ready(pairs, reverse, None)
            pairs = copy.deepcopy(initial)
            pairs['tcp'][reverse]['gen'] += 1
            with self.assertRaisesRegex(RuntimeError, 'reverse binding'):
                reverse_ready(pairs, reverse, initial)

    def test_fresh_udp_offload(self):
        from unittest.mock import patch
        from test_flow_unbind import observe, PORT
        entry = (f'ipv4 2 udp 17 src={LAN} dst={WAN} sport=47839 dport={PORT} packets=32 '
                 f'src={WAN} dst={NAT} sport={PORT} dport=60001 [HW_OFFLOAD]')
        rows = [line.replace('47731', str(PORT)) + ' ib1=61000000' for line in self.lines]
        tcp = [line.replace('61000000', '21000000') for line in rows]
        for record, legs, expected in ((entry, rows + tcp, (1, 2)), (entry, tcp, (1, 0)),
                                       (entry, rows[:1], (1, 1)),
                                       (entry.replace('60001', '60002'), rows, (0, 2)),
                                       (entry.replace('HW_OFFLOAD', 'OFFLOAD'), rows, (0, 2)),
                                       (entry.replace('udp 17', 'tcp 6'), rows, (0, 2))):
            with patch('test_flow_unbind.snapshot', return_value=[record] + legs), patch('builtins.print'):
                self.assertEqual(observe('fresh0', [47839], {0: 60001}), expected)

    def test_tcp_hold_during_probe_rotation(self):
        from test_ifc_mixed import check_tcp_hold
        pairs = dict(tcp=copy.deepcopy(self.before['rows']), udp=copy.deepcopy(self.before['rows']))
        pairs['tcp']['up']['qid'] = 1
        pairs['udp']['up']['slot'] = '111'
        stable = copy.deepcopy(pairs)
        pairs['udp']['up']['slot'] = '222'
        for suffix in ('', '2'):
            row = dict(active=1, groups=2, direction=0, overflow=0, tcp=1, peertcp=1, bounded=1)
            fields = dict(slot=0xabc, migrated=1, seq=42, ack=42, qid=1, decision=2, kbps=14524)
            row.update({key + suffix: value for key, value in fields.items()})
            self.assertEqual(check_tcp_hold(row, pairs, stable, 'up', suffix), 42)
            pending = dict(row, **{'ack' + suffix: 40})
            self.assertIsNone(check_tcp_hold(pending, pairs, stable, 'up', suffix))
            for name in ('slot', 'migrated', 'qid', 'decision', 'kbps'):
                with self.assertRaises(RuntimeError):
                    check_tcp_hold(dict(row, **{name + suffix: 0}), pairs, stable, 'up', suffix)
            changed = copy.deepcopy(pairs)
            changed['tcp']['up']['gen'] += 1
            with self.assertRaises(RuntimeError):
                check_tcp_hold(row, changed, stable, 'up', suffix)

    def test_unbound_udp_game(self):
        from test_sqm_datagrams import unbound_game
        lines = [line.replace(' BND ', ' UNB IPv4 5T ') + ' ib1=50000de1' for line in self.lines]
        state = dict(game_flows=0, class_flows=[0]*8, game_active=True, mode_name='game', game_last_ms=200)

        def inspect_activity(records, **changes):
            return unbound_game(records, LAN, 47839, 47731, (NAT, 60001), dict(state, **changes))

        self.assertTrue(inspect_activity(lines))
        for records in (lines[:1], lines * 2, [line.replace('60001', '60002') for line in lines],
                        [line.replace('50000de1', '10000de1') for line in lines]):
            self.assertIsNone(inspect_activity(records))
        for changes in (dict(game_active=False), dict(game_last_ms=0), dict(mode_name='idle')):
            self.assertIsNone(inspect_activity(lines, **changes))
        for changes in (dict(game_flows=1), dict(class_flows=[0]*7 + [1])):
            with self.assertRaises(RuntimeError):
                inspect_activity(lines, **changes)

    def test_cold_waits_for_idle_q7_bindings(self):
        import json
        from unittest.mock import patch
        from test_sqm_datagrams import wait_for_idle_game_table
        idle = dict(config_gen=7, active_gen=7, active=True, game_active=False,
                    game_flows=0, class_flows=[0]*8)
        old = dict(idle, class_flows=[0]*7 + [2])
        with patch('test_sqm_datagrams.remote', side_effect=[json.dumps(dict(sqm=state))
                                                            for state in (old, idle)]), \
                patch('test_sqm_datagrams.time.sleep') as pause:
            wait_for_idle_game_table(7)
            pause.assert_called_once_with(1)
        with patch('test_sqm_datagrams.remote', return_value=json.dumps(dict(sqm=idle))), \
                self.assertRaisesRegex(RuntimeError, 'profile changed'):
            wait_for_idle_game_table(8)

    def test_policy(self):
        flow = dict(self.before, replies=50, matches=[[70, 2068, 1]])
        self.assertTrue(match(flow, 69, 2068, 1, 3))
        for args in [(70, 2068, 1, 3), (69, 2050, 1, 3), (69, 2068, 10, 3), (69, 2068, 1, 7)]:
            self.assertFalse(match(flow, *args))
        flow['rows']['down']['meter'] = 64
        self.assertFalse(match(flow, 69, 2068, 1, 3))

    def test_migration(self):
        for direction, meter, reverse in [('up', 66, 'down'), ('down', 64, 'up')]:
            selected = dict(copy.deepcopy(self.before), active=1, migrated=1, epoch=3)
            selected['rows'][direction].update(slot='111', gen=8, qid=1, meter=meter)
            self.assertEqual(validate_lease(selected, self.before, selected, direction), (1, meter))
            for side, change in [(direction, dict(gen=9)), (reverse, dict(gen=8)),
                                 (direction, dict(meter=meter ^ 2)), (reverse, dict(qid=1)),
                                 (direction, dict(dpi=True)), (reverse, dict(dpi=True))]:
                row = copy.deepcopy(selected)
                row['rows'][side].update(change)
                with self.assertRaises(RuntimeError):
                    validate_lease(row, self.before, selected, direction)

    def test_tcp_channel_only(self):
        for direction in ('up', 'down'):
            row = dict(copy.deepcopy(self.before), active=1, migrated=1, epoch=3)
            row['rows']['up']['channel'] = 2
            target = row['rows'][direction]
            target.update(slot='111', gen=8, qid=1)
            self.assertEqual(validate_lease(row, self.before, row, direction, channel_only=True), (1, 127))
            with self.assertRaises(RuntimeError):
                validate_lease(row, self.before, row, direction)
            for change in (dict(channel=1), dict(channel=2 if direction == 'up' else 0,
                                                meter=66 if direction == 'up' else 64)):
                target.update(change)
                with self.assertRaises(RuntimeError):
                    validate_lease(row, self.before, row, direction, channel_only=True)

    def test_rate_and_pressure_are_independent(self):
        row = dict(decision=2, kbps=10000, ul_kbps=20001, dl_kbps=20000,
                   wan_tx_kbps=15000, wan_rx_kbps=15000)
        self.assertTrue(high(row))
        self.assertFalse(pressure(row, 'up'))
        self.assertTrue(pressure(row, 'down'))
        self.assertTrue(low(dict(decision=1, kbps=5000)))
        self.assertFalse(low(dict(decision=1, kbps=0)))


class PolicyEventChecks(unittest.TestCase):
    @staticmethod
    def snapshot(end, limit=128, generation=7):
        import json
        return json.dumps(dict(oaf=dict(gen=generation), rings=dict(l7_write_idx=end, l7_capacity=512),
                               events=[dict(seq=seq) for seq in range(end, end-limit, -1)]))

    def test_policy_window_expands_past_recent_events(self):
        from unittest.mock import call, patch
        from test_ifc_udp_policy import policy_events
        with patch('test_ifc_udp_policy.remote', side_effect=[self.snapshot(1161), self.snapshot(1163, 512)]) as read:
            events = policy_events(1000, 7)
        self.assertEqual([event['seq'] for event in events], list(range(1163, 1000, -1)))
        self.assertEqual(read.call_args_list, [call('airoha-npu-audit snapshot --json --limit 128'),
                                               call('airoha-npu-audit snapshot --json --limit 512')])
        with patch('test_ifc_udp_policy.remote', return_value=self.snapshot(1128)) as read:
            self.assertEqual(len(policy_events(1000, 7)), 128)
            read.assert_called_once()

    def test_policy_window_rejects_lost_evidence(self):
        from unittest.mock import patch
        from test_ifc_udp_policy import policy_events
        for snapshots in ([self.snapshot(999)], [self.snapshot(1002, 1)],
                          [self.snapshot(1002, 2).replace('1001', '1002')],
                          [self.snapshot(1161), self.snapshot(1513, 512)],
                          [self.snapshot(1161), self.snapshot(1162, 512, generation=8)]):
            with patch('test_ifc_udp_policy.remote', side_effect=snapshots), self.assertRaises(RuntimeError):
                policy_events(1000, 7)

    def test_policy_checkpoints_preserve_matches_and_reject_late_conflicts(self):
        import json
        from unittest.mock import call, patch
        from test_ifc_udp_policy import classify
        initial = dict(sqm=dict(mode_name='idle'), oaf=dict(loaded=True, gen=7),
                       running=True, rings=dict(l7_write_idx=1000))
        idle = dict(ready=1, active=0, arming=0, isolated=0)
        event = dict(proto='TCP', src_ip=LAN, dst_ip=WAN, src_port=47839, dst_port=47731,
                     app_id=2068, cat_id=1, seq=1001)
        windows = [[event], [dict(event, seq=1002, src_port=47840)], [dict(event, seq=1003, app_id=2050)]]
        with patch('test_ifc_udp_policy.status', return_value=idle), \
                patch('test_ifc_udp_policy.remote', side_effect=['1', json.dumps(initial), '', '', '']), \
                patch('test_ifc_udp_policy.policy_events', side_effect=windows) as read, patch('builtins.print'):
            with classify(47839, 2068, 1, proto='TCP') as confirm:
                confirm()
                confirm()
                with self.assertRaisesRegex(RuntimeError, 'conflicting'):
                    confirm()
            self.assertEqual(read.call_args_list, [call(1000, 7), call(1001, 7), call(1002, 7)])


class TcpCounterChecks(unittest.TestCase):
    def test_tcp_delta(self):
        from test_ifc_tcp import delta
        before = dict(epoch=2, samples=1, bhi=7, blo=0xffffff00, phi=4, plo=0xffffffff)
        after = dict(epoch=2, samples=4, bhi=8, blo=0x100, phi=5, plo=1)
        self.assertEqual(delta(before, after, 332), dict(payload=332, octets=512, packets=2, overhead=90))
        for change in (dict(epoch=3), dict(samples=1), dict(bhi=6), dict(phi=4)):
            with self.assertRaises(RuntimeError):
                delta(before, dict(after, **change), 332)
        with self.assertRaises(RuntimeError):
            delta(before, after, 513)


class TcpReplayChecks(unittest.TestCase):
    def test_tcp_retransmission(self):
        from test_ifc_tcp import check_delivery
        sent = dict(tx_bytes=6669600, retransmit_bytes=2400)
        received = dict(rx_bytes=6667200)
        check_delivery(sent, received, 6667200)
        check_delivery(sent, dict(rx_bytes=6667600), 6667200)
        with self.assertRaises(RuntimeError):
            check_delivery(sent, dict(rx_bytes=6669601), 6667200)
        for tx, rx, payload in [(dict(sent, retransmit_bytes=0), received, 6667200),
                                (sent, dict(rx_bytes=6666000), 6667200), (sent, received, 6669600)]:
            with self.assertRaises(RuntimeError):
                check_delivery(tx, rx, payload)

    def test_tcp_padding_and_segmentation(self):
        from test_ifc_tcp import check_window
        for packets, octets, data, payload in [(80, 6720, 0, 0), (168, 61632, 80, 48000),
                                               (240, 67200, 160, 48000)]:
            window = dict(packets=packets, octets=octets, payload=payload)
            check_window(window, data, False)
            with self.assertRaises(RuntimeError):
                check_window(window, data, True)
            with self.assertRaises(RuntimeError):
                check_window(window, data + 1, False)

    def test_endpoint_drift(self):
        from replay_tcp import intervals
        rows = [dict(delivered=1200, sender=dict(tx_packets=1, tx_bytes=1200, retransmit_packets=0),
                     receiver=dict(rx_packets=1, rx_bytes=1200, out_of_order_bytes=0)),
                dict(passed=True, restored=True, windows=[dict(octets=7200, payload=0, packets=80),
                                                         dict(octets=1290, payload=1200, packets=1)])]
        self.assertEqual(intervals(rows), '90\n')
        for section, key in [('sender', 'tx_packets'), ('receiver', 'rx_bytes'),
                             ('sender', 'retransmit_packets'), ('receiver', 'out_of_order_bytes')]:
            bad = copy.deepcopy(rows)
            bad[0][section][key] += 1
            with self.assertRaises(RuntimeError):
                intervals(bad)
        bare = [dict(options=[0, 0])] + copy.deepcopy(rows)
        bare[-1]['windows'][0]['octets'] = 6720
        bare[-1]['windows'][1]['octets'] = 1278
        self.assertEqual(intervals(bare), '78\n')
        for options in [[0, 1], [1, 1], [0]]:
            bare[0]['options'] = options
            with self.assertRaises(RuntimeError):
                intervals(bare)
        rows[-1]['windows'][1]['octets'] += 1200
        with self.assertRaises(RuntimeError):
            intervals(rows)


class TcpThresholdChecks(unittest.TestCase):
    def test_thresholds_and_duplicate_poll(self):
        from test_ifc_tcp import ThresholdProbe
        probe = ThresholdProbe()
        phase = 'baseline'
        for i, (rate, bulk, loaded) in enumerate([
                (2500, False, False), (9999, False, True), (9999, False, True), (9999, False, True),
                (10000, False, True), (10000, False, True), (10000, True, True),
                (5001, True, False), (5001, True, False), (5000, True, False), (5000, False, False)]):
            qid = 1 if bulk and loaded else 3
            row = dict(seq=i * 2 + 2, kbps=rate, decision=2 if bulk else 1, qid=qid)
            phase = probe.step(phase, row, (qid, 127), loaded)
            self.assertEqual(phase, probe.step(phase, row, (qid, 127), loaded))
        self.assertEqual(phase, 'done')

    def test_premature_detection(self):
        from test_ifc_tcp import ThresholdProbe
        with self.assertRaises(RuntimeError):
            ThresholdProbe().step('below', dict(seq=2, kbps=9900, decision=2), (3, 127), True)


class LoadChecks(unittest.TestCase):
    def test_socket_receive_delay(self):
        import socket
        import struct
        from test_sqm_datagrams import SCM_TIMESTAMP, receive_delay

        def timestamp(seconds, micros):
            return (socket.SOL_SOCKET, SCM_TIMESTAMP, struct.pack('=qi4x', seconds, micros))

        self.assertAlmostEqual(receive_delay([timestamp(10, 999000)], 11.002), .003)
        for control in ([], [(socket.SOL_SOCKET, SCM_TIMESTAMP, b'')], [timestamp(11, 1)],
                        [timestamp(9, 0)], [timestamp(10, 1000000)]):
            with self.assertRaises(RuntimeError):
                receive_delay(control, 11)

    def test_sample_windows(self):
        from test_sqm_load import latency
        samples = [(i, i + i / 1000) for i in range(101)]
        self.assertEqual(latency(samples, 0, 100), dict(count=100, p50=49, p95=94, p99=98, p100=99))
        with self.assertRaises(RuntimeError):
            latency(samples, 0, 49)
        self.assertEqual(latency(samples, 0, 49, diagnostic=True)['count'], 49)
        self.assertEqual(latency(samples, 101, 102, diagnostic=True), dict(count=0))

    def test_recovery_stops_at_idle(self):
        import json
        from unittest.mock import Mock, patch
        from test_sqm_load import recovery
        def frame(active, flows):
            return ['', json.dumps(dict(sqm=dict(mode_name='idle', game_active=active,
                                                game_flows=flows, game_last_ms=1)))]
        observer = Mock()
        observer.read.side_effect = [frame(True, 0), frame(False, 1), frame(False, 0)]
        with patch('test_sqm_load.time.monotonic', side_effect=[10, 11, 12, 12.5, 13, 13.25]), \
                patch('test_sqm_load.time.sleep'), patch('builtins.print'):
            self.assertEqual(recovery(observer, 10, 3000), 3.25)
        with patch('test_sqm_load.time.monotonic', return_value=17), self.assertRaises(RuntimeError):
            recovery(observer, 10, 3000)

    def test_classified_wed(self):
        from test_sqm_load import policy
        flow = dict(replies=60, matches=[[99, 2068, 1]], rows={
            'up': dict(qid=3, meter=127, channel=2, pse=1),
            'down': dict(qid=0, meter=70, channel=9, pse=3)})
        base = dict(cursor=98, active_gen=2, oaf_gen=1)
        state = dict(base, game_flows=0, game_active=False, flows=[flow])
        self.assertTrue(policy(state, base, False, True))
        for change in (dict(meter=68), dict(qid=3), dict(pse=9)):
            copy_state = copy.deepcopy(state)
            copy_state['flows'][0]['rows']['down'].update(change)
            self.assertFalse(policy(copy_state, base, False, True))
        flow.update(matches=[[99, 2050, 10]])
        state.update(game_flows=2, game_active=True)
        flow['rows']['up']['qid'] = 7
        self.assertFalse(policy(state, base, True, True))
        flow['rows']['down']['meter'] = 127
        self.assertTrue(policy(state, base, True, True))

    def test_observer_framing(self):
        from unittest.mock import Mock, patch
        from test_ifc_tcp import Observer
        observer = Observer.__new__(Observer)
        observer.proc = Mock()
        flags = 'isolated=0 failures=0 rejected=0 epoch=7'
        frame = f'{flags}\n{{}}\n{flags}\nEN'.encode()
        with patch('test_ifc_tcp.select.select', return_value=([1], [], [])), \
                patch('test_ifc_tcp.os.read', side_effect=[frame, b'D\n', b'info\n', b'']):
            self.assertEqual(observer.read(), [flags, '{}'])
            with self.assertRaisesRegex(RuntimeError, 'incomplete CT snapshot'):
                observer.read()
        with patch('test_ifc_tcp.select.select', return_value=([], [], [])):
            with self.assertRaisesRegex(RuntimeError, 'CT poll timeout'):
                observer.read()


class TcpOverloadChecks(unittest.TestCase):
    def test_pre_switch_window(self):
        from test_ifc_tcp import before_demotion, run
        previous = dict(samples=3, kbps=10000, decision=1)
        current = dict(previous, samples=4)
        self.assertTrue(before_demotion(previous, current))
        for other in (None, current, dict(previous, samples=2), dict(previous, decision=2),
                      dict(previous, kbps=9999)):
            self.assertFalse(before_demotion(other, current))
        with self.assertRaisesRegex(RuntimeError, 'pressure test'):
            run('down', 47771, policy='override', target_kbps=24000, pre_switch_kbps=15000)
        with self.assertRaisesRegex(RuntimeError, 'pressure test'):
            run('down', 47771, policy='pressure', target_kbps=17000, pre_switch_kbps=15000)

    def test_switch_during_poll(self):
        from test_ifc_tcp import switch_confirmed
        row = dict(samples=4, kbps=14740, decision=1, wan_rx_kbps=16970, dl_kbps=20000)
        bulk = (1, 127)
        self.assertFalse(switch_confirmed(4, row, bulk, 'down'))
        current = dict(row, samples=5, decision=2)
        self.assertFalse(switch_confirmed(4, current, (3, 127), 'down'))
        self.assertTrue(switch_confirmed(4, current, bulk, 'down'))
        for invalid in (dict(current, samples=6), dict(current, decision=1), dict(current, wan_rx_kbps=14999)):
            with self.assertRaisesRegex(RuntimeError, 'missed loaded'):
                switch_confirmed(4, invalid, bulk, 'down')

    def test_pacing_yields_for_short_records(self):
        from unittest.mock import Mock, patch
        from test_ifc_tcp import pace_stream
        for size in (512, 1200):
            for kbps in (17000, 24000):
                interval = size * 8 / (kbps * 1000)
                stop = Mock()
                with patch('test_ifc_tcp.time.monotonic', side_effect=[0, interval]):
                    self.assertEqual(pace_stream(stop, 0, interval), interval)
                stop.wait.assert_called_once()
                self.assertGreaterEqual(stop.wait.call_args.args[0], interval / 2)
                self.assertLess(stop.wait.call_args.args[0], interval)

    def test_pacing_bounds_late_writes(self):
        from unittest.mock import Mock, patch
        from test_ifc_tcp import pace_stream
        stop = Mock()
        with patch('test_ifc_tcp.time.monotonic', return_value=1):
            self.assertEqual(pace_stream(stop, 0, .0002), .9998)
        stop.wait.assert_not_called()

    def test_directional_gdm_rates(self):
        from test_ifc_tcp import gdm_rates
        first = dict(active_gen=5, uptime_ms=0xffffff00, lan_rx_bytes=0xfffffe00, wan_tx_bytes=0,
                     wan_rx_bytes=100, lan_tx_bytes=100)
        last = dict(first, uptime_ms=744, lan_rx_bytes=3000000-512, wan_tx_bytes=2500000,
                    wan_rx_bytes=3100100, lan_tx_bytes=2400100)
        self.assertEqual(gdm_rates(first, last, 'up'),
                         dict(gdm_ms=1000, ingress_kbps=24000, egress_kbps=20000))
        self.assertEqual(gdm_rates(first, last, 'down'),
                         dict(gdm_ms=1000, ingress_kbps=24800, egress_kbps=19200))
        for invalid in (first, dict(last, active_gen=6), dict(last, uptime_ms=0xfffffe00)):
            with self.assertRaises(RuntimeError):
                gdm_rates(first, invalid, 'down')

    def test_same_window(self):
        from test_ifc_tcp import burst_rates
        start = (0, 1200, 600)
        r = burst_rates(start, (2.8, 8401200, 6300600))
        self.assertEqual(r['goodput_kbps'], 18000)
        self.assertAlmostEqual(r['offered_kbps'], 24000)
        for duration in (0, 2.7, 2.9):
            with self.assertRaises(RuntimeError):
                burst_rates(start, (duration, 8401200, 6300600))

    def test_counter_selection(self):
        from contextlib import ExitStack
        from unittest.mock import patch, call
        from test_ifc_tcp import select_counters
        read = 'airoha-npu-audit sqm-status --json'
        ch2 = '{"sqm":{"queue_armed":[true], "queue_chan":[2]}}'
        ch0 = ch2.replace('[2]', '[0]')
        with patch('test_ifc_tcp.remote', side_effect=[ch2, '', ch0, '', ch2]) as remote:
            with self.assertRaisesRegex(RuntimeError, 'test failure'), ExitStack() as stack:
                select_counters(stack, 0)
                raise RuntimeError('test failure')
            self.assertEqual(remote.call_args_list, [call(read), call('echo counters 0 0 >sqm_qos'),
                                                    call(read), call('echo counters 0 2 >sqm_qos'), call(read)])
        with patch('test_ifc_tcp.remote', return_value=ch2) as remote, ExitStack() as stack:
            select_counters(stack, 2)
        remote.assert_called_once_with(read)

    def test_counter_wrap_and_channel_mismatch(self):
        from test_ifc_tcp import queue_delta
        first = dict(queue_armed=[True], queue_chan=[0], wred=[True],
                     queue_tx=[[0, 0xfffffffe]], queue_drop=[[0, 0xffffffff]])
        last = dict(first, queue_tx=[[20, 2]], queue_drop=[[1, 0]])
        self.assertEqual(queue_delta(first, last, 1), (4, 1))
        for change in [dict(queue_armed=[False]), dict(queue_chan=[2]), dict(wred=[False])]:
            with self.assertRaises(RuntimeError):
                queue_delta(first, dict(last, **change), 1)


class ClientAddressChecks(unittest.TestCase):
    def test_wireless_dhcp(self):
        from unittest.mock import patch
        from test_sqm_load import LAN, client_address
        with patch('test_sqm_load.subprocess.check_output', return_value='10.10.10.20\n') as read:
            self.assertEqual(client_address('en6'), LAN)
            read.assert_not_called()
            self.assertEqual(client_address('en0'), '10.10.10.20')
            read.assert_called_once_with(['ipconfig', 'getifaddr', 'en0'], text=True, timeout=3)
            for addr in (LAN, '10.10.20.20', '10.10.10.0', '10.10.10.1', '10.10.10.255'):
                read.return_value = addr
                with self.assertRaises(RuntimeError):
                    client_address('en0')


class TcpStateChecks(unittest.TestCase):
    def test_partial_drain(self):
        from unittest.mock import Mock, patch
        from test_ifc_tcp import consume_stream
        receiver, done = Mock(), Mock()
        done.is_set.side_effect = [False, True, True, True, True]
        receiver.recv.side_effect = [bytes(3), bytes(5), bytes(2), b'\x00\x08' + bytes(4)]
        delivered = [0]
        with patch('test_ifc_tcp.select.select', side_effect=[([1], [], []), ([], [], []),
                                                            ([1], [], []), ([1], [], [])]), \
                patch('test_ifc_tcp.wait_drain') as wait:
            consume_stream(None, receiver, 8, done, [16], delivered)
            wait.assert_called_once_with(None, receiver, 16, 3)
        self.assertEqual(delivered, [16])

    def test_partial_drain_rejects_corruption_and_eof(self):
        from unittest.mock import Mock, patch
        from test_ifc_tcp import consume_stream
        for tail in (b'', b'\x01'):
            receiver = Mock()
            receiver.recv.side_effect = [bytes(3), tail]
            with patch('test_ifc_tcp.select.select', return_value=([1], [], [])), \
                    self.assertRaisesRegex(RuntimeError, 'incorrect TCP payload'):
                consume_stream(None, receiver, 8, Mock(), [8], [0])

    def test_counter_and_window_offsets(self):
        import struct
        from unittest.mock import Mock, patch
        from test_ifc_tcp import tcp_state
        def info(base):
            raw = bytearray(112)
            struct.pack_into('=11I', raw, 8, *range(base, base+11))
            struct.pack_into('=7Q', raw, 56, *range(base+11, base+18))
            return raw
        with patch('test_ifc_tcp.connection_info', side_effect=[info(1), info(101)]):
            state = tcp_state(Mock(), Mock())
        self.assertEqual([state[k] for k in ('flags', 'rto', 'cwnd', 'pending', 'peer_rx_window')],
                         [1, 2, 5, 7, 108])
        self.assertEqual(state['tx']['retransmit_packets'], 18)
        self.assertEqual(state['rx']['out_of_order_bytes'], 117)

    def test_drain_deadline(self):
        from unittest.mock import patch
        from test_ifc_tcp import wait_drain
        with patch('test_ifc_tcp.tcp_state', return_value={}), patch('builtins.print'), \
                patch('test_ifc_tcp.time.monotonic', side_effect=[10, 10, 12.9, 13]), \
                patch('test_ifc_tcp.select.select', return_value=([], [], [])) as poll:
            with self.assertRaisesRegex(RuntimeError, 'TCP drain timeout'):
                wait_drain(None, None, 1200, 0)
            self.assertAlmostEqual(poll.call_args.args[-1], .1)


class DualLeaseChecks(unittest.TestCase):
    def test_tcp_epoch_retry(self):
        from unittest.mock import Mock
        from test_ifc_tcp import Observer

        flags = 'isolated=0 failures=0 rejected=0 epoch='
        crossed = [flags + '3', '{}', 'old', 'new', flags + '4']
        stable = [flags + '4', '{}', 'new', 'new', flags + '4']
        monitor = Mock()
        monitor.poll.side_effect = [crossed, stable]
        self.assertEqual(Observer.read(monitor), stable[:-1])
        self.assertEqual(monitor.poll.call_args_list[0], monitor.poll.call_args_list[1])
        monitor.poll.side_effect = [crossed] * 3
        with self.assertRaisesRegex(RuntimeError, 'three consecutive'):
            Observer.read(monitor)
        monitor.poll.side_effect = [crossed[:-1] + [crossed[-1].replace('failures=0', 'failures=1')]]
        with self.assertRaisesRegex(RuntimeError, 'IFC error'):
            Observer.read(monitor)

    def test_mixed_reserves_available_client(self):
        import errno
        from contextlib import ExitStack
        from unittest.mock import patch
        from test_ifc_mixed import reserve_client

        records = f'src={LAN} dst={WAN} sport=47864 '
        with ExitStack() as stack, patch('test_ifc_mixed.bind_tcp') as bind:
            bind.side_effect = [OSError(errno.EADDRINUSE, 'busy'), None]
            client, ports = reserve_client(stack, records)
            self.assertEqual(ports, [(47865, 47734), (47866, 47735)])
            self.assertEqual(bind.call_args_list[0].args[0].fileno(), -1)
            bind.assert_called_with(client, 'en6', LAN, 47865)
            self.assertGreaterEqual(client.fileno(), 0)
            bind.side_effect = OSError(errno.EADDRNOTAVAIL, 'interface down')
            with self.assertRaisesRegex(OSError, 'interface down'):
                reserve_client(stack, records)
        self.assertEqual(client.fileno(), -1)

    def test_fresh_ports(self):
        from test_ifc_dual import fresh_ports
        rows = [f'src={LAN} dst={WAN} sport={port} dport=47734' for port in range(47863, 47899)]
        self.assertEqual(fresh_ports('\n'.join(rows[::2])), [(47864, 47734), (47866, 47735)])
        with self.assertRaises(RuntimeError):
            fresh_ports('\n'.join(rows))

    def test_meter_order_and_slot_identity(self):
        from test_ifc_dual import read_pairs
        row = dict(side='down', slot=11, slot2=12, seq=2, seq2=6, ack=2, ack2=6,
                   kbps=12400, kbps2=900, decision=2, decision2=1, qid=1, qid2=3,
                   migrated=1, migrated2=1)
        a = dict(up=dict(slot='a'), down=dict(slot='c'))
        b = dict(up=dict(slot='d'), down=dict(slot='b'))
        self.assertEqual([x['kbps'] for x in read_pairs(row, [a, b])], [900, 12400])
        for bad in (dict(up=b['up']), dict(b, up=a['down']), dict(b, down=dict(slot='e'))):
            with self.assertRaises(RuntimeError):
                read_pairs(row, [a, bad])
