"""Offline contract checks for the CT Wi-Fi ACK lab."""
import unittest
from unittest.mock import patch

import test_ct_ack as ack
from test_sqm_load import NAT, WAN, streams
from test_sqm_oneway import mixed_paths
from test_sqm_reversals import association, verify_paths


class ReplyPathTest(unittest.TestCase):
    def test_bidirectional_reversal_paths(self):
        up = dict(pse=1, qid=1, meter=127, channel=2)
        down = dict(pse=3, qid=0, meter=64, channel=9)
        pair = dict(up=up, down=down)
        rows = [[pair] * 4 for _ in range(7)]
        verify_paths(rows, 2, hardware=True, band='5')
        with self.assertRaises(RuntimeError):
            verify_paths(rows, 2, hardware=True, band='2.4')
        with self.assertRaises(RuntimeError):
            verify_paths(rows, 2)
        for wrong in [dict(up=up), dict(down=down), dict(pair, up=dict(up, qid=3)),
                      dict(pair, down=dict(down, channel=8))]:
            with self.assertRaises(RuntimeError):
                verify_paths([[wrong] * 4] * 7, 2, hardware=True, band='5')
        rows[3][2] = dict(pair, down=dict(down, gen=2))
        with self.assertRaises(RuntimeError):
            verify_paths(rows, 2, hardware=True)

    @patch('test_sqm_reversals.remote')
    @patch('test_sqm_reversals.subprocess.check_output')
    def test_reversal_association(self, ifconfig, remote):
        mac = '02:12:34:56:78:90'
        ifconfig.return_value = 'ether ' + mac + '\n'
        remote.return_value = 'authorized:\tyes\n'
        for band, interface in [('2.4', 'phy0-ap0'), ('5', 'phy1-ap0')]:
            self.assertEqual(association(band), mac)
            remote.assert_called_with(f'iw dev {interface} station get {mac}')
        remote.return_value = 'authorized:\tno\n'
        with self.assertRaises(RuntimeError):
            association('5')

    def test_same_socket_reversal_paths(self):
        up = {'up': dict(pse=1, qid=1, meter=127, gen=1)}
        down = {'down': dict(pse=3, qid=0, meter=64, gen=2)}
        steady = [up, up]
        all_up, mixed, held = steady + [up, up], steady + [down, down], steady + [{}, {}]
        rows = [all_up, mixed, all_up, held, held, held, all_up]
        verify_paths(rows, 2)
        for phase, wrong in [(0, held), (1, all_up), (2, held), (3, mixed),
                             (4, all_up), (5, [{}, up, up, {}]), (6, held),
                             (6, steady + [up, {'up': dict(up['up'], qid=3)}]),
                             (5, [up, {'up': dict(up['up'], gen=2)}, {}, {}])]:
            trial = rows.copy()
            trial[phase] = wrong
            with self.assertRaises(RuntimeError):
                verify_paths(trial, 2)
        with self.assertRaises(RuntimeError):
            verify_paths(rows[:-1], 2)

    def test_adaptive_thresholds(self):
        stats = [dict(samples=4, up_rate=8000, up_air=64000, down_rate=3200, down_air=32000)
                 for _ in range(6)]
        result = dict(queues={7: dict(drop=0)}, phases=[dict(probes={
            side: dict(path_ms=dict(p95=9.999)) for side in ('up', 'down')}) for _ in range(3)])
        ack.adaptive_checks(result, stats, 4)
        for record, key, bad in [(stats[0], 'samples', 3), (stats[2], 'down_rate', 0),
                                 (result['queues'][7], 'drop', 1),
                                 (result['phases'][1]['probes']['down']['path_ms'], 'p95', 10)]:
            with patch.dict(record, {key: bad}), self.assertRaises(RuntimeError):
                ack.adaptive_checks(result, stats, 4)

    @patch('builtins.print')
    def test_two_downloads_return(self, _):
        lan = '10.10.10.20'
        local = dict(start=dict(connected=[dict(local_port=41000+i) for i in range(4)]))
        public = dict(start=dict(connected=[dict(remote_port=51000+i) for i in range(4)]))
        up = [f'{i} orig={lan}:{41000+i}->{WAN}:5600 new={NAT}:{51000+i}->{WAN}:5600 '
              'data=7f1100 bind_gen=1 ib2=20' for i in range(4)]
        down = [f'{i+4} orig={WAN}:5600->{NAT}:{51000+i} new={WAN}:5600->{lan}:{41000+i} '
                'data=404000 bind_gen=1 ib2=60' for i in range(2, 4)]
        middle = up[:2] + down
        last = up[:2] + [s.replace('gen=1', 'gen=2') for s in up[2:]]
        samples = [up, up, middle, middle, last, last]

        def verify(rows):
            mixed_paths(rows, local, public, lan, 5600, True, True, True, downloads=2)

        verify(samples)
        for index, wrong in [(2, up[:3] + down[1:]), (3, middle[:-1]), (4, last + down[:1]),
                             (4, up[:2] + last[3:]), (5, up), (5, [last[0].replace('gen=1', 'gen=2'),
                                                                    *last[1:]])]:
            trial = samples.copy()
            trial[index] = wrong
            with self.assertRaises(RuntimeError):
                verify(trial)

    @patch('builtins.print')
    def test_mixed_switch(self, _):
        lan = '10.10.10.20'
        local = dict(start=dict(connected=[dict(local_port=p) for p in (41000, 41001)]))
        public = dict(start=dict(connected=[dict(remote_port=p) for p in (51000, 51001)]))
        up = [f'{j} orig={lan}:{41000+j}->{WAN}:5600 new={NAT}:{51000+j}->{WAN}:5600 '
              'data=7f1100 bind_gen=1 ib2=20' for j in range(2)]
        down = [f'{j+2} orig={WAN}:5600->{NAT}:{51000+j} new={WAN}:5600->{lan}:{41000+j} '
                'data=404000 bind_gen=1 ib2=60' for j in range(2)]
        switch = up + down[1:]
        samples = [up, up, switch, switch, switch, up[:1]]
        mixed_paths(samples, local, public, lan, 5600, True)
        mixed_paths([up + down] * 6, local, public, lan, 5600, False)
        changed = [up, up] + [up[:1] + down[1:]] * 4
        mixed_paths(changed, local, public, lan, 5600, True, True)
        again = changed[:4] + [up, up]
        mixed_paths(again, local, public, lan, 5600, True, True, True)
        for wrong in (changed[4], up[:1], up + down[1:],
                      [up[0].replace('gen=1', 'gen=2'), up[1]]):
            with self.assertRaises(RuntimeError):
                mixed_paths(again[:4] + [wrong, up], local, public, lan, 5600, True, True, True)
        with self.assertRaises(RuntimeError):
            mixed_paths(samples, local, public, lan, 5600, True, True)
        with self.assertRaises(RuntimeError):
            mixed_paths(changed, local, public, lan, 5600, True, False)
        for i, bad in [(0, switch), (2, up), (3, up + down[:1]), (3, up + down),
                       (4, []), (4, [s.replace('gen=1', 'gen=2') for s in switch])]:
            trial = samples.copy()
            trial[i] = bad
            with self.assertRaises(RuntimeError):
                mixed_paths(trial, local, public, lan, 5600, True)

    def test_direction_and_queue(self):
        lan = '10.10.10.20'
        report = dict(start=dict(connected=[dict(local_host=lan, local_port=41000, remote_host=WAN)]))
        server = dict(start=dict(connected=[dict(remote_host=NAT, remote_port=41000, local_host=WAN)]))
        up = (f'0 orig={lan}:41000->{WAN}:5600 new={NAT}:41000->{WAN}:5600 '
              'data=7f1100 bind_gen=1 ib2=20')
        down = (f'1 orig={WAN}:5600->{NAT}:41000 new={WAN}:5600->{lan}:41000 '
                'data=404000 bind_gen=1 ib2=60')

        def verify(rows, software=False):
            return streams(rows, report, server, lan, 5600, True, 1, software_reply=software)

        self.assertEqual(set(verify([up], True)[41000]), {'up'})
        self.assertEqual(set(verify([up, down])[41000]), {'up', 'down'})
        server['start']['connected'][0]['remote_port'] = 51001
        translated = down.replace(f'{NAT}:41000', f'{NAT}:51001')
        rows = streams([translated], report, server, lan, 5600, True, 1, download_only=True)
        self.assertEqual(set(rows[41000]), {'down'})
        with self.assertRaises(RuntimeError):
            streams([down], report, server, lan, 5600, True, 1, download_only=True)
        for invalid in (translated.replace(f'{lan}:41000', f'{lan}:41001'),
                        translated.replace(f'{NAT}:51001', f'{NAT}:invalid')):
            with self.assertRaisesRegex(RuntimeError, 'invalid NAT mapping'):
                streams([invalid], report, server, lan, 5600, True, 1, download_only=True)
        with self.assertRaisesRegex(RuntimeError, 'conflicting offload directions'):
            streams([translated], report, server, lan, 5600, True, 1, software_reply=True, download_only=True)
        server['start']['connected'][0]['remote_port'] = 41000
        for rows, sw in [([up], False), ([up, down], True), ([], True),
                         ([up.replace('1100', '1300')], True)]:
            with self.assertRaises(RuntimeError):
                verify(rows, sw)

    @patch.object(ack, 'remote')
    @patch.object(ack, 'shape')
    def test_restore_port_on_failure(self, shape, remote):
        with self.assertRaisesRegex(RuntimeError, 'stop'), ack.control(5610, 128, 4, [], []):
            raise RuntimeError('stop')
        remote.assert_called_with(f'echo 0 > {ack.PARAMS}/ct_port')
        for port, kib in [(5599, 128), (5680, 128), (5600, 63), (5600, 513)]:
            with self.assertRaises(RuntimeError), ack.control(port, kib, 4, [], []):
                self.fail()

    @patch.object(ack, 'counters', return_value=dict(port=0, cpu=[5], updates=100))
    @patch.object(ack, 'remote')
    @patch.object(ack, 'shape')
    def test_baseline_hides_previous_counts(self, shape, remote, counters):
        stats = []
        with ack.control(5600, -1, 4, [], stats) as read:
            read(0, 1)
        self.assertEqual(stats, [dict(port=0, cpu=[5])])


if __name__ == '__main__':
    unittest.main()
