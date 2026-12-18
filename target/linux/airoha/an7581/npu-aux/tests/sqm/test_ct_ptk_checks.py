"""Offline checks for the CT rekey and RX BA experiments."""
from collections import Counter
import unittest
from unittest.mock import Mock

import test_ct_ptk as ptk


class RekeyTest(unittest.TestCase):
    def setUp(self):
        self.sta = dict(since='1.500')
        self.events = ['rekeying PTK', 'sending 3/4', 'EAPOL-4WAY-HS-COMPLETED']

    def test_rekey_without_retry(self):
        result = ptk.outcome(self.events, self.sta, self.sta)
        self.assertTrue(ptk.passed(True, result, {}))
        self.assertFalse(ptk.passed(False, result, {}))
        for report in [dict(error='timeout'), dict(epoch_ok=False), dict(accounting=False)]:
            self.assertFalse(ptk.passed(True, result, report))

    def test_rekey_with_retry(self):
        lines = self.events[:2] + ['EAPOL-Key timeout'] + self.events[1:]
        result = ptk.outcome(lines, self.sta, self.sta)
        self.assertEqual(result['events']['EAPOL-Key timeout'], 1)
        self.assertFalse(ptk.passed(True, result, {}))

    def test_continuous_rekey(self):
        for minimum in (3, 5):
            epochs = list(range(92, 94 + 2 * minimum, 2))
            lines = self.events * minimum
            self.assertTrue(ptk.outcome(lines, self.sta, self.sta, minimum=minimum,
                                        generations=epochs)['rekey_ok'])
            self.assertFalse(ptk.outcome(lines, self.sta, self.sta, minimum=minimum + 1,
                                         generations=epochs)['rekey_ok'])
            for bad in [None, epochs[:-1], [92, 93] + epochs[2:], [92, 96] + epochs[2:]]:
                self.assertFalse(ptk.outcome(lines, self.sta, self.sta, minimum=minimum,
                                             generations=bad)['rekey_ok'])

    def test_reconnect_completion_does_not_count(self):
        lines = self.events[:2] + ['EAPOL-Key timeout', 'AP-STA-DISCONNECTED',
                                   'sending 3/4', self.events[-1]] + self.events * 2
        self.assertFalse(ptk.outcome(lines, self.sta, self.sta, minimum=3,
                                     generations=[92, 94, 96, 98])['rekey_ok'])

    def test_order_and_missing_m3(self):
        for lines in [self.events[::2], self.events[:2] * 2 + self.events[2:] * 2]:
            self.assertFalse(ptk.outcome(lines, self.sta, self.sta,
                                         generations=[2, 4, 6][:len(lines) // 3 + 1])['rekey_ok'])

    def test_reconnect_and_incomplete_logs(self):
        for sta in [dict(since=None), dict(since='2.000')]:
            self.assertFalse(ptk.outcome(self.events, self.sta, sta)['rekey_ok'])
        for lines in [[], self.events[:-1], self.events[::-1], self.events * 2,
                      self.events + ['AP-STA-DISCONNECTED']]:
            self.assertFalse(ptk.outcome(lines, self.sta, self.sta)['rekey_ok'])


class BurstTest(unittest.TestCase):
    def setUp(self):
        self.sections = [dict(epochs=[n] * 3, first=dict(eligible=6, matches=0),
                              rest=dict(eligible=594, matches=0)) for n in (2, 4)]
        self.stats = dict(eligible=1200, matches=0, drops=0, generation=2, end_generation=4)
        self.seen = Counter(range(1200))

    def report(self, rekey=True):
        return ptk.validate(self.sections, self.stats, self.seen, rekey)

    def test_epoch_within_burst(self):
        self.assertTrue(self.report()['epoch_ok'])
        self.assertFalse(self.report(False)['epoch_ok'])
        self.sections[1]['epochs'][1] = 3
        self.assertFalse(self.report()['epoch_ok'])
        self.sections[1]['epochs'] = [2] * 3
        self.stats['end_generation'] = 2
        self.assertTrue(self.report(False)['epoch_ok'])

    def test_missing_first_six(self):
        self.assertTrue(self.report()['accounting'])
        self.sections[0]['first']['eligible'] = 0
        self.sections[0]['rest']['eligible'] += 6
        self.assertFalse(self.report()['accounting'])

    def test_partial_reception(self):
        self.sections.pop()
        self.assertFalse(self.report()['epoch_ok'])
        self.assertFalse(self.report()['accounting'])

    def test_last_probe_only_for_new_observations(self):
        previous = dict(inspected=0, eligible=0, matches=0, drops=0, probes=0xffffffff, host=1)
        current = dict(previous, descriptor=dict(offset=74, length=367))
        self.assertNotIn('last_probe', ptk.delta(previous, current))
        current['probes'] = 5
        row = ptk.delta(previous, current)
        self.assertEqual(row['probes'], 6)
        self.assertEqual(row['last_probe'], current['descriptor'])

    def test_missing_request_with_duplicate(self):
        del self.seen[10]
        self.seen[5] += 1
        self.assertFalse(self.report()['accounting'])

    def test_nat_change(self):
        channel = Mock()
        packet = b'ctRx' + bytes(247)
        channel.recvfrom.side_effect = [(packet, (ptk.NAT, p)) for p in (47600, 47601)]
        peer = {}
        ptk.read_request(channel, self.seen, peer, 1)
        with self.assertRaisesRegex(RuntimeError, 'invalid UDP peer'):
            ptk.read_request(channel, self.seen, peer, 1)


if __name__ == '__main__':
    unittest.main()
