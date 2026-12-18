"""Offline checks for the CT TRY1 burst test."""
from collections import Counter
import unittest
from unittest.mock import patch

import test_tdma_retry_live as live


class DeliveryTest(unittest.TestCase):
    def test_observe_and_suppress(self):
        live.verify_delivery(2, Counter([0, 1, 0]), dict(eligible=3, matches=1, drops=0))
        live.verify_delivery(2, Counter([1, 0]), dict(eligible=3, matches=1, drops=1))

    def test_duplicate_cannot_fill_gap(self):
        for rows in ([0, 0], [0, 2], [0, 1, 1]):
            with self.assertRaises(RuntimeError):
                live.verify_delivery(2, Counter(rows), dict(eligible=2, matches=0, drops=0))

    def test_unaccounted_drop(self):
        with self.assertRaises(RuntimeError):
            live.verify_delivery(2, Counter([0, 1]), dict(eligible=3, matches=1, drops=0))


class ProductionTest(unittest.TestCase):
    def test_delivery_with_background_traffic(self):
        from test_tdma_delivery import verify_production
        stats = dict(inspected=50, eligible=40, probes=7, matches=3, drops=3, failures=0)
        verify_production(3, Counter([0, 1, 2]), stats)
        for packets in ([0, 0, 2], [0, 1, 2, 2], [0, 1, 3]):
            with self.assertRaises(RuntimeError):
                verify_production(3, Counter(packets), stats)
        for key, value in [('inspected', 39), ('eligible', 2), ('probes', 2), ('drops', 2), ('failures', 1)]:
            with self.assertRaises(RuntimeError):
                verify_production(3, Counter([0, 1, 2]), dict(stats, **{key: value}))

    @patch('test_tdma_delivery.remote')
    def test_read_only_counters(self, remote):
        from test_tdma_delivery import production_counters
        remote.return_value = '2 0xffffffff 10 9 1 1 0 4'
        self.assertEqual(production_counters()['probes'], 4)
        self.assertNotIn('32 0', remote.call_args.args[0])
        for invalid in ('1 0xffffffff', '2 100', '0 0'):
            remote.return_value = invalid + ' 10 9 1 1 0 4'
            with self.assertRaises(RuntimeError):
                production_counters()


class ControlTest(unittest.TestCase):
    def setUp(self):
        self.commands = []

        def board(cmd):
            self.commands.append(cmd)
            return '0x0002'

        self.remote = patch.object(live, 'remote', side_effect=board).start()
        self.counts = patch.object(live, 'counters').start()
        self.addCleanup(patch.stopall)
        self.empty = [0] * 8

    def test_counter_wrap(self):
        self.counts.side_effect = [[0, 0, 0xffffffff, 0, 0, 0, 0, 0],
                                   [0, live.BUDGET - 2, 1, 2, 1, 1, 0, 2]]
        with live.enabled(2, 3) as stats:
            pass
        self.assertEqual(stats['inspected'], 2)
        self.assertEqual(stats['drops'], 1)

    def test_paused_generation(self):
        self.remote.side_effect = lambda cmd: '0x0003'
        with self.assertRaisesRegex(RuntimeError, 'inactive WCID'), live.enabled(2, 3):
            self.fail()
        self.counts.assert_not_called()

    def test_active_owner(self):
        self.counts.return_value = [1, 99] + self.empty[2:]
        with self.assertRaisesRegex(RuntimeError, 'already active'), live.enabled(1, 3):
            self.fail()
        self.assertNotIn('devmem 0x8403f500 32 ', ''.join(self.commands))
        self.assertIn('rmdir', self.commands[-1])

    def test_budget_exhausted(self):
        self.counts.side_effect = [self.empty, [0, 0, live.BUDGET, 0, 0, 0, 0, 0]]
        with self.assertRaisesRegex(RuntimeError, 'budget'), live.enabled(2, 3):
            pass

    def test_cleanup_after_read_failure(self):
        self.counts.side_effect = [self.empty, OSError('readback')]
        with self.assertRaisesRegex(OSError, 'readback'), live.enabled(1, 3):
            pass
        self.assertIn('devmem 0x8403f500 32 0', self.commands[-2])
        self.assertIn('devmem 0x8403f504 32 0', self.commands[-1])
        self.assertIn('rmdir', self.commands[-1])


if __name__ == '__main__':
    unittest.main()
