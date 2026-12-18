import unittest

from test_tdma_probe import summarize


def record(index, control):
    return f'{index} 0 3 1000016f 80047800 6000 10000 {control} 0 8 45 0 1100 1 1\n'


class ProbeTest(unittest.TestCase):
    def test_pm_changes(self):
        data = record(0, 'd188') + record(1, 'c188') + record(0, 'c988') + record(1, 'd988')
        result = summarize(data, 3)
        self.assertEqual(result['observed'], 2)
        self.assertEqual(result['power_mgmt'], 2)
        self.assertEqual(result['changed_retries'], [0, 1])
        self.assertEqual(result['missing'], list(range(2, 1200)))

    def test_retry_without_change(self):
        data = record(0, 'd188') + record(0, 'd988') + record(1, 'c988')
        self.assertEqual(summarize(data, 3)['changed_retries'], [])

    def test_wrong_station_or_invalid_record(self):
        with self.assertRaises(RuntimeError):
            summarize(record(0, 'd188'), 4)
        for data in (record(-1, 'c188'), record(1200, 'c188'), '1 2'):
            with self.assertRaises(RuntimeError):
                summarize(data, 3)
