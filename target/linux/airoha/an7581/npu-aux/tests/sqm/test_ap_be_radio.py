"""Offline tests of the CT AP trial and survey accounting."""
import unittest
from unittest.mock import patch

from test_sqm_ap_be import ap_queue, read_radio, window


SAMPLE = """Interface phy0-ap0
    channel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz
Station 02:00:00:00:00:01 (on phy0-ap0)
    authorized: yes
    associated at [boottime]: 10.2s
    tx bitrate: 229.4 MBit/s HE-MCS 9
    rx bitrate: 206.5 MBit/s HE-MCS 8
    tx retries: 90
    tx failed: 85
Survey data from phy0-ap0
    frequency: 2412 MHz [in use]
    channel active time: 2000 ms
    channel busy time: 300 ms
Survey data from phy0-ap0
    frequency: 2417 MHz
    channel active time: 600 ms
    channel busy time: 222 ms
"""


class RadioTest(unittest.TestCase):
    def test_active_survey(self):
        first = dict(read_radio(SAMPLE), seconds=1.1)
        last = dict(first, active=7000, busy=4050, retries=97, failed=86, seconds=6.1)
        result = window([first, last])
        self.assertEqual(result['busy_percent'], 75)
        self.assertEqual((result['retries'], result['failed']), (7, 1))
        self.assertEqual(result['rates'][0]['rx'], '206.5 MBit/s HE-MCS 8')

    def test_reject_ambiguous_sample(self):
        for raw in (SAMPLE * 2, SAMPLE.replace('[in use]', ''), SAMPLE.replace('20 MHz', '40 MHz'),
                    SAMPLE.replace('yes', 'no'), SAMPLE.replace('2417 MHz', '2417 MHz [in use]')):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                read_radio(raw)

    def test_reject_mixed_window(self):
        first = dict(read_radio(SAMPLE), seconds=1)
        last = dict(first, active=3000, busy=1000, seconds=4)
        for change in (dict(association='2s'), dict(station='new'), dict(frequency=2437),
                       dict(active=2000), dict(busy=299), dict(busy=1301), dict(retries=0), dict(failed=0)):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                window([first, dict(last, **change)])

    @patch('test_sqm_ap_be.remote', return_value='interface=phy0-ap0')
    @patch('test_sqm_ap_be.radio', return_value=read_radio(SAMPLE))
    @patch('test_sqm_ap_be.select.select', return_value=([True], [], []))
    @patch('test_sqm_ap_be.subprocess.Popen')
    def test_restore_on_error(self, popen, *_):
        proc = popen.return_value.__enter__.return_value
        proc.stdout.readline.return_value = b'AP BE profile=47 nl80211 result=0\n'
        proc.communicate.return_value = (b'AP BE profile=0 nl80211 result=0\n', None)
        proc.returncode = 0
        with self.assertRaisesRegex(RuntimeError, 'probe error'):
            with ap_queue(b'helper', '47', []):
                raise RuntimeError('probe error')
        proc.communicate.assert_called_once_with(b'done\n', timeout=25)
        proc.returncode = 1
        with self.assertRaisesRegex(RuntimeError, 'restoration'):
            with ap_queue(b'helper', '47', []):
                pass


if __name__ == '__main__':
    unittest.main()
