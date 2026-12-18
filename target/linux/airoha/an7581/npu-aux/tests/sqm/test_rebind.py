import copy
import shlex
import subprocess
import unittest
from unittest.mock import patch

import test_flow_unbind as flow
from observe_rebind import verify


class DumpTest(unittest.TestCase):
    def test_summary(self):
        tables = []

        def read(command):
            awk, script, table = shlex.split(command)
            self.assertEqual(awk, 'awk')
            tables.append(table)
            slots = [(index, 'BND') for index in range(0xe1, 0xe1 + 100)]
            slots.append((0x200, 'UNB') if table == 'entries' else (0x201, 'BND'))
            raw = ''.join(f'{slot:05x} {state} orig=private ib1=61000000 ib2=00000000 packets=1 bytes=42\n'
                          for slot, state in slots)
            output = subprocess.check_output(['awk', script], input=raw, text=True)
            self.assertNotIn('private', output)
            truncated = subprocess.check_output(['awk', script], input=raw[:-3], text=True)
            self.assertTrue(truncated.endswith(' 0\n'))
            return output

        with patch.object(flow, 'remote', side_effect=read):
            dumps = flow.check_dumps(set(range(0xe1, 0xe1 + 100)))
        self.assertEqual(tables, ['entries', 'bind'])
        for result in dumps.values():
            self.assertEqual(result['targets'], 100)
            self.assertEqual(result['rows'], 101)
            self.assertGreater(result['bytes'], 4096)

    def test_final_batch(self):
        events = []

        def exercise(phase, ports, slots):
            events.append(phase)
            if slots is not None:
                slots.update(range(ports[0], ports[0] + 100))

        state = dict(ready=1, active=0, arming=0, isolated=0)
        with patch.object(flow, 'status', return_value=state), patch.object(flow, 'remote', return_value=''), \
                patch.object(flow, 'exercise', side_effect=exercise), patch.object(flow, 'print'), \
                patch.object(flow, 'check_dumps', side_effect=events.append):
            flow.run(fresh_batches=2, verify_dumps=True)
        self.assertEqual(events, ['fresh0', 'fresh50', set(range(48050, 48150))])

    def test_invalid_dump(self):
        first = '000e1 BND 255 1\n'
        last = '000e5 BND 255 1\n'
        tail = ''.join(f'{slot:05x} BND 255 1\n' for slot in range(256, 276))
        targets = {0xe1, 0xe5}
        for prefix in (first + first + last, last + first, first, first + last.replace('BND', 'UNB'),
                       first + last + '000e6 XYZ 255 1\n', first + last + '000eg BND 255 1\n',
                       first + last + '000e6 BND 255 0\n', first + last + '\n'):
            with self.subTest(prefix=prefix), self.assertRaises(RuntimeError):
                flow.verify_dump('entries', prefix + tail, targets)
        for text in (first + last + tail.replace('BND', 'UNB'), (first + last + tail)[:-1],
                     ''.join((first + last + tail).splitlines(True)[:16])):
            with self.assertRaises(RuntimeError):
                flow.verify_dump('bind', text, targets)

    def test_requires_fresh_batches(self):
        with patch.object(flow, 'status') as status, self.assertRaisesRegex(RuntimeError, 'fresh-batches'):
            flow.run(verify_dumps=True)
        status.assert_not_called()


class RebindTest(unittest.TestCase):
    def setUp(self):
        self.frames = []
        for tick in range(12):
            active = 4 <= tick < 8
            rows = [['011d4' if active else '012e0', 'up', tick, False, 3,
                     '1' if tick < 8 else '3', True],
                    ['01958', 'down', tick, False, 3, '1', True]]
            self.frames.append(dict(ifc=int(active), rows=rows))

    def test_migration(self):
        verify(self.frames, 'up', [3860, 10, 0, 0], [30, 30])
        for frame in self.frames:
            for row in frame['rows']:
                row[1] = 'up' if row[1] == 'down' else 'down'
        verify(self.frames, 'down', [3860, 10, 0, 0], [30, 30])

    def test_bad_binding(self):
        for change in ('duplicate', 'missing', 'stale', 'reverse', 'ethernet', 'idle'):
            with self.subTest(change=change):
                frames = copy.deepcopy(self.frames)
                rows = frames[6]['rows']
                if change == 'duplicate':
                    rows.append(rows[0])
                elif change == 'missing':
                    rows[0][5] = None
                elif change == 'stale':
                    for frame in frames[8:]:
                        frame['rows'][0][5] = '1'
                elif change == 'reverse':
                    rows[1][5] = '2'
                elif change == 'ethernet':
                    rows[0][6] = False
                elif change == 'idle':
                    for frame in frames[4:8]:
                        frame['rows'][0][2] = 4
                with self.assertRaises(ValueError):
                    verify(frames, 'up', [3860, 10, 0, 0], [30, 30])

    def test_bad_counters(self):
        for delta, counts in [([0, 0, 0, 0], [30, 30]), ([3860, 10, 0, 1], [30, 30]),
                              ([3860, 10, 0, 0], [30, 29]), ([3861, 10, 0, 0], [30, 30])]:
            with self.assertRaises(ValueError):
                verify(self.frames, 'up', delta, counts)


if __name__ == '__main__':
    unittest.main()
