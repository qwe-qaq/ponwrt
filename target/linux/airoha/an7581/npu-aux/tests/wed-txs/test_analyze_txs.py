import unittest

from analyze_txs import HEADER, analyze


STA = "02:00:00:00:00:01"
AQM = "tid ac tx-packets\n" + "".join(
    f"{tid} {ac} 0\n" for tid, ac in enumerate([2, 3, 3, 2, 1, 1, 0, 0]))


def capture(count=0, active=(), lifetime=123, wcid=2):
    lines = [HEADER, "02:00:00:00:00:02 3 789 0 999 999 0 0"]
    for tid in range(8):
        delta = 250 if tid in active else 0
        lines.append(f"{STA} {wcid} {lifetime} {tid} {count+delta} {count+delta*2} 0 0")
    return "\n".join(lines)


class TestTxs(unittest.TestCase):
    def test_adjusted(self):
        result = analyze(STA, [capture(), capture(10), capture(15, [6])], 10, 5, AQM)
        self.assertEqual(result["candidate_tid"], 6)
        self.assertEqual(result["candidate_ac"], "VO")
        self.assertEqual(result["rows"][6]["mpdu"]["net"], 500)
        self.assertEqual(result["rows"][2]["reports"]["net"], 0)

    def test_unknown(self):
        for active in ([], [2, 3]):
            self.assertIsNone(analyze(STA, [capture(), capture(), capture(0, active)],
                                      1, 1, AQM)["candidate_tid"])
        r = analyze(STA, [capture(), capture(), capture(0, [4])], 1, 1)
        self.assertIsNone(r["candidate_ac"])
        mismatch = capture(0, [4]).replace("4 250 500", "4 250 0")
        self.assertIsNone(analyze(STA, [capture(), capture(), mismatch], 1, 1)["candidate_tid"])

    def test_invalid(self):
        for last in (capture(1), capture(5, lifetime=124), capture(5, wcid=1),
                     capture(5).rsplit("\n", 1)[0], capture(5)+"\n"+capture(5)):
            with self.assertRaises(ValueError):
                analyze(STA, [capture(), capture(2), last], 1, 1)
        for duration in (0, -1, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                analyze(STA, [capture()]*3, duration, 1)
        with self.assertRaises(ValueError):
            analyze(STA, [capture()]*3, 1, 1, "tid ac\n0 1\n")


if __name__ == "__main__":
    unittest.main()
