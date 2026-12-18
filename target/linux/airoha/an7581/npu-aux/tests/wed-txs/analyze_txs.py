"""Compare saved per-STA WED TXS snapshots. No router access is required."""

import argparse
import json
import math
from pathlib import Path

HEADER = "station wcid start_ns tid reports mpdu retries failed"
COLUMNS = HEADER.split()[4:]
AC = ("VO", "VI", "BE", "BK")


def snapshot(text, station):
    lines = text.splitlines()
    if not lines or lines[0].strip() != HEADER:
        raise ValueError("missing wed_txs_tid header")
    rows, identities = {}, set()
    for line in lines[1:]:
        fields = line.split()
        if not fields or fields[0].lower() != station.lower():
            continue
        if len(fields) != 8 or not all(s.isdecimal() for s in fields[1:]):
            raise ValueError("malformed TXS row")
        wcid, start, tid, *counts = map(int, fields[1:])
        if not start or tid in rows:
            raise ValueError("missing lifetime or duplicate TID")
        identities.add((wcid, start))
        rows[tid] = counts
    if len(identities) != 1 or set(rows) != set(range(8)):
        raise ValueError("need one station lifetime with TIDs 0..7")
    return identities.pop(), rows


def ac_map(text):
    lines = text.splitlines()
    if not lines or lines[0].split()[:2] != ["tid", "ac"]:
        raise ValueError("missing aqm header")
    result = {}
    for line in lines[1:]:
        if not line.strip():
            continue
        tid, ac = map(int, line.split()[:2])
        if tid not in range(8):
            continue
        if tid in result or ac not in range(4):
            raise ValueError("ambiguous TID to AC mapping")
        result[tid] = AC[ac]
    if len(result) != 8:
        raise ValueError("incomplete TID to AC mapping")
    return result


def analyze(station, captures, idle_seconds, test_seconds, aqm=None):
    if not all(math.isfinite(t) and t > 0 for t in (idle_seconds, test_seconds)):
        raise ValueError("durations must be finite and positive")
    samples = [snapshot(text, station) for text in captures]
    if len({identity for identity, _ in samples}) != 1:
        raise ValueError("station changed or re-associated")
    idle, before, after = [rows for _, rows in samples]
    mapping = ac_map(aqm) if aqm is not None else {}
    rows = []
    for tid in range(8):
        row = {"tid": tid, "ac": mapping.get(tid)}
        for name, a, b, c in zip(COLUMNS, idle[tid], before[tid], after[tid]):
            if not a <= b <= c:
                raise ValueError("counter reset at TID %d" % tid)
            row[name] = {"idle": b-a, "test": c-b,
                         "net": round((c-b) - (b-a) * test_seconds / idle_seconds, 4)}
        rows.append(row)

    def leader(field):
        values = [max(0, row[field]["net"]) for row in rows]
        best = max(values)
        return values.index(best) if best and values.count(best) == 1 else None

    reports, mpdu = leader("reports"), leader("mpdu")
    candidate = reports if reports == mpdu else None
    if reports is None or mpdu is None:
        reason = "no_unique_positive_leader"
    elif reports != mpdu:
        reason = "leaders_disagree"
    elif not mapping:
        reason = "missing_ac_map"
    else:
        reason = "candidate_only"
    return {"wcid": samples[0][0][0], "start_ns": samples[0][0][1],
            "reason": reason, "idle_seconds": idle_seconds, "test_seconds": test_seconds,
            "leading_reports_tid": reports, "leading_mpdu_tid": mpdu,
            "candidate_tid": candidate, "candidate_ac": mapping.get(candidate), "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--station", required=True)
    parser.add_argument("--idle-seconds", type=float, required=True)
    parser.add_argument("--test-seconds", type=float, required=True)
    parser.add_argument("--aqm", type=Path, help="saved mac80211 aqm table for this station")
    parser.add_argument("captures", type=Path, nargs=3, metavar="FILE",
                        help="idle start, test start and test end, in order")
    args = parser.parse_args()
    try:
        result = analyze(args.station, [p.read_text() for p in args.captures],
                         args.idle_seconds, args.test_seconds,
                         args.aqm.read_text() if args.aqm else None)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
