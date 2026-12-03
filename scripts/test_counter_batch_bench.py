"""Regression cases for qualification arithmetic and fail-closed trace joins."""

import base64
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from counter_batch_bench import PAIRS, schedule, validate_receipts
from counter_batch_trace import WalTrace, score


REVISION = "0" * 40


def fixture(events):
    return {"format": "membus-counter-wal/1", "revision": REVISION, "events": events}


def one_commit(version, group, start):
    return [
        ["stripe", version, 3, start, start + 10],
        ["member", group, version, 0, 0],
        ["foreground", group, start + 1, start + 9, 1],
    ]


def receipt(actual, version, old_version):
    row = {"swapped": True, "version": version, "actual_version": old_version, "commit_ts_ms": 1}
    for field, value in (("actual_b64", actual), ("value_b64", actual + 25)):
        row[field] = base64.b64encode(str(value).encode()).decode()
    return "hot", str(version), (200, False, row, 1)


class CounterQualificationTest(unittest.TestCase):
    def test_schedule_contains_randomized_matched_width_pairs(self):
        plan = list(schedule(3))
        self.assertEqual(plan, list(schedule(3)))
        self.assertEqual(len(plan), PAIRS * 4)
        self.assertEqual({plan[i][2] for i in range(0, len(plan), 2)}, {1, 25})
        for left, right in zip(plan[::2], plan[1::2], strict=True):
            self.assertEqual(left[:2], right[:2])
            self.assertEqual({left[2], right[2]}, {1, 25})

    def test_receipt_chain_is_ordered_by_commit_version(self):
        self.assertEqual(validate_receipts([receipt(25, 10, 7), receipt(0, 7, 4)], {"hot": 4}, 25),
                         ([7, 10], {"hot": (50, 10)}))
        with self.assertRaisesRegex(ValueError, "non-contiguous"):
            validate_receipts([receipt(25, 10, 4), receipt(0, 7, 4)], {"hot": 4}, 25)
        with self.assertRaisesRegex(ValueError, "missing"):
            validate_receipts([], {"hot": 4}, 25)

    def test_actual_group_and_origin_counts_are_independent(self):
        trace = WalTrace(fixture([
            ["stripe", 1, 7, 10, 30], ["stripe", 2, 8, 11, 29],
            ["member", 1, 1, 0, 0], ["member", 1, 2, 0, 0],
            ["foreground", 1, 12, 14, 1], ["foreground", 1, 17, 22, 1],
            ["background", 0, 15, 19, 1], ["replay", 1, 31, 33, 1],
        ]), REVISION)
        arm = trace.burst([1, 2], {1}, "disjoint")
        self.assertEqual(arm["group_width_histogram"], {2: 1})
        self.assertEqual(arm["foreground_os_wal_sync_calls"], 2)
        self.assertEqual(arm["foreground_os_wal_sync_ns"], 7)
        self.assertEqual(arm["background_os_wal_sync_calls_overlapping_holds"], 1)
        self.assertEqual(arm["replay_os_wal_sync_calls"], 1)
        self.assertEqual(arm["stripe_holds_ns"], {7: [20], 8: [18]})
        self.assertEqual(trace.finish(), {"background": 1, "replay": 1, "other": 0})

    def test_trace_rejects_missing_or_wrong_membership(self):
        events = one_commit(1, 1, 10)
        for invalid in (events[:2], [*events, ["member", 1, 2, 0, 0]],
                        [*events[:2], ["foreground", 1, 21, 25, 1]],
                        [*events, ["other", 0, 12, 18, 1]], [*events, ["replay", 1, 12, 18, 1]]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                WalTrace(fixture(invalid), REVISION).burst([1], {1}, "hot")
        for invalid in ([*events, events[1]], [*events[:2], ["foreground", 1, 12, 18, 0]],
                        [*events, ["member", 1, 0, 0, 0]], [*events, ["member", 2, True, 0, 0]]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                WalTrace(fixture(invalid), REVISION)
        with self.assertRaisesRegex(ValueError, "revision"):
            WalTrace(fixture(events), "1" * 40)

    def test_trace_rejects_overlapping_holds_and_orphaned_events(self):
        trace = WalTrace(fixture(one_commit(1, 1, 10) + one_commit(2, 2, 11)), REVISION)
        with self.assertRaisesRegex(ValueError, "overlapping stripe"):
            trace.burst([1, 2], set(), "hot")
        trace.burst([1], set(), "hot")
        with self.assertRaisesRegex(ValueError, "orphaned"):
            trace.finish()

    def test_score_keeps_pairs_and_uses_median_of_differences(self):
        plan = [(i, "hot", w) for i in range(1, 4) for w in (25, 1)]
        rows, events = [], []
        for (pair, mode, width), ns in zip(plan, [10, 200, 400, 420, 360, 100], strict=True):
            first = len(events) // 3 + 1
            versions = list(range(first, first + 25 // width))
            for version in versions:
                events.extend(one_commit(version, version, version * 10))
            rows.append({"pair": pair, "mode": mode, "width": width, "versions": versions,
                         "replay_versions": [], "makespan_ns": ns})
        result = score(rows, fixture(events), REVISION, plan, 25)
        self.assertEqual(result["median_paired_difference_ns"], {"hot": -20})
        self.assertEqual([p["difference_ns"] for p in result["pairs"]["hot"]], [-190, -20, 260])
        with self.assertRaisesRegex(ValueError, "missing scheduled burst"):
            score(rows[:-1], fixture(events), REVISION, plan, 25)
        with self.assertRaisesRegex(ValueError, "incomplete pair"):
            score(rows[:-1], fixture(events[:-75]), REVISION, plan[:-1], 25)
