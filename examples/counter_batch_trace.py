"""Validate native trace events and score complete bounded-counter bursts."""

from collections import Counter, defaultdict
from statistics import median


class SystemViolation(Exception):
    """A falsifier/system-under-test violation carrying structured evidence."""

    def __init__(self, message, **evidence):
        super().__init__(message)
        self.evidence = evidence


def violate(condition, message, **evidence):
    if not condition:
        raise SystemViolation(message, **evidence)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def histogram(values):
    return dict(sorted(Counter(values).items()))


def number(value):
    return type(value) is int and value >= 0


class WalTrace:
    """Join receipts to native groups by commit version, never by timing proximity."""

    def __init__(self, trace, revision, instrumentation_sha256):
        need(
            trace.get("revision") == revision
            and trace.get("format") == "membus-counter-wal/2"
            and trace.get("instrumentation_sha256") == instrumentation_sha256,
            "trace revision, format, or instrumentation mismatch",
        )
        self.stripes = {}
        self.members = defaultdict(set)
        self.group_by_version = {}
        self.syncs = defaultdict(list)
        self.aux = defaultdict(list)
        for event in trace["events"]:
            self.add(event)
        self.used = set()
        self.used_replays = set()

    def add(self, event):
        kind, a, b, c, d = event
        need(all(map(number, (a, b, c, d))), "invalid trace field")
        if kind == "stripe":
            need(a > 0 and a not in self.stripes and c < d, "invalid or duplicate stripe hold")
            self.stripes[a] = (b, c, d)
        elif kind == "member":
            need(a > 0 and b > 0 and b not in self.group_by_version and c == d == 0,
                 "invalid or duplicate foreground group member")
            self.members[a].add(b)
            self.group_by_version[b] = a
        elif kind == "foreground":
            need(a > 0 and b <= c and d == 1, "invalid or unsuccessful foreground WAL sync")
            self.syncs[a].append((b, c))
        else:
            need(kind in ("background", "replay", "other") and b <= c and d == 1,
                 "invalid WAL sync origin or result")
            need((kind == "replay") == (a > 0), "invalid WAL sync owner")
            self.aux[kind].append((a, b, c))

    def burst(self, versions, replays, mode):
        versions = set(versions)
        need(not self.used.intersection(versions), "commit version reused across bursts")
        need(versions <= self.stripes.keys() and versions <= self.group_by_version.keys(),
             "missing stripe or native group for a successful receipt")
        groups = {self.group_by_version[v] for v in versions}
        need(all(self.members[g] <= versions and self.syncs.get(g) for g in groups),
             "mixed, missing, or unsynced native group")
        by_stripe = defaultdict(list)
        for version in versions:
            stripe, start, end = self.stripes[version]
            by_stripe[stripe].append((start, end))
        for stripe, intervals in by_stripe.items():
            intervals.sort()
            violate(
                all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])),
                "overlapping stripe holds",
                stripe=stripe,
                holds=[list(pair) for pair in intervals],
            )
        need(mode != "hot" or len(by_stripe) == 1, "hot counter changed stripe")
        for group in groups:
            intervals = [self.stripes[v][1:] for v in self.members[group]]
            violate(
                all(
                    max(lo for lo, _ in intervals) <= start <= end <= min(hi for _, hi in intervals)
                    for start, end in self.syncs[group]
                ),
                "WAL sync outside its members' stripe holds",
                group=group,
                members=sorted(self.members[group]),
                holds=[list(pair) for pair in intervals],
                syncs=[list(pair) for pair in self.syncs[group]],
            )

        start = min(intervals[0][0] for intervals in by_stripe.values())
        end = max(intervals[-1][1] for intervals in by_stripe.values())
        need(not self.overlapping("other", start, end), "unclassified WAL sync during a burst")
        need(not self.overlapping("replay", start, end), "receipt replay overlapped a timed burst")
        self.used.update(versions)
        self.used_replays.update(replays)
        return {
            "foreground_os_wal_sync_calls": sum(len(self.syncs[g]) for g in groups),
            "foreground_os_wal_sync_ns": sum(hi - lo for g in groups for lo, hi in self.syncs[g]),
            "background_os_wal_sync_calls_overlapping_holds": len(self.overlapping("background", start, end)),
            "replay_os_wal_sync_calls": sum(v in replays for v, _, _ in self.aux["replay"]),
            "group_count": len(groups),
            "group_width_histogram": histogram(len(self.members[g]) for g in groups),
            "stripe_holds_ns": {stripe: [hi - lo for lo, hi in intervals]
                                for stripe, intervals in sorted(by_stripe.items())},
        }

    def overlapping(self, origin, start, end):
        return [event for event in self.aux[origin] if event[1] < end and event[2] > start]

    def finish(self):
        need(self.used == self.stripes.keys() == self.group_by_version.keys(), "orphaned commit trace")
        need(self.members.keys() == self.syncs.keys(), "orphaned group or foreground sync")
        need(all(v in self.used_replays for v, _, _ in self.aux["replay"]), "orphaned replay sync")
        return {origin: len(self.aux[origin]) for origin in ("background", "replay", "other")}


def score(bursts, trace, revision, schedule, units, instrumentation_sha256):
    """Reject the entire experiment if any scheduled arm or trace join is invalid."""
    need(len(bursts) == len(schedule) and schedule, "missing scheduled burst")
    wal = WalTrace(trace, revision, instrumentation_sha256)
    pairs = defaultdict(dict)
    rows = []
    for data, (pair, mode, width) in zip(bursts, schedule, strict=True):
        need((data["pair"], data["mode"], data["width"]) == (pair, mode, width), "burst order mismatch")
        rows.append({**data, **wal.burst(data["versions"], set(data["replay_versions"]), mode)})
        pair_arms = pairs[pair, mode]
        need(width not in pair_arms and len(data["versions"]) == units // width, "invalid arm population")
        pair_arms[width] = data["makespan_ns"]
    origins = wal.finish()
    comparisons = defaultdict(list)
    for (pair, mode), arms in sorted(pairs.items()):
        need(arms.keys() == {1, 25}, "incomplete pair")
        comparisons[mode].append({"pair": pair, "width_1_ns": arms[1], "width_25_ns": arms[25],
                                  "difference_ns": arms[25] - arms[1]})
    return {
        "bursts": rows,
        "auxiliary_os_wal_sync_calls": origins,
        "pairs": dict(comparisons),
        "median_paired_difference_ns": {mode: median(p["difference_ns"] for p in group)
                                        for mode, group in comparisons.items()},
    }
