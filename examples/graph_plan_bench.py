"""Compare one graph chain with four primitive RPCs on paired synthetic heads."""

import argparse
import base64
import hashlib
import json
import math
from pathlib import Path
from time import perf_counter_ns
from urllib.parse import quote

from prefix_scan_bench import isolated_connection

CAPABILITY = "graph-plan/1"
SHAPE = "json-pointers/1"
KEYS = ("records/a", "records/b")
FIELDS = ["/id", "/revision", "/content/title"]
BUDGET = {"max_stored_bytes": 64 * 1024, "max_proof_bytes": 8 * 1024}
METER = "x-membus-rpc-pressure"


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def key_b64(key):
    return base64.b64encode(key.encode()).decode()


def value(key, revision):
    return encode({
        "id": key.rsplit("/", 1)[-1],
        "revision": revision,
        "content": {"title": f"Head {key[-1]} revision {revision}", "padding": "p" * 4096},
    })


def mutation(namespace, key, revision):
    return {"mutation": {
        "namespace": namespace, "key": list(key.encode()),
        "op": {"Put": {"value": list(value(key, revision))}},
    }}


def point(namespace, key):
    return f"/v2/kv/{namespace}/{quote(key, safe='/')}"


class Sample:
    def __init__(self, conn):
        self.conn = conn
        self.start = perf_counter_ns()
        self.meters = []

    def call(self, method, path, body=None, *, expected=200, idem=None, metered=True):
        payload = None if body is None else encode(body)
        headers = {"content-type": "application/json"} if payload is not None else {}
        if metered:
            headers[METER] = "1"
        if idem is not None:
            headers["x-membus-idempotency-key"] = idem
        self.conn.request(method, path, payload, headers)
        response = self.conn.getresponse()
        raw = response.read()
        if response.status != expected:
            raise AssertionError((path, expected, response.status, raw[:400]))
        if metered:
            meter = json.loads(response.getheader(METER))
            assert meter["version"] == 1 and meter["status"] == expected
            assert meter["request_body_bytes"] == len(payload or b"")
            assert meter["response_body_bytes"] == len(raw)
            assert meter["service_ns"] >= 0
            if expected == 200:
                assert meter["queue_ns"] >= 0
            self.meters.append(meter)
        return json.loads(raw)

    def results(self):
        return {
            "calls": len(self.meters),
            "request_body_bytes": sum(m["request_body_bytes"] for m in self.meters),
            "response_body_bytes": sum(m["response_body_bytes"] for m in self.meters),
            "latency_ns": perf_counter_ns() - self.start,
            "queue_ns": sum(m["queue_ns"] for m in self.meters),
            "service_ns": sum(m["service_ns"] for m in self.meters),
        }


def pin(key, version, revision):
    return {"key_b64": key_b64(key), "version": version, "value_sha256": digest(value(key, revision))}


def fields(key, revision):
    record = json.loads(value(key, revision))
    return {"/id": record["id"], "/revision": record["revision"], "/content/title": record["content"]["title"]}


def check_legacy(row, key, version, revision):
    raw = bytes(row["value"])
    assert bytes(row["key"]) == key.encode() and row["meta"]["version"] == version
    assert digest(raw) == digest(value(key, revision))
    return pin(key, version, revision) | {"fields": fields(key, revision)}


def plan(namespace, epoch, version, revision):
    return {
        "capability": CAPABILITY, "namespace": namespace, "storage_epoch": epoch,
        "heads": [pin(key, version, revision) for key in KEYS], "fields": FIELDS,
        "mutations": [mutation(namespace, key, revision + 1) for key in KEYS],
    } | BUDGET


def primitive(sample, namespace, version, revision):
    page = sample.call("POST", "/v2/scan/prefix", {
        "namespace": namespace, "prefix_utf8": "records/", "limit": len(KEYS),
    })
    assert not page["truncated"] and len(page["records"]) == len(KEYS)
    for key, row in zip(KEYS, page["records"], strict=True):
        check_legacy(row, key, version, revision)
    receipt = sample.call("POST", "/v2/tx", {
        "guards": [{"namespace": namespace, "key": list(key.encode()),
                    "expected": {"Version": version}} for key in KEYS],
        "mutations": [mutation(namespace, key, revision + 1) for key in KEYS],
    })
    return [
        check_legacy(sample.call("GET", point(namespace, key)), key, committed, revision + 1)
        for key, committed in zip(KEYS, receipt["versions"], strict=True)
    ]


def chain(sample, namespace, epoch, version, revision, idem):
    receipt = sample.call("POST", "/v2/graph/chain", plan(namespace, epoch, version, revision), idem=idem)
    assert (receipt["capability"], receipt["projection"], receipt["fields"]) == (CAPABILITY, SHAPE, FIELDS)
    assert receipt["epoch"] == epoch and receipt["readback"]["status"] == "verified"
    records = receipt["readback"]["records"]
    assert records == [
        pin(key, committed, revision + 1) | {"fields": fields(key, revision + 1)}
        for key, committed in zip(KEYS, receipt["versions"], strict=True)
    ]
    meter, = sample.meters
    assert meter["class"] == "chain" and meter["mode"] == "projected"
    assert meter["cost"]["internal_reads"] == 4 and meter["cost"]["revalidations"] == 2
    assert meter["cost"]["proof_bytes"] > 0
    return records


def seed(sample, namespaces, revision):
    commit = sample.call("POST", "/v2/tx", {
        "mutations": [mutation(ns, key, revision) for ns in namespaces for key in KEYS],
    }, metered=False)
    assert set(commit["versions"]) == {commit["seq"]}
    return commit["epoch"], commit["seq"]


def select(sample, namespace, *, projection=None, expected=200, **overrides):
    body = {
        "capability": CAPABILITY,
        "namespace": namespace,
        "source": {"kind": "prefix", "prefix_b64": key_b64("records/")},
        "projection": projection or {"fields": FIELDS},
        "limit": len(KEYS),
    } | BUDGET | overrides
    return sample.call("POST", "/v2/graph/select", body, expected=expected)


def check_guards(conn):
    namespace = "chain-controls"
    sample = Sample(conn)
    _, stale_version = seed(sample, [namespace], 0)
    epoch, version = seed(sample, [namespace], 1)
    negotiation = sample.call("GET", "/v2/graph/capabilities", metered=False)
    assert (negotiation["capability"], negotiation["projection"]) == (CAPABILITY, SHAPE)
    full = select(sample, namespace)
    assert full["complete"] and len(full["records"]) == 2
    assert full["cut"]["storage_epoch"] == epoch
    assert full["capability"] == CAPABILITY and full["projection"] == SHAPE and full["fields"] == FIELDS
    projection_meter = sample.meters[-1]
    assert projection_meter["class"] == "batch"
    legacy = sample.call("POST", "/v2/scan/prefix", {
        "namespace": namespace, "prefix_utf8": "records/", "limit": len(KEYS),
    })
    full_meter = sample.meters[-1]
    assert legacy["snapshot_seq"] == full["cut"]["snapshot_seq"] and not legacy["truncated"]
    assert full["records"] == [
        check_legacy(row, key, version, 1)
        for key, row in zip(KEYS, legacy["records"], strict=True)
    ]
    assert full_meter["cost"]["stored_bytes"] == projection_meter["cost"]["stored_bytes"]
    page = select(sample, namespace, limit=1, cut=full["cut"])
    assert not page["complete"] and page["continuation"]
    rest = select(sample, namespace, limit=1, continuation=page["continuation"])
    assert rest["complete"] and full["records"] == page["records"] + rest["records"]
    assert rest["cut"] == full["cut"]
    select(sample, namespace, expected=400, capability="graph-plan/unknown")
    select(sample, namespace, expected=400, max_proof_bytes=1)
    filtered = select(sample, namespace, projection={
        "fields": ["/id", "/missing"], "filter": {"pointer": "/id", "equals": "b"},
    })
    assert [row["fields"] for row in filtered["records"]] == [{"/id": "b"}]
    sample.call("POST", "/v2/scan/prefix", {
        "namespace": namespace, "prefix_utf8": "records/", "projection": "unknown",
    })
    assert sample.meters[-1]["mode"] == "fallback"

    request = plan(namespace, epoch, version, 1)
    stale = plan(namespace, epoch, version, 1)
    stale["heads"][1]["version"] = stale_version
    sample.call("POST", "/v2/graph/chain", stale, expected=409, idem="stale")
    bad_proof = plan(namespace, epoch, version, 1)
    bad_proof["heads"][1]["value_sha256"] = "0" * 64
    sample.call("POST", "/v2/graph/chain", bad_proof, expected=409, idem="wrong-proof")
    assert select(sample, namespace)["records"] == full["records"]

    first = sample.call("POST", "/v2/graph/chain", request, idem="repeat")
    repeat = sample.call("POST", "/v2/graph/chain", request, idem="repeat")
    assert first["seq"] == repeat["seq"] and repeat["idempotent_replay"]
    assert repeat["readback"]["records"] == first["readback"]["records"]
    sample.call("POST", "/v2/graph/chain", bad_proof, expected=409, idem="repeat")
    select(sample, namespace, expected=409, continuation=page["continuation"])
    return {"stale_no_partial": True, "wrong_digest_no_partial": True, "durable_replay": True,
            "cursor_and_shape": True, "legacy_fallback_classified": True,
            "same_cut_selection": {
                "legacy_response_body_bytes": full_meter["response_body_bytes"],
                "projected_response_body_bytes": projection_meter["response_body_bytes"],
                "stored_bytes": projection_meter["cost"]["stored_bytes"],
                "decoded_bytes": projection_meter["cost"]["decoded_bytes"],
                "proof_bytes": projection_meter["cost"]["proof_bytes"],
            }}


def summarize(samples):
    result = {key: sum(s[key] for s in samples)
              for key in ("calls", "request_body_bytes", "response_body_bytes")}
    result["total_body_bytes"] = result["request_body_bytes"] + result["response_body_bytes"]
    for key in ("latency_ns", "queue_ns", "service_ns"):
        values = sorted(s[key] for s in samples)
        result[key] = {f"p{int(p * 100)}": values[math.ceil(p * len(values)) - 1]
                       for p in (0.50, 0.95, 0.99)}
    return result


def run(conn, pairs):
    controls = check_guards(conn)
    namespaces = ("primitive-bench", "chain-bench")
    costs = {ns: [] for ns in namespaces}
    oracle = hashlib.sha256()
    for i in range(-5, pairs):
        revision = (i + 5) * 2 + 1
        epoch, version = seed(Sample(conn), namespaces, revision)
        outcomes = {}
        for ns in (namespaces if i % 2 == 0 else tuple(reversed(namespaces))):
            sample = Sample(conn)
            if ns == namespaces[0]:
                records = primitive(sample, ns, version, revision)
                assert len(sample.meters) == 4
            else:
                records = chain(sample, ns, epoch, version, revision, f"pair-{i}")
                assert len(sample.meters) == 1
            if i >= 0:
                costs[ns].append(sample.results())
            outcomes[ns] = [{k: v for k, v in row.items() if k != "version"} for row in records]
        assert outcomes[namespaces[0]] == outcomes[namespaces[1]]
        if i >= 0:
            oracle.update(encode(outcomes[namespaces[0]]))
    before, after = (summarize(costs[ns]) for ns in namespaces)
    return {"pairs": pairs, "fixture_padding_bytes_per_head": 4096, "oracle_sha256": oracle.hexdigest(),
            "controls": controls, "primitive": before, "chain": after,
            "call_reduction": 1 - after["calls"] / before["calls"],
            "body_byte_reduction": 1 - after["total_body_bytes"] / before["total_body_bytes"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--pairs", type=int, default=100, choices=range(1, 1001), metavar="1..1000")
    args = parser.parse_args()
    with isolated_connection(args.binary, args.state_dir) as conn:
        print(json.dumps(run(conn, args.pairs), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
