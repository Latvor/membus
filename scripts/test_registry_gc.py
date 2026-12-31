"""Unit and mock-OCI integration tests for `scripts/registry_gc.py` and `scripts/update_flux_digest.py`."""

from __future__ import annotations

import contextlib
import datetime as dt
import http.server
import io
import json
import math
import pathlib
import sys
import tempfile
import threading
import unittest
from unittest import mock

_SCRIPTS_DIR = str(pathlib.Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import registry_gc  # noqa: E402
import update_flux_digest  # noqa: E402


def _digest(char: str) -> str:
    return f"sha256:{char * 64}"


class RegistryGcTests(unittest.TestCase):
    def test_structural_kustomize_parser_quotes_comments_key_order_and_malformed_fail_closed(self) -> None:
        # Digest BEFORE name, quoted strings, and trailing comments.
        kustomize = f"""
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
images:
  - digest: "{_digest('a')}"  # slot A pin
    name: 'registry.example.com/team/membus-slot-a'
  - name: "registry.example.com/team/membus-slot-b" # slot B
    digest: '{_digest('b')}'
  - digest: {_digest('c')}
    name: registry.example.com/team/membus-ab-router # router
"""
        pins = registry_gc.extract_kustomize_pins(kustomize)
        self.assertEqual(pins["slot_a"], {_digest("a")})
        self.assertEqual(pins["slot_b"], {_digest("b")})
        self.assertEqual(pins["ab_router"], {_digest("c")})

        # Malformed digest MUST fail closed!
        bad_kustomize = """
images:
  - name: registry.example.com/team/membus-slot-a
    digest: sha256:not-a-valid-64-hex-digest
"""
        with self.assertRaises(ValueError):
            registry_gc.extract_kustomize_pins(bad_kustomize)

    def test_retains_all_pinned_slots_router_rollback_recent_releases_and_deduplicates(self) -> None:
        now = dt.datetime(2026, 11, 27, 12, 0, tzinfo=dt.timezone.utc)
        old = now - dt.timedelta(days=10)
        fresh = now - dt.timedelta(hours=2)

        pins = registry_gc.PinnedDigests(
            slot_a=frozenset({_digest("1")}),
            slot_b=frozenset({_digest("2")}),
            ab_router=frozenset({_digest("3")}),
            rollback=frozenset({_digest("4")}),
            extra=frozenset(),
        )
        artifacts = [
            registry_gc.RegistryArtifact(_digest("1"), ("v2.0.1",), old),
            # Duplicate digest entry with extra tag should deduplicate cleanly!
            registry_gc.RegistryArtifact(_digest("1"), ("content-1111",), old + dt.timedelta(hours=1)),
            registry_gc.RegistryArtifact(_digest("2"), ("v2.0.2",), old),
            registry_gc.RegistryArtifact(_digest("3"), ("router-v2",), old),
            registry_gc.RegistryArtifact(_digest("4"), ("v2.0.0",), old - dt.timedelta(days=20)),
            registry_gc.RegistryArtifact(_digest("5"), ("v2.1.0",), old + dt.timedelta(days=5)),
            registry_gc.RegistryArtifact(_digest("6"), ("v2.0.9",), old + dt.timedelta(days=4)),
            registry_gc.RegistryArtifact(_digest("7"), ("v1.9.0",), old - dt.timedelta(days=30)),
            registry_gc.RegistryArtifact(_digest("8"), ("pr-442-ephemeral",), old),
            registry_gc.RegistryArtifact(_digest("9"), ("pr-443-inflight",), fresh),
        ]

        dry_plan = registry_gc.plan_registry_gc(
            artifacts=artifacts,
            pins=pins,
            retain_releases=2,
            min_age_hours=24.0,
            now=now,
            dry_run=True,
        )
        self.assertTrue(dry_plan.dry_run)
        self.assertEqual(dry_plan.deleted_digests, ())
        # Deduplicated: 9 unique digests instead of 10.
        self.assertEqual(len(dry_plan.decisions), 9)
        self.assertEqual({d.digest for d in dry_plan.candidates}, {_digest("7"), _digest("8")})

        # Non-finite min_age_hours fails closed.
        with self.assertRaises(ValueError):
            registry_gc.plan_registry_gc(artifacts, pins, min_age_hours=math.nan)
        with self.assertRaises(ValueError):
            registry_gc.plan_registry_gc(artifacts, pins, min_age_hours=math.inf)

    def test_fail_closed_on_missing_router_pin_empty_rollback_or_execute_without_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Missing ab-router pin fails under --require-dual-slot-pins.
            kust = root / "kustomization.yaml"
            kust.write_text(
                f"""
images:
  - name: registry.example.com/team/membus-slot-a
    digest: {_digest("a")}
  - name: registry.example.com/team/membus-slot-b
    digest: {_digest("b")}
""",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                registry_gc.load_pins([kust], None, [], require_dual_slot_pins=True)
            self.assertIn("ab-router", str(ctx.exception))

            # Empty/comment-only rollback file fails closed.
            empty_rb = root / "rollback.txt"
            empty_rb.write_text("# only comments\n   \n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_rb:
                registry_gc.load_pins([], empty_rb, [], require_dual_slot_pins=False)
            self.assertIn("no digests", str(ctx_rb.exception))

            # CLI fails closed when neither --inventory-json nor --registry-url is given.
            self.assertEqual(registry_gc.main([]), 1)

            # CLI fails closed when --execute is used against --inventory-json (no live registry!).
            inv = root / "inv.json"
            inv.write_text("[]", encoding="utf-8")
            self.assertEqual(
                registry_gc.main(["--inventory-json", str(inv), "--execute"]),
                1,
            )

    def _start_oci_registry(self) -> tuple[list[str], list[tuple[str, str]]]:
        dig_a = _digest("a")
        dig_b = _digest("b")
        dig_r = _digest("c")
        dig_stale = _digest("e")

        last_modified = "Sat, 01 Jan 2000 00:00:00 GMT"
        tag_map = {
            "v2.0.0": dig_a,
            "v2.0.1": dig_b,
            "router-v2": dig_r,
            "pr-stale": dig_stale,
        }
        requests: list[tuple[str, str]] = []
        repository = "example/app"
        tags_path = f"/v2/{repository}/tags/list"
        manifests_path = f"/v2/{repository}/manifests/"

        class MockOciHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: object) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                requests.append(("GET", self.path))
                if self.path.startswith(tags_path):
                    if "page=2" in self.path:
                        body = json.dumps({"tags": ["router-v2", "pr-stale"]}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        body = json.dumps({"tags": ["v2.0.0", "v2.0.1"]}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header(
                            "Link",
                            f'<{tags_path}?page=2>; rel="next"',
                        )
                        self.end_headers()
                        self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_HEAD(self) -> None:  # noqa: N802
                requests.append(("HEAD", self.path))
                if self.path.startswith(manifests_path):
                    tag = self.path[len(manifests_path) :]
                    if tag in tag_map:
                        self.send_response(200)
                        self.send_header("Docker-Content-Digest", tag_map[tag])
                        self.send_header("Last-Modified", last_modified)
                        self.end_headers()
                        return
                self.send_response(404)
                self.end_headers()

            def do_DELETE(self) -> None:  # noqa: N802
                requests.append(("DELETE", self.path))
                if self.path.startswith(manifests_path):
                    self.send_response(202)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockOciHandler)
        self.addCleanup(server.server_close)
        port = server.server_address[1]
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return [
            "--registry-url",
            f"http://127.0.0.1:{port}",
            "--repository",
            repository,
            "--retain-releases",
            "0",
        ], requests

    def _write_kustomization(self, root: pathlib.Path, omit: str = "") -> pathlib.Path:
        kust = root / "kustomization.yaml"
        entries = [
            f"  - name: example/app-{image}\n    digest: {_digest(char)}\n"
            for image, char in (("slot-a", "a"), ("slot-b", "b"), ("ab-router", "c"))
            if image != omit
        ]
        kust.write_text("images:\n" + "".join(entries), encoding="utf-8")
        return kust

    def _write_stale_inventory(self, root: pathlib.Path) -> pathlib.Path:
        inv = root / "inventory.json"
        inv.write_text(
            json.dumps([
                {"digest": _digest("f"), "tags": ["stale"], "pushed_at": "2000-01-01T00:00:00Z"}
            ]),
            encoding="utf-8",
        )
        return inv

    def test_execute_refuses_offline_inventory_even_with_live_registry_and_pins(self) -> None:
        live_args, requests = self._start_oci_registry()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            kust = self._write_kustomization(root)
            inv = self._write_stale_inventory(root)
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                rc = registry_gc.main(
                    [*live_args, "--kustomization", str(kust), "--inventory-json", str(inv), "--execute"]
                )
        self.assertEqual(requests, [])
        self.assertEqual(rc, 1)
        self.assertIn("--inventory-json cannot be used with --execute", stderr.getvalue())

    def test_live_execute_refuses_missing_or_incomplete_pins_by_default(self) -> None:
        live_args, requests = self._start_oci_registry()
        with tempfile.TemporaryDirectory() as tmp:
            for missing in (None, "slot-a", "slot-b", "ab-router"):
                with self.subTest(missing=missing):
                    args = [*live_args, "--execute"]
                    if missing is not None:
                        kust = self._write_kustomization(pathlib.Path(tmp), omit=missing)
                        args.extend(["--kustomization", str(kust)])
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(io.StringIO()) as stderr,
                    ):
                        rc = registry_gc.main(args)
                    self.assertEqual(rc, 1)
                    expected = missing or "slot-a, slot-b, ab-router"
                    self.assertIn(
                        f"missing required immutable @sha256: digest pins for {expected}",
                        stderr.getvalue(),
                    )
        self.assertEqual(requests, [])

    def test_live_oci_client_link_pagination_and_real_delete(self) -> None:
        live_args, requests = self._start_oci_registry()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            kust = self._write_kustomization(root)
            rollback = root / "rollback.txt"
            rollback.write_text(f"{_digest('d')}\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                rc = registry_gc.main([
                    *live_args,
                    "--kustomization",
                    str(kust),
                    "--rollback-digest-file",
                    str(rollback),
                    "--execute",
                ])
        self.assertEqual(rc, 0)
        plan = json.loads(stdout.getvalue())
        self.assertFalse(plan["dry_run"])
        self.assertEqual(plan["kept_count"], 3)
        self.assertEqual(plan["deleted_digests"], [_digest("e")])
        self.assertEqual(
            requests,
            [
                ("GET", "/v2/example/app/tags/list?n=100"),
                ("GET", "/v2/example/app/tags/list?page=2"),
                ("HEAD", "/v2/example/app/manifests/v2.0.0"),
                ("HEAD", "/v2/example/app/manifests/v2.0.1"),
                ("HEAD", "/v2/example/app/manifests/router-v2"),
                ("HEAD", "/v2/example/app/manifests/pr-stale"),
                ("DELETE", f"/v2/example/app/manifests/{_digest('e')}"),
            ],
        )

    def test_dry_run_with_live_or_offline_inventory_does_not_require_pins(self) -> None:
        live_args, requests = self._start_oci_registry()
        with tempfile.TemporaryDirectory() as tmp:
            offline_args = ["--inventory-json", str(self._write_stale_inventory(pathlib.Path(tmp)))]
            for args, candidate in (
                (offline_args, "f"),
                ([*live_args, *offline_args], "f"),
                (live_args, "e"),
            ):
                with self.subTest(args=args):
                    with contextlib.redirect_stdout(io.StringIO()) as stdout:
                        rc = registry_gc.main(args)
                    self.assertEqual(rc, 0)
                    plan = json.loads(stdout.getvalue())
                    self.assertTrue(plan["dry_run"])
                    self.assertEqual(plan["deleted_count"], 0)
                    candidates = [
                        decision["digest"] for decision in plan["decisions"]
                        if decision["action"] == "delete"
                    ]
                    self.assertIn(_digest(candidate), candidates)
                    if candidate == "f":
                        self.assertEqual(requests, [])
        self.assertNotIn("DELETE", [method for method, _ in requests])

    def test_dry_run_can_still_require_dual_slot_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inv = self._write_stale_inventory(pathlib.Path(tmp))
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                rc = registry_gc.main(["--inventory-json", str(inv), "--require-dual-slot-pins"])
        self.assertEqual(rc, 1)
        self.assertIn("slot-a, slot-b, ab-router", stderr.getvalue())

    def test_update_flux_digest_updates_only_target_slot_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kust = pathlib.Path(tmp) / "kustomization.yaml"
            kust.write_text(
                f"""apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
images:
  - name: registry.example.com/team/membus-slot-a
    newName: registry.example.com/team/membus
    digest: {_digest("a")}
  - name: registry.example.com/team/membus-slot-b
    newName: registry.example.com/team/membus
    digest: {_digest("b")}
  - name: registry.example.com/team/membus-ab-router
    newName: registry.example.com/team/membus
    digest: {_digest("c")}
""",
                encoding="utf-8",
            )
            new_b = _digest("f")
            rc = update_flux_digest.main(
                ["--kustomization", str(kust), "--slot", "slot-b", "--digest", new_b]
            )
            self.assertEqual(rc, 0)
            pins = registry_gc.extract_kustomize_pins(kust.read_text(encoding="utf-8"))
            self.assertEqual(pins["slot_a"], {_digest("a")})
            self.assertEqual(pins["slot_b"], {new_b})
            self.assertEqual(pins["ab_router"], {_digest("c")})

            # Rejects malformed digest.
            self.assertEqual(
                update_flux_digest.main(
                    ["--kustomization", str(kust), "--slot", "slot-b", "--digest", "sha256:bad"]
                ),
                1,
            )

    def test_update_flux_digest_reordered_keys_adjacent_preservation_and_no_trailing_newline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kust = pathlib.Path(tmp) / "kustomization.yaml"
            # `- newName:` appears BEFORE `name:`, slot-b has NO digest line yet, and file has NO trailing newline!
            kust.write_text(
                (
                    "apiVersion: kustomize.config.k8s.io/v1beta1\n"
                    "kind: Kustomization\n"
                    "images:\n"
                    "  - newName: registry.example.com/team/membus\n"
                    "    name: registry.example.com/team/membus-slot-a\n"
                    f"    digest: {_digest('a')}\n"
                    "  - newName: registry.example.com/team/membus\n"
                    "    name: registry.example.com/team/membus-slot-b"
                ),
                encoding="utf-8",
            )
            new_b = _digest("9")
            rc = update_flux_digest.main(
                ["--kustomization", str(kust), "--slot", "slot-b", "--digest", new_b]
            )
            self.assertEqual(rc, 0)
            updated_text = kust.read_text(encoding="utf-8")
            pins = registry_gc.extract_kustomize_pins(updated_text)
            self.assertEqual(pins["slot_a"], {_digest("a")})
            self.assertEqual(pins["slot_b"], {new_b})
            self.assertIn(f"    digest: {new_b}\n", updated_text)

    def test_oci_client_rejects_cross_origin_link_plaintext_token_and_bad_repo(self) -> None:
        # Reject plaintext HTTP with bearer token on non-loopback host.
        with self.assertRaises(ValueError):
            registry_gc.OciRegistryClient(
                "http://registry.example.com",
                "team/membus",
                bearer_token="secret-tok",
            )

        # Reject invalid OCI repository grammar (traversal, query, uppercase).
        for bad_repo in ["../escape", "org/repo?x=1", "ORG/Repo", "org//repo"]:
            with self.assertRaises(ValueError):
                registry_gc.OciRegistryClient("https://registry.example.com", bad_repo)

        # Reject userinfo or query in registry_url.
        with self.assertRaises(ValueError):
            registry_gc.OciRegistryClient("https://user:secret" + "@registry.example", "team/membus")

        # Reject cross-origin Link pagination header!
        client = registry_gc.OciRegistryClient("https://registry.example.com", "team/membus")
        with self.assertRaises(RuntimeError):
            client._validate_same_origin_v2_url("https://evil.example.com/v2/team/membus/tags/list")
        with self.assertRaises(RuntimeError):
            client._validate_same_origin_v2_url("file:///etc/passwd")
        with self.assertRaises(RuntimeError):
            client._validate_same_origin_v2_url("/not-v2/tags/list")
        self.assertEqual(
            client._validate_same_origin_v2_url("/v2/team/membus/tags/list?page=2"),
            "https://registry.example.com/v2/team/membus/tags/list?page=2",
        )



    def test_plaintext_token_refused_for_127_prefixed_dns_host(self) -> None:
        for bad_url in (
            "http://127.attacker.example",
            "http://127.0.0.1.attacker.net",
            "http://127.0.0.1.nip.io:5000",
            "http://localhost.attacker.example",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(ValueError):
                    registry_gc.OciRegistryClient(bad_url, "team/membus", bearer_token="secret-tok")

    def test_plaintext_token_allowed_for_ipv4_ipv6_loopback_literals(self) -> None:
        for ok_url in (
            "http://localhost",
            "http://localhost:5000",
            "http://127.0.0.1:5000",
            "http://127.0.0.2:5000",
            "http://[::1]:5000",
        ):
            with self.subTest(url=ok_url):
                client = registry_gc.OciRegistryClient(ok_url, "team/membus", bearer_token="local-tok")
                self.assertEqual(client.bearer_token, "local-tok")

    def test_update_flux_digest_crlf_byte_equality_outside_digest_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kust = pathlib.Path(tmp) / "kustomization.yaml"
            original = (
                "apiVersion: kustomize.config.k8s.io/v1beta1\r\n"
                "kind: Kustomization\r\n"
                "# preserve comments and CRLF\r\n"
                "images:\r\n"
                "  - name: registry.example.com/team/membus-slot-a\r\n"
                "    newName: registry.example.com/team/membus\r\n"
                f"    digest: {_digest('a')}\r\n"
                "  - name: registry.example.com/team/membus-slot-b\r\n"
                "    newName: registry.example.com/team/membus\r\n"
                f"    digest: {_digest('b')}\r\n"
                "  - name: registry.example.com/team/membus-ab-router\r\n"
                "    newName: registry.example.com/team/membus\r\n"
                f"    digest: {_digest('c')}\r\n"
            ).encode("utf-8")
            kust.write_bytes(original)
            new_b = _digest("d")
            update_flux_digest.update_overlay_digest(kust, "slot-b", new_b)
            updated = kust.read_bytes()
            expected = original.replace(_digest("b").encode("utf-8"), new_b.encode("utf-8"))
            self.assertEqual(updated, expected)

    def test_update_flux_digest_cleans_temp_on_keyboardinterrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            kust = root / "kustomization.yaml"
            kust.write_bytes(
                (
                    "apiVersion: kustomize.config.k8s.io/v1beta1\n"
                    "kind: Kustomization\n"
                    "images:\n"
                    "  - name: registry.example.com/team/membus-slot-b\n"
                    f"    digest: {_digest('b')}\n"
                ).encode("utf-8")
            )
            with mock.patch.object(update_flux_digest.os, "replace", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    update_flux_digest.update_overlay_digest(kust, "slot-b", _digest("e"))
            leftovers = list(root.glob(".kustomize_pin_*"))
            self.assertEqual(leftovers, [])

    def test_update_flux_digest_refuses_symlinked_ancestor_on_absolute_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            sub = root / "overlay"
            sub.mkdir()
            kust = sub / "kustomization.yaml"
            kust.write_bytes(
                (
                    "images:\n"
                    "  - name: registry.example.com/team/membus-slot-b\n"
                    f"    digest: {_digest('b')}\n"
                ).encode("utf-8")
            )
            real_is_symlink = pathlib.Path.is_symlink

            def fake_is_symlink(self_path: pathlib.Path) -> bool:
                if self_path == root:
                    return True
                return real_is_symlink(self_path)

            with mock.patch.object(pathlib.Path, "is_symlink", fake_is_symlink):
                with self.assertRaises(ValueError):
                    update_flux_digest.update_overlay_digest(kust, "slot-b", _digest("e"))


    def test_execute_without_rollback_pin_fails_closed(self) -> None:
        live_args, requests = self._start_oci_registry()
        with tempfile.TemporaryDirectory() as tmp:
            kust = self._write_kustomization(pathlib.Path(tmp))
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                rc = registry_gc.main([*live_args, "--kustomization", str(kust), "--execute"])
        self.assertEqual(rc, 1)
        self.assertIn("rollback digest", stderr.getvalue())
        self.assertEqual(requests, [])

    def test_execute_failure_reports_deleted_so_far_and_failed_digest(self) -> None:
        now = dt.datetime(2026, 12, 8, 12, 0, tzinfo=dt.timezone.utc)
        old = now - dt.timedelta(days=10)
        d1, d2, d3 = _digest("1"), _digest("2"), _digest("3")
        artifacts = [
            registry_gc.RegistryArtifact(digest=d1, tags=("pr-1",), pushed_at=old),
            registry_gc.RegistryArtifact(digest=d2, tags=("pr-2",), pushed_at=old - dt.timedelta(hours=1)),
            registry_gc.RegistryArtifact(digest=d3, tags=("pr-3",), pushed_at=old - dt.timedelta(hours=2)),
        ]
        pins = registry_gc.PinnedDigests(
            slot_a=frozenset({_digest("a")}),
            slot_b=frozenset({_digest("b")}),
            ab_router=frozenset({_digest("c")}),
            rollback=frozenset({_digest("d")}),
            extra=frozenset(),
        )
        calls: list[str] = []

        def flaky_delete(digest: str) -> None:
            calls.append(digest)
            if len(calls) == 2:
                raise RuntimeError("HTTP 500 registry unavailable")

        with self.assertRaises(registry_gc.PartialDeleteError) as err:
            registry_gc.plan_registry_gc(artifacts, pins, now=now, dry_run=False, delete_fn=flaky_delete)
        self.assertEqual(err.exception.plan.deleted_digests, (d1,))
        self.assertEqual(err.exception.failed_digest, d2)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            kust = self._write_kustomization(root)
            rollback = root / "rollback.txt"
            rollback.write_text(f"{_digest('d')}\n", encoding="utf-8")
            calls.clear()
            fake_client = mock.MagicMock()
            fake_client.list_artifacts.return_value = artifacts
            fake_client.delete_manifest.side_effect = flaky_delete
            with (
                mock.patch.object(registry_gc, "OciRegistryClient", return_value=fake_client),
                contextlib.redirect_stdout(io.StringIO()) as stdout,
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                rc = registry_gc.main([
                    "--registry-url", "https://registry.example.com",
                    "--repository", "example/app",
                    "--kustomization", str(kust),
                    "--rollback-digest-file", str(rollback),
                    "--execute",
                ])
        self.assertEqual(rc, 2)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["deleted_digests"], [d1])
        self.assertEqual(report["failed_digest"], d2)
        self.assertIn("HTTP 500", report["error"])
        self.assertIn("HTTP 500", stderr.getvalue())

    def test_digest_publication_refuses_a_concurrent_slot_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "kustomization.yaml"
            contents = f"images:\n  - name: membus-slot-a\n    digest: {_digest('a')}\n"
            path.write_bytes(contents.encode())
            concurrent = contents.replace(_digest("a"), _digest("b")).encode()
            with mock.patch.object(update_flux_digest.os, "fsync", side_effect=lambda _: path.write_bytes(concurrent)):
                with self.assertRaisesRegex(ValueError, "overlay changed"):
                    update_flux_digest.update_overlay_digest(path, "slot-a", _digest("c"))
            self.assertEqual(path.read_bytes(), concurrent)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_digest_writer_never_removes_another_writers_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "kustomization.yaml"
            original = b"images:\n  - name: membus-slot-a\n"
            path.write_bytes(original)
            guard = path.with_name(f".{path.name}.lock")
            guard.touch()
            with self.assertRaises(FileExistsError):
                update_flux_digest.update_overlay_digest(path, "slot-a", _digest("c"))
            self.assertEqual(path.read_bytes(), original)
            self.assertCountEqual(path.parent.iterdir(), [path, guard])

    def test_update_flux_digest_matches_only_the_exact_slot_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kust = pathlib.Path(tmp) / "kustomization.yaml"
            overlay = (
                "images:\n"
                "  - name: other-membus-slot-b\n"
                "    newName: mirror.example/team/membus-slot-b\n"
                f"    digest: {_digest('a')}\n"
                "  - name: localhost:5000/membus-slot-b\n"
                "    newName: mirror.example/team/membus\n"
                f"    digest: {_digest('b')}\n"
            )
            kust.write_text(overlay, encoding="utf-8")
            previous = update_flux_digest.update_overlay_digest(kust, "slot-b", _digest("c"))
            self.assertEqual(previous, _digest("b"))
            self.assertEqual(kust.read_text(encoding="utf-8"), overlay.replace(_digest("b"), _digest("c")))

    def test_update_flux_digest_rejects_ambiguous_slot_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kust = pathlib.Path(tmp) / "kustomization.yaml"
            overlay = (
                "images:\n"
                "  - name: first.example/team/membus-slot-a\n"
                f"    digest: {_digest('a')}\n"
                "  - name: second.example/team/membus-slot-a\n"
                f"    digest: {_digest('b')}\n"
            ).encode("utf-8")
            kust.write_bytes(overlay)
            with self.assertRaisesRegex(ValueError, "ambiguous target"):
                update_flux_digest.update_overlay_digest(kust, "slot-a", _digest("c"))
            self.assertEqual(kust.read_bytes(), overlay)

    def test_update_flux_digest_records_displaced_previous_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            kust = root / "kustomization.yaml"
            kust.write_text(
                f"""apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
images:
  - name: registry.example.com/team/membus-slot-a
    newName: registry.example.com/team/membus
    digest: {_digest('a')}
  - name: registry.example.com/team/membus-slot-b
    newName: registry.example.com/team/membus
    digest: {_digest('b')}
  - name: registry.example.com/team/membus-ab-router
    newName: registry.example.com/team/membus
    digest: {_digest('c')}
""",
                encoding="utf-8",
            )
            prev_file = root / "prev.txt"
            rc = update_flux_digest.main([
                "--kustomization", str(kust),
                "--slot", "slot-b",
                "--digest", _digest("f"),
                "--write-previous-digest-file", str(prev_file),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(prev_file.read_text(encoding="utf-8").strip(), _digest("b"))


if __name__ == "__main__":
    unittest.main()
