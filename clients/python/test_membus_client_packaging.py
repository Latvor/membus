"""Hermetic stdlib contract tests for the installable membus-client Python package."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tomllib
import unittest

PKG_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = PKG_DIR.parent.parent

EXPECTED_PY_MODULES = [
    "membus_control",
    "membus_handoff_retry",
    "membus_protocol",
    "membus_v2_client",
]

SUPPORTED_V2_CLIENT_NAMES = {
    "CAS_READ_SOURCE_HEADER",
    "CasBlobInventoryPage",
    "CasBlobRead",
    "CommitResult",
    "LeaseGrant",
    "LeaseInfo",
    "MembusClient",
    "MembusConflictError",
    "MembusError",
    "MembusSnapshotExpiredError",
    "MembusUnavailableError",
    "PrefixScanPage",
    "RecordMeta",
    "SearchDocument",
    "SignalEvent",
    "SseMessage",
    "StoredRecord",
}

SUPPORTED_HANDOFF_NAMES = {
    "DEFAULT_RETRY_STATUSES",
    "RECEIPT_PENDING",
    "HandoffOutcomeUnknownError",
    "HandoffRetryClient",
    "HandoffRetryExhaustedError",
    "HandoffRetryPolicy",
    "RetryEvent",
    "new_idempotency_key",
    "with_handoff_retry",
}


def _subprocess_kwargs() -> dict[str, object]:
    kwargs: dict[str, object] = {}
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return kwargs


class MembusClientPackagingTests(unittest.TestCase):
    def test_pyproject_metadata_and_py_modules_match_disk(self) -> None:
        pyproject_path = PKG_DIR / "pyproject.toml"
        self.assertTrue(pyproject_path.is_file(), "clients/python/pyproject.toml must exist")
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))

        self.assertEqual(data["build-system"]["build-backend"], "setuptools.build_meta")
        self.assertIn("setuptools>=77", data["build-system"]["requires"])

        project = data["project"]
        self.assertEqual(project["name"], "membus-client")
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["license"], "MIT")
        self.assertEqual(project["license-files"], ["LICENSE"])
        self.assertEqual(project["readme"], "README.md")

        py_modules = sorted(data["tool"]["setuptools"]["py-modules"])
        self.assertEqual(py_modules, EXPECTED_PY_MODULES)

        on_disk_modules = sorted(
            p.stem
            for p in PKG_DIR.glob("*.py")
            if not p.name.startswith("test_") and p.name != "handoff_proxy_reference.py"
        )
        self.assertEqual(py_modules, on_disk_modules)

    def test_license_and_readme_contract(self) -> None:
        pkg_license = (PKG_DIR / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
        root_license = (REPO_ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(pkg_license, root_license)

        readme = (PKG_DIR / "README.md").read_text(encoding="utf-8")
        for token in (
            "membus-client",
            "#subdirectory=clients/python",
            "from clients.python.membus_v2_client import MembusClient",
            "handoff_proxy_reference",
            *EXPECTED_PY_MODULES,
            *sorted(SUPPORTED_V2_CLIENT_NAMES),
            *sorted(SUPPORTED_HANDOFF_NAMES),
        ):
            self.assertIn(token, readme, f"README.md missing contract token: {token}")

    def test_isolated_top_level_imports_and_shared_identities(self) -> None:
        probe = (
            "import importlib, json, sys; "
            f"sys.path.insert(0, {str(PKG_DIR)!r}); "
            "v2 = importlib.import_module('membus_v2_client'); "
            "proto = importlib.import_module('membus_protocol'); "
            "ctrl = importlib.import_module('membus_control'); "
            "retry = importlib.import_module('membus_handoff_retry'); "
            "sib = [k for k in sys.modules if k.startswith('_membus_v2_sibling') or k.startswith('_membus_handoff_sibling')]; "
            "print(json.dumps({"
            "'siblings': sib, "
            "'err_same': v2.MembusError is proto.MembusError, "
            "'ctrl_same': v2.MembusControlPlaneMixin is ctrl.MembusControlPlaneMixin, "
            "'retry_same': retry._client_mod is v2, "
            "'v2_names': sorted(n for n in dir(v2) if not n.startswith('_')), "
            "'retry_names': sorted(n for n in dir(retry) if not n.startswith('_'))"
            "}))"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-c", probe],
            capture_output=True,
            text=True,
            check=True,
            **_subprocess_kwargs(),
        )
        result = json.loads(proc.stdout)
        self.assertEqual(result["siblings"], [])
        self.assertTrue(result["err_same"])
        self.assertTrue(result["ctrl_same"])
        self.assertTrue(result["retry_same"])
        self.assertTrue(SUPPORTED_V2_CLIENT_NAMES.issubset(set(result["v2_names"])))
        self.assertTrue(SUPPORTED_HANDOFF_NAMES.issubset(set(result["retry_names"])))

    def test_root_relative_import_remains_supported(self) -> None:
        probe = (
            "import sys; "
            f"sys.path.insert(0, {str(REPO_ROOT)!r}); "
            "from clients.python.membus_v2_client import MembusClient; "
            "assert MembusClient is not None"
        )
        subprocess.run(
            [sys.executable, "-I", "-B", "-c", probe],
            capture_output=True,
            text=True,
            check=True,
            **_subprocess_kwargs(),
        )


if __name__ == "__main__":
    unittest.main()
