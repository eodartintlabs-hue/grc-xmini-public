#!/usr/bin/env python3
"""
Unit & Golden Parity Test Suite for FIPS 140-3 Language Profiles (Phase 0 Step P0.3).

Validates:
  1. Synthetic polyglot fixture (`grc_fixtures.create_fips_polyglot_parity_fixture`)
     zero-diff parity across all 9 normalized deliverables against
     `testing/golden/fips/synthetic-polyglot/`.
  2. KestrelBridge corpus zero-diff parity across all 6 targets
     (`kestrelbridge-fips@{v1.0.0,v1.5.0,v2.0.0}` and
     `kestrelbridge-{v1.0.0,v1.5.0,v2.0.0}`), enforcing strict release-gate
     failure when `GRC_REQUIRE_KB_GOLDENS=1` and `../GRC-xTEST/bundles/` is absent,
     or emitting a prominent stderr skip notice naming all 6 skipped targets.
  3. KestrelBridge `v2.0.0` `COMPLIANT (Clean Out-of-Band Audit)` posture through
     `grc_reporter.GRCComplianceReporter`.
  4. Lightweight `grc_reporter.py` POA&M & cross-engine deduplication parity on
     `synthetic-polyglot`, pinning exact deduplicated finding count, sorted
     `(finding_id, aoc_id, subject.kind, subject.name, file_path, line_number, also_reported_by)`
     tuples, and verification item stability.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import List, Optional, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TESTING_DIR = REPO_ROOT / "testing"
for _p in (str(SCRIPTS_DIR), str(TESTING_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import crypto_lib_scan  # noqa: E402
import fips_discovery  # noqa: E402
import fips_parity  # noqa: E402
import grc_bundle  # noqa: E402
import grc_common  # noqa: E402
import grc_fixtures  # noqa: E402
import grc_reporter  # noqa: E402

GOLDEN_ROOT = TESTING_DIR / "golden" / "fips"
XTEST_BUNDLES_DIR = REPO_ROOT.parent / "GRC-xTEST" / "bundles"
XTEST_FIXTURES_DIR = REPO_ROOT.parent / "GRC-xTEST" / "fips-fixtures"

KESTRELBRIDGE_TARGETS: Tuple[Tuple[str, str, Optional[str]], ...] = (
    ("kestrelbridge-fips@v1.0.0", "kestrelbridge-fips.bundle", "v1.0.0"),
    ("kestrelbridge-fips@v1.5.0", "kestrelbridge-fips.bundle", "v1.5.0"),
    ("kestrelbridge-fips@v2.0.0", "kestrelbridge-fips.bundle", "v2.0.0"),
    ("kestrelbridge-v1.0.0", "kestrelbridge-v1.0.0.bundle", None),
    ("kestrelbridge-v1.5.0", "kestrelbridge-v1.5.0.bundle", None),
    ("kestrelbridge-v2.0.0", "kestrelbridge-v2.0.0.bundle", None),
)

# Pinned baseline POA&M & cross-engine deduplication tuples for `synthetic-polyglot`:
# (finding_id, aoc_id, subject.kind, subject.name, file_path, line_number, tuple(also_reported_by))
EXPECTED_SYNTHETIC_DEDUP_TUPLES: List[
    Tuple[str, str, str, str, str, Optional[int], Tuple[str, ...]]
] = [
    ("POAM-001-05B46F", "AOC-09", "package", "libcrypto.so.3", "lib/libcrypto.so.3", None, ()),
    ("POAM-002-1B8AF1", "AOC-03", "algorithm", "md5", "src/CryptoService.java:7", 7, ()),
    ("POAM-003-634330", "AOC-03", "algorithm", "md5", "src/KotlinCrypto.kt:7", 7, ()),
    ("POAM-004-2CA0C1", "AOC-03", "algorithm", "md5", "src/app.py:14", 14, ()),
    ("POAM-005-B1BC0C", "AOC-03", "algorithm", "md5", "src/lib.rs:4", 4, ()),
    ("POAM-006-52870A", "AOC-03", "algorithm", "rc4", "src/crypto.ts:4", 4, ()),
    ("POAM-007-CD0ACB", "AOC-03", "algorithm", "rc4", "src/index.js:4", 4, ()),
    ("POAM-008-4EDC77", "AOC-12", "config_setting", "crypto-policies:config", "infra/image.pkr.hcl:3", 3, ()),
    ("POAM-009-7E137E", "AOC-12", "config_setting", "crypto-policies:config", "scripts/deploy.sh:2", 2, ()),
    ("POAM-010-A4A003", "AOC-03", "algorithm", "aes", "src/app.py:15", 15, ()),
    ("POAM-011-FC92F9", "AOC-05", "protocol", "tls1.0", "deploy/k8s.yaml:12", 12, ()),
    ("POAM-012-D11A30", "AOC-05", "protocol", "tls1.0", "infra/main.tf:2", 2, ()),
    ("POAM-013-5560AD", "AOC-05", "protocol", "tls1.0", "src/service.go:11", 11, ()),
    ("POAM-014-C94912", "AOC-05", "protocol", "tls-unapproved-ciphersuite", "deploy/nginx/nginx.conf:4", 4, ()),
    ("POAM-015-6833F7", "AOC-09", "module", "crypto-js", "package.json", None, ("CryptoScan",)),
    ("POAM-016-01DE71", "AOC-09", "module", "golang.org/x/crypto", "go.mod", None, ("CryptoScan",)),
]

EXPECTED_SYNTHETIC_VERIFICATION_TUPLES: List[Tuple[str, str, str, str, str]] = [
    ("VERIFY-001", "bc-fips", "pom.xml", "2.0.0", "FIPSDiscovery"),
    ("VERIFY-002", "java.security:security.provider.1", "etc/java/java.security:1", "N/A", "FIPSDiscovery"),
    ("VERIFY-003", "java.security:security.provider.1", "src/CryptoService.java:3", "N/A", "FIPSDiscovery"),
    ("VERIFY-004", "java.security:security.provider.1", "src/KotlinCrypto.kt:3", "N/A", "FIPSDiscovery"),
    ("VERIFY-005", "md5", "src/app.py:13", "N/A", "FIPSDiscovery"),
    ("VERIFY-006", "node:fips", "src/crypto.ts:2", "N/A", "FIPSDiscovery"),
    ("VERIFY-007", "node:fips", "src/index.js:2", "N/A", "FIPSDiscovery"),
]


class TestFIPSProfileParity(unittest.TestCase):
    """Phase 0 parity harness & cross-engine deduplication stability gates."""

    def test_synthetic_polyglot_golden_parity(self) -> None:
        golden_dir = GOLDEN_ROOT / "synthetic-polyglot"
        self.assertTrue(
            golden_dir.is_dir(),
            f"Missing synthetic-polyglot golden directory: {golden_dir}",
        )
        with tempfile.TemporaryDirectory(prefix="grc_parity_synth_") as tmp:
            ws = Path(tmp) / "synthetic_ws"
            grc_fixtures.create_fips_polyglot_parity_fixture(ws)
            try:
                diffs = fips_parity.compare_workspace(ws, golden_dir)
                self.assertEqual(
                    diffs,
                    [],
                    "Synthetic polyglot fixture drifted from golden baseline:\n"
                    + "\n".join(diffs),
                )
            finally:
                grc_common.safe_rmtree(ws)

    def test_xtest_b5_fixtures_golden_parity(self) -> None:
        """Parity check for GRC-xTEST B5 positive and negative fixtures."""
        fixtures = [
            ("xtest-b5-positive", XTEST_FIXTURES_DIR / "positive"),
            ("xtest-b5-negative", XTEST_FIXTURES_DIR / "negative"),
        ]
        require_goldens = os.environ.get("GRC_REQUIRE_KB_GOLDENS", "").strip() in {
            "1",
            "true",
            "TRUE",
            "yes",
            "YES",
        }

        for golden_slug, fixture_ws in fixtures:
            golden_dir = GOLDEN_ROOT / golden_slug
            if not golden_dir.is_dir():
                self.fail(f"Missing golden baseline directory: {golden_dir}")

            if not fixture_ws.is_dir():
                msg = f"GRC-xTEST B5 fixture directory not found: {fixture_ws}"
                if require_goldens:
                    self.fail(
                        f"GRC_REQUIRE_KB_GOLDENS=1 release gate violated: {msg}"
                    )
                else:
                    sys.stderr.write(f"\n[SKIP NOTICE] {msg}\n")
                    self.skipTest(msg)

            diffs = fips_parity.compare_workspace(fixture_ws, golden_dir)
            self.assertEqual(
                diffs,
                [],
                f"B5 fixture target '{golden_slug}' drifted from golden baseline:\n"
                + "\n".join(diffs),
            )

    def test_kestrelbridge_corpus_golden_parity_and_v2_compliant_posture(self) -> None:
        require_kb = os.environ.get("GRC_REQUIRE_KB_GOLDENS") == "1"
        missing_bundles = [
            bundle_name
            for _, bundle_name, _ in KESTRELBRIDGE_TARGETS
            if not (XTEST_BUNDLES_DIR / bundle_name).is_file()
        ]
        if not XTEST_BUNDLES_DIR.is_dir() or missing_bundles:
            msg = (
                f"[SKIP] KestrelBridge golden parity skipped {len(KESTRELBRIDGE_TARGETS)} targets "
                f"because companion corpus '{XTEST_BUNDLES_DIR}' is absent "
                f"(missing: {sorted(set(missing_bundles)) or ['bundles/']})."
            )
            if require_kb:
                self.fail(
                    f"GRC_REQUIRE_KB_GOLDENS=1 is set, but KestrelBridge bundles are missing: {msg}"
                )
            print(f"\n{msg}", file=sys.stderr)
            self.skipTest(msg)

        for golden_slug, bundle_name, target_ref in KESTRELBRIDGE_TARGETS:
            golden_dir = GOLDEN_ROOT / golden_slug
            self.assertTrue(
                golden_dir.is_dir(),
                f"Missing KestrelBridge golden directory for {golden_slug}: {golden_dir}",
            )
            bundle_path = XTEST_BUNDLES_DIR / bundle_name
            with tempfile.TemporaryDirectory(prefix="grc_parity_kb_") as tmp:
                ws = Path(tmp) / "kb_ws"
                mgr = grc_bundle.GRCBundleManager(
                    bundle_path=bundle_path,
                    workspace_root=ws,
                )
                mgr.restore_bundle(
                    target_ref=target_ref,
                    force=True,
                    read_only=True,
                )
                try:
                    diffs = fips_parity.compare_workspace(ws, golden_dir)
                    self.assertEqual(
                        diffs,
                        [],
                        f"KestrelBridge target '{golden_slug}' drifted from golden baseline:\n"
                        + "\n".join(diffs),
                    )

                    if golden_slug == "kestrelbridge-v2.0.0":
                        ev_dir = Path(tmp) / "ev_v2"
                        ev_dir.mkdir(parents=True, exist_ok=True)
                        eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
                        eng.run()
                        eng.write_deliverables(ev_dir)

                        cat = crypto_lib_scan.load_crypto_catalog(
                            REPO_ROOT / "rules" / "crypto_catalog.json"
                        )
                        c_deps = crypto_lib_scan.DependencyExtractor.extract_from_workspace(ws)
                        c_findings = crypto_lib_scan.CryptoScanner(cat).evaluate(c_deps)
                        (ev_dir / "crypto_findings.json").write_text(
                            crypto_lib_scan.CryptoReporter.to_json(c_findings, str(ws)),
                            encoding="utf-8",
                        )

                        rep = grc_reporter.GRCComplianceReporter(
                            evidence_dir=ev_dir,
                            workspace_dir=ws,
                        )
                        rep.run(write_files=True)
                        poam_md = (ev_dir / "poam_data.md").read_text(encoding="utf-8")
                        self.assertIn("COMPLIANT (Clean Out-of-Band Audit)", poam_md)
                        pkg = json.loads(
                            (ev_dir / "scr_scn_package.json").read_text(encoding="utf-8")
                        )
                        self.assertEqual(pkg["summary"]["overall_status"], "COMPLIANT")
                        self.assertEqual(pkg["summary"]["total_findings"], 0)
                        self.assertEqual(pkg["summary"]["verification_required_count"], 0)
                finally:
                    grc_common.safe_rmtree(ws)

    def test_synthetic_polyglot_reporter_poam_and_deduplication_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="grc_parity_rep_") as tmp:
            ws = Path(tmp) / "ws"
            ev = Path(tmp) / "ev"
            ev.mkdir(parents=True, exist_ok=True)
            grc_fixtures.create_fips_polyglot_parity_fixture(ws)
            try:
                f_eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
                f_eng.run()
                f_eng.write_deliverables(ev)

                cat = crypto_lib_scan.load_crypto_catalog(
                    REPO_ROOT / "rules" / "crypto_catalog.json"
                )
                c_deps = crypto_lib_scan.DependencyExtractor.extract_from_workspace(ws)
                c_findings = crypto_lib_scan.CryptoScanner(cat).evaluate(c_deps)
                (ev / "crypto_findings.json").write_text(
                    crypto_lib_scan.CryptoReporter.to_json(c_findings, str(ws)),
                    encoding="utf-8",
                )

                rep = grc_reporter.GRCComplianceReporter(
                    evidence_dir=ev,
                    workspace_dir=ws,
                )
                rep.run(write_files=True)

                actual_tuples = [
                    (
                        f.finding_id,
                        f.aoc_id,
                        str(f.subject.get("kind") or ""),
                        str(f.subject.get("name") or ""),
                        f.file_path,
                        f.line_number,
                        tuple(f.also_reported_by),
                    )
                    for f in rep.findings
                ]
                self.assertEqual(len(actual_tuples), len(EXPECTED_SYNTHETIC_DEDUP_TUPLES))
                self.assertEqual(actual_tuples, EXPECTED_SYNTHETIC_DEDUP_TUPLES)

                actual_verifs = [
                    (
                        v["verification_id"],
                        v["library_name"],
                        v["file_path"],
                        v["detected_version"],
                        v["source_tool"],
                    )
                    for v in rep.verification_items
                ]
                self.assertEqual(actual_verifs, EXPECTED_SYNTHETIC_VERIFICATION_TUPLES)
            finally:
                grc_common.safe_rmtree(ws)

    def test_require_kb_goldens_release_gate_and_skip_notice(self) -> None:
        nonexistent_bundles = REPO_ROOT / "testing" / "_nonexistent_xtest_bundles_"
        with mock.patch.object(sys.modules[__name__], "XTEST_BUNDLES_DIR", nonexistent_bundles):
            with mock.patch.dict(os.environ, {"GRC_REQUIRE_KB_GOLDENS": "1"}, clear=False):
                with self.assertRaises(AssertionError) as fail_ctx:
                    self.test_kestrelbridge_corpus_golden_parity_and_v2_compliant_posture()
                self.assertIn("GRC_REQUIRE_KB_GOLDENS=1", str(fail_ctx.exception))
                self.assertIn("6 targets", str(fail_ctx.exception))

            with mock.patch.dict(os.environ, {"GRC_REQUIRE_KB_GOLDENS": "0"}, clear=False):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    with self.assertRaises(unittest.SkipTest) as skip_ctx:
                        self.test_kestrelbridge_corpus_golden_parity_and_v2_compliant_posture()
                self.assertIn("6 targets", str(skip_ctx.exception))
                self.assertIn("6 targets", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
