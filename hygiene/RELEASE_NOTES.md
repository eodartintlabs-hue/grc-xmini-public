# Release Notes (`hygiene/RELEASE_NOTES.md`)

<p align="center">
  <a href="../README.md"><b>📖 README</b></a> &nbsp;·&nbsp;
  <a href="../amplifying-info/ARCHITECTURE.md"><b>🏛️ Architecture & Tech Stack</b></a> &nbsp;·&nbsp;
  <a href="../amplifying-info/DATAFLOW.md"><b>🔄 Data Flow</b></a> &nbsp;·&nbsp;
  <a href="../SECURITY.md"><b>🛡️ Security Policy</b></a> &nbsp;·&nbsp;
  <a href="../amplifying-info/GOVERNANCE.md"><b>⚖️ Governance & Mandates</b></a> &nbsp;·&nbsp;
  <a href="../testing/TESTING.md"><b>🧪 Verification Plan</b></a> &nbsp;·&nbsp;
  <a href="../testing/live-demo.md"><b>🎬 Live Demo</b></a> &nbsp;·&nbsp;
  <a href="RELEASE_NOTES.md"><b>🚀 Release Notes</b></a> &nbsp;·&nbsp;
  <a href="PATCH_LOG.md"><b>🩹 v1 Patch Log</b></a> &nbsp;·&nbsp;
  <a href="ROADMAP.md"><b>🗺️ Roadmap</b></a> &nbsp;·&nbsp;
  <a href="RELEASING.md"><b>🏷️ Releasing</b></a> &nbsp;·&nbsp;
  <a href="../docs/transform_scans-guide.md"><b>📊 Scan-to-POA&M Guide</b></a> &nbsp;·&nbsp;
  <a href="../docs/grc_bundle-guide.md"><b>📑 Bundle Walkthrough</b></a> &nbsp;·&nbsp;
  <a href="../docs/grc-xtest-guide.md"><b>🎯 GRC-xTEST Guide</b></a>
</p>

> **Project**: GRCx — The GRC eXperience  
> **Current release**: `v1.6.3 — Zama` (Restricted Beta / Integration Testing)  
> **Maintainer**: Byron Turner  
> This file records **shipped** changes only. Commit and author accountability is tracked in [`PATCH_LOG.md`](PATCH_LOG.md). Planned work lives in [`ROADMAP.md`](ROADMAP.md). Versioning, codenames, and the release procedure live in [`RELEASING.md`](RELEASING.md).

---

## Release Summary

| Version | Codename | Date | Type | Commit | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`v1.6.3`](#v163--zama) | Zama | 2026-11-22 | Patch | `f867105` | Housekeeping, per-report `poam_transform_summary.md` & `transform_scans.py` P0/P1/P2 hardening: moved `docs/assets/` to `assets/diagrams/`, restored root `templates/`, upgraded `demos/sample-scans/` to 4 `.xlsx` reports, removed `demos/demo-evidence/aoc-*`, fixed weighted/NBSP/banner/ASFF detection, Qualys `1–5` risk, non-scanner closure guard, legacy new-host & carry-over provenance/BOD 22-01 preservation, zip-bomb & Tab 2 OpenXML hardening; `177/177` unit tests + `12/12` `v2` harness passing |
| [`v1.6.2`](#v162--zama) | Zama | 2026-11-22 | Patch | `f596097` | Repo & docs hygiene: synced all 5 guides to v1.6.2/Schema 1.1.0/`artifacts/`, sorted `planning/`, merged `amplifying-info/` into `docs/`, consolidated `demos/`, and removed `evidence/` & `scans/` |
| [`v1.6.1`](#v161--zama) | Zama | 2026-11-22 | Patch | `b82488e` | FIPS Discovery Phase C Zero-Diff Module Extraction & Fresh-Interpreter Isolation: Extracted non-core responsibilities into internal Engine #8 modules (`scripts/fips_catalogs.py`, `scripts/fips_deliverables.py`, `scripts/fips_workspace.py`) while preserving strictly 8 host-native engines (`R7`); introduced deeply frozen read-only `AssessmentResult` dataclass; added fresh-interpreter import-isolation and zero-disk-I/O test suite (`TestPhaseCModuleIsolation`) covering all 5 core modules; maintained 100% backward-compatible re-exports and delegates on `fips_discovery.py`; 170 unit tests + all 7 engines verified with 0 diffs across all 9 goldens |
| [`v1.6.0`](#v160--zama) | Zama | 2026-11-22 | Minor | `91bcb6e` | Declarative Language Profiles, Finding Schema v1.1.0, B5 Flagship Language Checks & Triad Sync: Externalized declarative JSON rule packs under `rules/profiles/{go,java,node}.json` (`B1`–`B3`) with `--profiles-dir`; upgraded finding envelope schema to v1.1.0 (`rules/finding_schema.json`) with `scope.languages` and `Languages Assessed` reporting; implemented B5 flagship language profile checks (Go NIST CMVP #5247, `fips140=only` vs `on`, legacy `go.mod < 1.24`, `GOFIPS140`, BoringCrypto `cgo`; Java coupled `BCFIPS` + `approved_only`, priority 1, non-FIPS `BC` conflict, NSS caveat; Node `--force-fips` vs `--enable-fips`, `package.json`, `OPENSSL_CONF`; Python `requirements*.txt` / `pip.conf` H7 linkage); enforced K3 strict fail-fast catalog loading and R2 empty-workspace refusal; synchronized Triad companions GRC-xTEST (`v1.6.0 — Zama`) and GRC-xBOT (`v1.6.0 — Autopolis`) with GRC-xCLOUD pre-beta isolation; 166 unit tests + all 7 engines verified |
| [`v1.5.4`](#v154--iwakuni) | Iwakuni | 2026-11-21 | Patch | `2a898f0` | FIPS 140-3 Language Profiles Architecture, CMVP #5247 & Parity Harness: Modularized static cryptographic discovery across 7 language profiles under `scripts/fips_profiles/` (`python`, `go`, `java`, `node`, `native`, `rust`, `dotnet`) with zero behavior change; added Go Cryptographic Module NIST FIPS 140-3 Active Certificate #5247 to `rules/cmvp_catalog.json` (v1.1.0); added comprehensive 67-test profile unit test suite (`127/127` unit tests passing) and expanded 9-deliverable golden parity gate (`GRC_REQUIRE_KB_GOLDENS=1`); reconciled `ARCHITECTURE.md` Engine #8 counts and cleaned stale `R8` roadmap entry |
| [`v1.5.3`](#v153--iwakuni) | Iwakuni | 2026-11-16 | Bug Fix | `916a7ef` | Git bundle container/security hardening & Quartet sync (`XC-H3`, `R8`, `DR-H2` in `GRC-xMINI`; paired with `GRC-xBOT v1.5.3`, `GRC-xTEST v1.5.3`, `GRC-xCLOUD v0.2.1`): enforced `-c core.hooksPath=/dev/null`, `-c protocol.file.allow=never`, `-c safe.directory=*`, and `GIT_LFS_SKIP_SMUDGE=1` in `scripts/grc_bundle.py`, ran `git bundle verify` inside a container-safe temporary bare repo (`DR-H2`), added `provenance_collision` detection & overwrite for spoofed in-bundle `bundle_provenance.json` (`R8`), added regression tests (`test_xch3_git_hardening_flags_and_r8_provenance_collision`), and renamed `KESTRELBRIDGE_FIPS_REVIEW_v2_RESPONSE.md` -> `KESTRELBRIDGE_FIPS_REVIEW_v2_DEBATE.md` |
| [`v1.5.2`](#v152--iwakuni) | Iwakuni | 2026-11-15 | Bug Fix | `cae9c90` | Priority 3–5 FIPS reconciliation, component scoping & operational hardening (`H4`, `M6` in `GRC-xBOT v1.5.2`; `H5`, `H7`, `M1`, `M3`, `M4`, `M5`, `M7`, `M8` in `GRC-xMINI` & `GRC-xTEST v1.5.2`): added Historical FIPS 140-2 detection (`FAIL_HISTORICAL_FIPS` / `FAIL_HISTORICAL_CERT`) and `FIPSDiscovery` > `CryptoScan` `verification_items` superseding; scoped OE signals per component sub-tree + Dockerfile Python OpenSSL linkage detection (and rebuilt KestrelBridge `v2.0.0` source-built cryptography bundles); added `--fail-on`, `<bundle-stem>@<ref>` naming + `target.checked_out_ref`, trusted provenance lookup, `checksum_status: "NOT_CHECKED"`, Docker preflight + `--host-only`, same-second `_2` auto-dir collision suffix, `55` unit tests (`8/8` suite runners passing), updated docs, and tracked `KESTRELBRIDGE_FIPS_REVIEW_v3.md` |
| [`v1.5.1`](#v151--iwakuni) | Iwakuni | 2026-11-15 | Bug Fix | `bf0143d` | Priority 1–2 KestrelBridge & FIPS integrity patch (`H1`, `H2`, `H3`, `M2 v2`, `H6`): rebuilt KestrelBridge bundles with `HEAD` and guarded `grc_bundle.py` against empty `HEAD`-less checkouts (auto-cleanup + multi-tag `--ref` skip warnings); blocked `.bundle` files passed as `-w` in `fips_discovery.py` and `crypto_lib_scan.py`; added `scope.files_inspected` to Schema v1.0.0, `stderr` warnings / `--allow-empty` / exit `2` on `0` inspected files in `fips_discovery.py`, and `NOT ASSESSED (No Assessable Files Found)` posture in `grc_reporter.py`; updated `GRC-xTEST/scripts/verify_pipeline.sh` across all 16 bundles (`18` tag/ref snapshots) with exact KestrelBridge baseline assertions |
| [`v1.5.0`](#v150--iwakuni) | Iwakuni | 2026-11-15 | Minor | `cdbcfc0` | FIPS 140-3 Static Cryptographic Discovery, Algorithm Policy, Offline NIST CMVP & CBOM Engine (Phases 2–5): `scripts/fips_discovery.py` (`./grc fips` & `./grc scan --fips`), Normalized Finding Schema v1.0.0 (`rules/finding_schema.json`), `rules/fips_algorithm_policy.json`, `rules/cmvp_catalog.json` (Active 140-3 vs. Historical 140-2 + 90-day staleness), CycloneDX 1.6 `cbom.cdx.json`, SARIF 2.1.0 `fips_findings.sarif`, D10 manifest expansion (`Cargo`, `NuGet`, `Gradle`, lockfiles), cross-engine `grc_reporter.py` deduplication, purple `grcfetch` banner keys + Triad companion sync (`GRC-xTEST v1.5.0 — Iwakuni` & `GRC-xBOT v1.5.0 — Tsukuba`), and 49 unit tests + all 8 engine suites passing |
| [`v1.4.5`](#v145--yokota) | Yokota | 2026-11-14 | Bug fix | `f5d139e` | FIPS 140-3 Phase 0 baseline honesty & verification separation: `rules/crypto_catalog.json` v1.1.0 (`fips_status` replacing `fips_capable`), tri-state `crypto_lib_scan.py` statuses (`NOT_VALIDATED` vs. `CANNOT_DETERMINE_STATICALLY`) & ecosystem scoping, `AOC-03` `SI-16` -> `SC-13` remapping, `poam_data.md` Sec. 4 ("Needs Human or Runtime Verification") + `SC-13` `NEEDS REVIEW`, regenerated `demo-evidence/*`, and 42 unit tests passing |
| [`v1.4.4`](#v144--yokota) | Yokota | 2026-11-02 | Bug fix | `5adf787` | Native Qualys VMDR & Wiz Cloud Security adapters, 4-way scanner auto-detection, vendor remediation URL drafting, and pure standard-library synthetic demo data generator (`scripts/generate_demo_data.py`) |
| [`v1.4.3`](#v143--yokota) | Yokota | 2026-11-01 | Bug fix | `43839b9` | Multi-worksheet FedRAMP v3.1 POA&M template ingestion (strict Worksheet #1 reading + dynamic header/guidance row skipping) and unified 2-tab `FedRAMP-POAM.xlsx` (`Open POA&M Items` + `Closed POA&M Items`) output in `artifacts/pick-up/` |
| [`v1.4.2`](#v142--yokota) | Yokota | 2026-11-01 | Bug fix | `7b05926` | Code Review Phase 2 (Externalized policy catalogs `rules/severity_policy.json` & `rules/stig_catalog.json`, `Ec2Backend` strategy pattern, `PoamIdAllocator`, `TenableAdapter`/`InspectorAdapter`, `@dataclass` models, 34 unit tests, and Bold White `GRCx` logo update) |
| [`v1.4.1`](#v141--yokota) | Yokota | 2026-11-01 | Bug fix | `c8c629f` | Code Review Phase 1 (P0/P1 security & compliance integrity fixes across all 7 engines, `grc_common.py`, `grc_fixtures.py`, and 29 regression tests) |
| [`v1.4.0`](#v140--yokota) | Yokota | 2026-11-01 | Minor | `4e88635` | GRC-xMINI rebrand under GRC-x Initiative, grc_test engine #7, artifacts drop-off/pick-up, and purple MINI logo |
| [`v1.3.4`](#v134--sasebo) | Sasebo | 2026-11-01 | Hygiene / Docs | `802bdc9` | Documentation hygiene, GRC-xTEST rebranding, dual desktop navigation fork, and patch log restructuring |
| [`v1.3.3`](#v133--sasebo) | Sasebo | 2026-10-31 | Bug fix | `f4b9075` | Dynamic POA&M ID nomenclature (`YYYY-MMM-#####`), backward-compatible ID parsing, and unit test suite expansion |
| [`v1.3.2`](#v132--sasebo) | Sasebo | 2026-10-31 | Bug fix | `3a041cd` | Multi-scan POA&M transformation (up to 5 scans), finding consolidation, and tri-ledger patch logs (`BUG`, `MINOR`, `MAJOR`) |
| [`v1.3.0`](#v130--sasebo) | Sasebo | 2026-10-29 | Minor | `3398d69` | `scans/` drop-in folder and file picker; POA&M engine data-integrity hardening; unit tests |
| [`v1.2.0`](#v120--misawa) | Misawa | 2026-10-20 | Minor | `c510bc3` | Standalone Tenable / AWS Inspector scan-to-FedRAMP POA&M transformer |
| [`v1.1.0`](#v110--kadena) | Kadena | 2026-10-20 | Minor | `b2eea63` | Rebrand to GRCx; `INSTALL.md` and `COMMANDS.md`; logo lockups |
| [`v1.0.6`](#v106--yokosuka) | Yokosuka | 2026-10-19 | Docs | `bf1c799` | System requirements; 4-in-1 multi-AOC verification evidence |
| [`v1.0.5`](#v105--yokosuka) | Yokosuka | 2026-10-19 | Docs | `48d1d34` | Initial product roadmap |
| [`v1.0.4`](#v104--yokosuka) | Yokosuka | 2026-10-18 | Bug fix | `19c41dc` | `./grc scan` now runs all 9 engines; per-engine `--engine` dispatch |
| [`v1.0.3`](#v103--yokosuka) | Yokosuka | 2026-10-18 | Docs | `48a43ff` | Demo evidence moved to `testing/demo-evidence/` |
| [`v1.0.2`](#v102--yokosuka) | Yokosuka | 2026-10-18 | Docs | `3445ac6` | Docs reorganized into `amplifying-info/`, `testing/`, `hygiene/` |
| [`v1.0.1`](#v101--yokosuka) | Yokosuka | 2026-10-18 | Docs | `d038e81` | Codename adoption, release tracking files, live demo runbook |
| [`v1.0.0`](#v100--yokosuka) | Yokosuka | 2026-10-18 | Beta baseline | `9bc27c3` | Initial 5-phase bundle and AMI review pipeline |

---

## v1.6.3 — Zama

**Asset Relocation, Root `templates/` Restoration & Multi-Scanner `.xlsx` Sample Fixtures** · November 22, 2026 · Tag `v1.6.3`

This bug fix / housekeeping patch aligns repository assets, template paths, and sample scan fixtures:

1. **Diagram Assets (`assets/diagrams/`)**:
   - Moved `docs/assets/` (`data-flow.svg`, `tech-stack.svg`) to `assets/diagrams/` and updated image links in `docs/ARCHITECTURE.md`, `docs/DATAFLOW.md`, and `README.md`.

2. **Root `templates/` Restoration**:
   - Moved `demos/templates/` back to root `templates/` and updated `scripts/transform_scans.py`, `scripts/grc_common.py`, `testing/test_transform_scans.py`, `docs/transform_scans-guide.md`, and `README.md`.

3. **4-Scanner `.xlsx` Sample Fixtures & Demo Cleanup**:
   - Replaced `aws_inspector_scan.csv` and `tenable_monthly_scan.csv` in `demos/sample-scans/` with `aws_inspector_report.xlsx`, `qualys_vulnerability_report.xlsx`, `tenable_vulnerability_report.xlsx`, and `wiz_vulnerability_report.xlsx`.
   - Removed legacy `demos/demo-evidence/aoc-*` directories.

4. **Per-Report `poam_transform_summary.md` & `transform_scans.py` P0/P1/P2 Hardening**:
   - Sectioned `poam_transform_summary.md` per input vulnerability report with separated `Passed SLA` and `Within SLA` subsections.
   - Added BOM/NBSP header normalization, weighted `SCANNER_HEADER_WEIGHTS` with fail-fast on empty/0-score/ties, 25-row banner skipping in XLSX & CSV, zero-yield gate, non-scanner closure guard (`3PAO`, `Penetration Test`, `Manual`, `Audit`) in both strict & legacy modes, Qualys `1–5` risk mapping fix, legacy new-host preservation, cross-scanner `detector_source` aggregation, Security Hub ASFF support + `Resources.0.Id` host extraction, repeatable per-file `--scanner file=type`, BOD 22-01 KEV & `original_risk_rating` preservation, `supporting_documents` append, and `validate_xlsx_zip_limits()` + Tab 2 OpenXML hardening.
   - Added 7 unit tests (`177/177` passing) and modernized `transform_v2_detection_harness.py` (`12/12` passing).

---

## v1.6.2 — Zama

**Repository Hygiene & Documentation Synchronization** · November 22, 2026 · Tag `v1.6.2`

This maintenance and documentation patch release cleans up legacy directories and aligns all user-facing guides with the `v1.6.x` pipeline:

1. **Guide Synchronization (`docs/`)**:
   - Updated `docs/ami-review-workflow.md`, `docs/fips_discovery-guide.md`, `docs/grc-xtest-guide.md`, `docs/grc_bundle-guide.md`, and `docs/transform_scans-guide.md` for `v1.6.2`, Schema `1.1.0`, `artifacts/` output paths, and current engine/module layout.
   - Merged `amplifying-info/` into `docs/` and removed `amplifying-info/`.

2. **Repository Structure Cleanup**:
   - Organized `planning/` documents into `planning/debate/`, `planning/implement/`, and `planning/security-reviews/`.
   - Consolidated `templates/`, `testing/demo-evidence/`, and `testing/sample-scans/` into top-level `demos/`.
   - Removed obsolete `evidence/` and `scans/` directories along with `LEGACY_SCANS_DIR` / `LEGACY_EVIDENCE_DIR` fallback paths in `scripts/transform_scans.py`, `.gitignore`, and `README.md`.

---

## v1.6.1 — Zama

**FIPS Discovery Phase C Zero-Diff Module Extraction & Fresh-Interpreter Isolation** · November 22, 2026 · Tag `v1.6.1`

This decoupled patch release completes Phase C of the FIPS 140-3 architecture refactor, modularizing `scripts/fips_discovery.py` with zero behavior change, zero import-time disk I/O, strictly acyclic imports, and zero golden drift across all 9 baseline targets:

1. **Non-Core FIPS Module Extraction (Phase C)**:
   - **`scripts/fips_catalogs.py`**: Extracted policy and offline CMVP catalog loaders, staleness tracking, SHA-256 integrity verification, and CMVP version-range mapping.
   - **`scripts/fips_deliverables.py`**: Extracted deliverable generators (`cbom.cdx.json`, `fips_findings.sarif`, `cmvp_mapping.md`, `fips_assessment.md`, `fips_provenance.json`, terminal summary, and `sha256sum` sealing).
   - **`scripts/fips_workspace.py`**: Extracted workspace filesystem walking, file dispatching, and all 10 host/OS/IaC/container configuration scanners (`_scan_grub` through `_scan_yaml_config`).
   - Reduced `scripts/fips_discovery.py` to 1,850 lines, focusing cleanly on core engine orchestration and policy determination logic.

2. **Frozen Read-Only `AssessmentResult` Dataclass**:
   - Implemented `AssessmentResult` in `scripts/fips_deliverables.py` as an immutable snapshot (`frozen=True`) with deep recursive freezing across all nested containers (`MappingProxyType`, `tuple`, `frozenset`).
   - Guarantees deliverable renderers can never mutate post-evaluation findings, assets, or scope metadata.

3. **Fresh-Interpreter Import Isolation & Zero-Disk-I/O Test Suite**:
   - Added `TestPhaseCModuleIsolation` to `testing/test_fips_profiles.py` running isolated Python subprocesses for all 5 core modules (`fips_catalogs`, `fips_deliverables`, `fips_workspace`, `fips_profiles`, `crypto_lib_scan`).
   - Asserts each module imports without loading `fips_discovery` into `sys.modules` and opens zero files at import time.
   - Asserts frozen immutability of `AssessmentResult` and validates all backward-compatible module re-exports and `FIPSAssessmentEngine` delegates on `fips_discovery.py`.

4. **Architectural Invariant Preservation (`R7`)**:
   - Preserved strictly **8 host-native compliance & testing engines** (+ 7 containerized scanners). The extracted files are internal modules of Engine #8 `FIPSDiscovery`, not distinct engines.
   - Verified 100% test pass: 170 unit tests + all 7 engine suites passing with 0 diffs across all 9 `v1.6.0` goldens (`GRC_REQUIRE_KB_GOLDENS=1`).

---

## v1.6.0 — Zama

**Declarative Language Profiles, Finding Schema v1.1.0, B5 Flagship Checks & Triad Sync** · November 22, 2026 · Tag `v1.6.0`

This minor release introduces declarative JSON rule packs under `rules/profiles/` (`B1`–`B3`), upgrades the Normalized Finding Envelope schema to `v1.1.0` with per-ecosystem metrics (`scope.languages`), implements flagship language profile checks across Go, Java, Node.js, and Python (`B5`), and synchronizes the GRCx Initiative Triad:

1. **Declarative Language Profiles (`rules/profiles/{go,java,node}.json`, `B1`–`B3`)**:
   - Externalized language-specific crypto rules and approved-mode signals from code into declarative JSON rule packs (`go.json`, `java.json`, `node.json`).
   - Added `--profiles-dir` CLI option (default: `rules/profiles/`) to `scripts/fips_discovery.py` (`./grc fips`), enabling customized rule packs while preserving native Python stdlib execution.

2. **Normalized Finding Envelope Schema v1.1.0 (`rules/finding_schema.json`)**:
   - Added `scope.languages` per-ecosystem reporting, capturing inspected file counts, approved-mode signals detected, CMVP status notes, and determination breakdowns.
   - Updated Markdown deliverable generators (`fips_assessment.md`) with a dedicated `Languages Assessed` summary table.
   - Formalized `HISTORICAL` / `FAIL_HISTORICAL_CERT` determination sub-status for transitioned CMVP modules under SP 800-131A Rev. 2.

3. **Flagship Language Profile Detection Hardening (`B5`)**:
   - **Go**: Full support for NIST FIPS 140-3 Active Certificate CMVP #5247 (Go 1.24+ Go Cryptographic Module v1.0.0), strict `fips140=only` vs. permissive `fips140=on` distinction, legacy `go.mod < 1.24` warnings, `GOFIPS140` configuration signal, and BoringCrypto `cgo` bridge detection.
   - **Java**: Coupled `BouncyCastleFipsProvider` (`BCFIPS`) with `CryptoServicesRegistrar.setApprovedOnlyMode(true)`, provider priority order enforcement (priority 1), detection of conflicting co-registered non-FIPS `BouncyCastleProvider` (`BC`), and NSS DB binding caveats.
   - **Node.js**: Process-level enforcement (`--force-fips`) vs. runtime toggle (`--enable-fips` / `crypto.setFips(1)`), `package.json` script inspection, and OpenSSL `OPENSSL_CONF` FIPS provider section activation.
   - **Python**: AST-based crypto inspection with component-scoped (`H7`) dependency linkage checks across `requirements*.txt` and `pip.conf` (`PIP_NO_BINARY=cryptography` / `--no-binary cryptography` or OS-packaged `python3-cryptography` on UBI 9 CMVP #4857).

4. **Architectural & Compliance Hardening (`K3`, `R2`)**:
   - **Strict Catalog Loading (`K3`)**: Hardened `load_crypto_catalog(..., strict=True)` to fail fast if any catalog file is missing, unreadable, or invalid JSON.
   - **Empty Workspace Refusal (`R2`)**: Enforced mandatory exit code `2` when zero assessable files are found in the target workspace, refusing to seal false-positive deliverables unless `--allow-empty` is supplied.

5. **Triad Synchronization & Cloud Pre-Beta Isolation**:
   - Synchronized minor release `v1.6.0` across the GRCx Initiative Triad: core engine `GRC-xMINI` (`v1.6.0 — Zama`), companion test corpus `GRC-xTEST` (`v1.6.0 — Zama`), and companion co-pilot `GRC-xBOT` (`v1.6.0 — Autopolis`).
   - Formalized pre-beta track isolation for `GRC-xCLOUD` on an independent sub-`v1.0` (`v0.x`) track (`v0.2.x — Himawari`).
   - Expanded unit test suite to 166 tests (including parity regression tests), all passing cleanly alongside 7 compliance and testing engine suites.

---

## v1.5.4 — Iwakuni

**FIPS 140-3 Language Profiles Architecture, CMVP #5247 & Parity Harness** · November 21, 2026 · Tag `v1.5.4`

This patch release restructures static cryptographic discovery under `scripts/fips_profiles/` with zero behavior change, expands the FIPS 140-3 CMVP catalog with Active NIST Certificate #5247, locks the 9-deliverable golden parity gate, and adds comprehensive profile unit tests:

1. **Go Cryptographic Module NIST FIPS 140-3 Certificate #5247 (`rules/cmvp_catalog.json` v1.1.0)**:
   - Added Active NIST FIPS 140-3 Certificate `#5247` (`v1.0.0`, Geomys LLC / Go Cryptographic Module) to `rules/cmvp_catalog.json`.

2. **Phase 0 Golden Parity Gate & Harness (`testing/test_fips_profile_parity.py`)**:
   - Expanded the synthetic polyglot parity fixture (`grc_fixtures.create_fips_polyglot_parity_fixture`) and locked 9 normalized deliverables across all 7 targets (synthetic-polyglot + 6 KestrelBridge targets).
   - Enforced strict release gate `GRC_REQUIRE_KB_GOLDENS=1` and locked lightweight `grc_reporter` POA&M / cross-engine deduplication parity.

3. **Phase A Zero-Behavior-Change Language Profile Restructure (`scripts/fips_profiles/`)**:
   - Modularized `scripts/fips_discovery.py` source scanners across 7 dedicated profile modules: `python.py` (AST visitor), `go.py`, `java.py`, `node.py`, `native.py`, `rust.py`, and `dotnet.py` with zero behavior change.
   - Retained 100% Python stdlib zero-dependency contract, acyclic import guarantees, and backward-compatible re-exports on `fips_discovery.py`.

4. **Comprehensive Profile Unit Test Suite (`testing/test_fips_profiles.py`)**:
   - Added 67 unit tests covering `TestProfileRegistry` invariants and per-profile should-match and should-not-match tests across all supported detector families (hashes, ciphers/modes, key sizes/curves, TLS, PRNG misuse, approved-mode signals, and syntax error resilience), bringing total unit tests to `127/127` passing.

5. **Architecture & Roadmap Reconciliation**:
   - Reconciled `amplifying-info/ARCHITECTURE.md` §2.5 for Engine #8 (`fips_discovery.py` with internal `fips_profiles/` modules) and consistent 8-engine count (`R7`).
   - Cleaned stale `R8` mention from `hygiene/ROADMAP.md` and slotted `v1.6.0 — Zama`.

---

## v1.5.3 — Iwakuni

**Git Bundle Hardening (`XC-H3`, `R8`, `DR-H2`) & Quartet `v0.2.1` Integration Patch** · November 16, 2026 · Tag `v1.5.3`

This Quartet patch release hardens [`scripts/grc_bundle.py`](../scripts/grc_bundle.py) for unprivileged container execution (`GRC-xCLOUD v0.2.1`) and synchronizes all Quartet companions (`GRC-xBOT v1.5.3 — Tsukuba`, `GRC-xTEST v1.5.3 — Iwakuni`, and `GRC-xCLOUD v0.2.1 — Himawari`):

1. **Git Protocol, Hook & Safe-Directory Hardening (`XC-H3`, `DR-H2`)**:
   - Consolidated Git execution in [`scripts/grc_bundle.py`](../scripts/grc_bundle.py) with `GIT_HARDENING_FLAGS` (`-c core.hooksPath=/dev/null`, `-c protocol.file.allow=never`, `-c safe.directory=*`) and `GIT_LFS_SKIP_SMUDGE=1` to neutralize hook, transport, LFS smudge, and container UID `65532` ownership failures.
   - Wrapped `git bundle verify` inside a clean `tempfile.TemporaryDirectory()` bare repository (`git init --bare -q`) so container stages (such as `GRC-xCLOUD` `WORKDIR /opt/grcx`) verify bundles cleanly without needing a host `.git` directory.
2. **Rogue `bundle_provenance.json` Collision Overwrite (`R8`)**:
   - Updated `GRCBundleManager.restore_bundle()` to detect pre-existing tracked `bundle_provenance.json` files inside restored bundles, overwrite them with authentic packfile provenance, and stamp `"provenance_collision": true`.
3. **Regression Testing & Hygiene**:
   - Added `test_xch3_git_hardening_flags_and_r8_provenance_collision` in [`testing/test_code_review_regressions.py`](../testing/test_code_review_regressions.py) and aligned Priority 6 debate artifact naming (`KESTRELBRIDGE_FIPS_REVIEW_v2_RESPONSE.md` -> `KESTRELBRIDGE_FIPS_REVIEW_v2_DEBATE.md`).

---

## v1.5.2 — Iwakuni

**Priority 3–5 FIPS Reconciliation, Component Scoping & Operational Hardening Patch** · November 15, 2026 · Tag `v1.5.2`

This Triad patch release implements Priorities 3, 4, and 5 from [`KESTRELBRIDGE_FIPS_FINAL_DECISIONS.md`](../security-reviews/KESTRELBRIDGE_FIPS_FINAL_DECISIONS.md) across `GRC-xMINI`, [`GRC-xTEST`](../../GRC-xTEST) (`v1.5.2 — Iwakuni`), and [`GRC-xBOT`](../../GRC-xBOT) (`v1.5.2 — Tsukuba`), alongside tracking [`KESTRELBRIDGE_FIPS_REVIEW_v3.md`](../security-reviews/KESTRELBRIDGE_FIPS_REVIEW_v3.md).

1. **Priority 3 — Dedicated `fips` Playbook & Multi-Tag / Multi-Bundle Disclosure (`GRC-xBOT v1.5.2 — Tsukuba`, `H4`, `M6`)**:
   - Added `"fips"` as the 8th workflow playbook in `GRC-xBOT` (`./grc fips --dry-run` preview -> sealed 7-file `./grc fips` + `./grc report` synthesis sharing `artifacts/pick-up/<ts>_fips`), updated intent router boosts/tie-breaks, added `_semver_sort_key()` newest-first tag sorting, explicit warnings when bundles or older tags are skipped, `status` tag display, and interactive bundle/tag selection (`17/17` tests passing).

2. **Priority 4 — Cross-Engine Reconciliation (`H5`) & Component-Scoped OE Signal Attribution (`H7`)**:
   - **`H5`**: Added `historical_fips_versions` in `rules/crypto_catalog.json` and `scripts/crypto_lib_scan.py` so `bouncycastle-fips < 2.0.0` emits `FAIL_HISTORICAL_FIPS` (`MEDIUM`, Schema `FAIL`/`FAIL_HISTORICAL_CERT` for Historical `#3673`), trims `fips_remediation` when `version >= min_supported_version`, and cross-references `./grc fips` scope; updated `scripts/grc_reporter.py` (`_NATIVE_ENGINE_RANK`: `FIPSDiscovery: 3 > CryptoScan: 2`) to deduplicate normalized dependency identifiers and let `FIPSDiscovery` `PASS`/`FAIL` supersede `CryptoScan` `NEEDS_REVIEW` in `verification_items`.
   - **`H7`**: Added component-tree OE signal scoping (`_scoped_signals_for_manifest()`) and Dockerfile Python `cryptography` linkage detection (`dockerfile_python_system_openssl` vs. `dockerfile_python_pypi_wheel`) in `scripts/fips_discovery.py`, plus rebuilt `GRC-xTEST` KestrelBridge `.bundle` files with `--no-binary cryptography` in `scenarios/kestrelbridge/releases/v2.0.0/gateway/Dockerfile` (`v2.0.0` remains `0/0/0/31` `COMPLIANT`).

3. **Priority 5 — CLI Policy Gating, Provenance Integrity & Operational Ergonomics (`M1`, `M3`, `M4`, `M5`, `M7`, `M8`)**:
   - **`M1`**: Added `--fail-on {FAIL,NEEDS_REVIEW,never}` (default `never`) in `scripts/fips_discovery.py`.
   - **`M3` & `M8`**: Added UTC `<bundle-stem>@<ref>` default evidence naming, `target.checked_out_ref` in Schema v1.0.0 (`rules/finding_schema.json`, `scripts/grc_common.py`, `scripts/fips_discovery.py`), normalized `checked_out_ref` in `scripts/grc_bundle.py`, and `_2`/`_3` auto-dir collision suffixes in `grc` + `scripts/fips_discovery.py`.
   - **`M4` & `M5`**: Restricted workspace provenance lookup to `bundle_provenance.json` and `ami_provenance.json` (ignoring planted `fips_provenance.json`), and changed unverified bundle inspections in `scripts/grc_bundle.py` to emit `"checksum_verified": null` and `"checksum_status": "NOT_CHECKED"`.
   - **`M7`**: Added pre-`mkdir` Docker daemon health check and `--host-only` scan mode (`crypto` + `fips` + optional `sbom`) in `./grc`.
   - **Documentation & Verification**: Updated [`docs/fips_discovery-guide.md`](../docs/fips_discovery-guide.md) (`--fail-on`, `--host-only`, `<bundle-stem>@<ref>`, `GRC-xBOT` `fips` routing) and verified all `55` unit tests + `8/8` suite runners and `GRC-xTEST/scripts/verify_pipeline.sh` (`16` bundles / `18` snapshots).

---

## v1.5.1 — Iwakuni

**FIPS Bundle Integrity, Workspace Validation, `files_inspected` Coverage & Reporter Honesty Patch** · November 15, 2026 · Tag `v1.5.1`

This patch release implements the Priority 1 (`H1`, `H2`, `H3`, `M2 v2`) and Priority 2 (`H6`) consensus fixes from [`KESTRELBRIDGE_FIPS_FINAL_DECISIONS.md`](../security-reviews/KESTRELBRIDGE_FIPS_FINAL_DECISIONS.md), eliminating silent empty-workspace false-compliance cascades while preserving the KestrelBridge `v2.0.0` `COMPLIANT (Clean Out-of-Band Audit)` demo posture.

1. **`H1` — KestrelBridge `HEAD` Bundle Rebuilds & Empty-Checkout Protection (`GRC-xTEST/scenarios/kestrelbridge/build_bundle.sh`, `scripts/grc_bundle.py`)**:
   - Updated both `git bundle create` invocations in `GRC-xTEST/scenarios/kestrelbridge/build_bundle.sh` to include `HEAD` and regenerated all 4 KestrelBridge bundles (`kestrelbridge-v1.0.0.bundle`, `kestrelbridge-v1.5.0.bundle`, `kestrelbridge-v2.0.0.bundle`, `kestrelbridge-fips.bundle`).
   - Hardened `GRCBundleManager.restore_bundle()` in `scripts/grc_bundle.py` to verify checked-out tracked files (`git ls-files`) and resolved commit hash: if empty or `UNKNOWN`, removes the partial workspace via `safe_rmtree`, skips writing `bundle_provenance.json`, and raises `RuntimeError` listing available refs with an explicit `--ref` hint.
   - Added a `[WARN]` banner on `stderr` when restoring a multi-tag bundle without `-r` / `--ref`, naming skipped release tags so analysts do not confuse `HEAD` with a historical multi-release audit.

2. **`H2` — Reject Raw `.bundle` Files Passed as `-w` Workspaces (`scripts/fips_discovery.py`, `scripts/crypto_lib_scan.py`)**:
   - Added `ws.is_dir()` validation in both `fips_discovery.py` and `crypto_lib_scan.py` `main()` entrypoints before scanning, failing cleanly (exit `1`) with an explicit `./grc bundle restore ...` remediation hint whenever a `.bundle` archive or non-directory file is passed to `-w` / `--workspace`.

3. **`H3` — Schema `scope.files_inspected`, Explicit `0`-File Warning & `--allow-empty` Exit `2` (`rules/finding_schema.json`, `scripts/grc_common.py`, `scripts/fips_discovery.py`)**:
   - Added `scope.files_inspected` (`total`, `python`, `polyglot_source`, `manifests`, `deploy_iac`, `os_config`, optional `workspace_files_total`) to Normalized Finding Schema v1.0.0 (`rules/finding_schema.json`, `rules/finding_schema.example.json`, `security-reviews/finding_schema.json`) and enforced it in `scripts/grc_common.py` (`validate_finding_envelope()`).
   - Updated `scripts/fips_discovery.py` to exclude provenance metadata filenames (`PROVENANCE_FILENAMES`), count inspected files per scan surface, print `Files Inspected` / `[WARN] No assessable files found` in terminal and Markdown reports, emit `[WARN]` on `stderr`, and exit `2` when `0` assessable files are inspected unless `--allow-empty` is supplied.

4. **`M2 v2` — Empty-Scope `NOT ASSESSED` Reporter Posture (`scripts/grc_reporter.py`)**:
   - Updated `scripts/grc_reporter.py` to ingest `scope.files_inspected` from Schema v1.0.0 envelopes (`scanner_files_inspected`, `scanner_workspace_totals`), keeping `FIPSDiscovery` registered in `scoped_scanners` when `files_inspected.total == 0` while withholding `assessed_controls_from_scope` so controls report `NOT_ASSESSED`.
   - Added `NOT ASSESSED (No Assessable Files Found)` posture reporting to `poam_data.md` and `scr_scn_package.json` (`_no_files_assessed()`) for zero-file runs, while preserving `COMPLIANT (Clean Out-of-Band Audit)` whenever inspected workspaces (including KestrelBridge `v2.0.0`) yield `0` findings across `> 0` assessed files.

5. **`H6` — Dynamic Ref Resolution & Baseline Assertions in `GRC-xTEST` (`GRC-xTEST/scripts/verify_pipeline.sh`, `testing/test_fips_phases_2_5.py`)**:
   - Updated `GRC-xTEST/scripts/verify_pipeline.sh` (Bash 3.2 compatible) to resolve refs per bundle via `git bundle list-heads` across all 16 bundles (`18` tag/ref snapshots), enforce exact KestrelBridge JSON determination counts (`v1.0.0`: `31/0/0/1`, `v1.5.0`: `6/2/1/17`, `v2.0.0`: `0/0/0/31`), deduplicate Docker `[5/5]` across redundant KestrelBridge single-version bundles, and isolate Docker `-e` evidence to a temporary directory.
   - Expanded `testing/test_fips_phases_2_5.py` with regression tests covering `H1`, `H2`, `H3`, and `M2 v2` (`52` unit tests + all `8` test suite runners passing).

---

## v1.5.0 — Iwakuni

**FIPS 140-3 Static Cryptographic Discovery, Algorithm Policy, Offline NIST CMVP & CBOM Engine (Phases 2–5)** · November 15, 2026 · Tag `v1.5.0`

### Minor Capability Additions & Architectural Enhancements

1. **Normalized Finding Envelope Schema v1.0.0 (`rules/finding_schema.json` & `scripts/grc_common.py`)**:
   - Introduced the canonical Normalized Finding Envelope v1.0.0 schema (`rules/finding_schema.json` + `rules/finding_schema.example.json`) and stdlib runtime validator (`validate_finding_envelope()`), deterministic `make_finding_id()`, `split_aoc()`, symlink-safe `_apply_read_only()` in `scripts/grc_bundle.py`, and read-only teardown support (`_restore_write_and_retry`, `fips_provenance.json` marker) in `scripts/grc_common.py`.
2. **Phase 2 — Multi-Ecosystem Manifest Fixes, D10 Expansion & Cryptographic Discovery (`scripts/crypto_lib_scan.py` & `scripts/fips_discovery.py`)**:
   - Fixed `package.json` multi-token semver range parsing, section-aware `pyproject.toml` fallback, `pom.xml` `<properties>` interpolation + `<dependencyManagement>` exclusion, and `go.mod` `replace`/`exclude` directives in `scripts/crypto_lib_scan.py`.
   - Added parsers for `Cargo.toml`/`Cargo.lock` (including Cargo `features = ["fips"]` extraction), `build.gradle`/`build.gradle.kts`, `*.csproj`/`packages.lock.json`, `package-lock.json`, `poetry.lock`, and `go.sum` with lockfile-over-manifest deduplication, extended `rules/crypto_catalog.json` with Rust and .NET rules, and upgraded `crypto_findings.json` to Normalized Finding Schema v1.0.0 (`SI-7` lifecycle `PASS` separated from `SC-13` FIPS status; unpinned `WARN_UNVERIFIED` routed to `NEEDS_REVIEW`).
   - Built standalone Python stdlib engine `scripts/fips_discovery.py` (`./grc fips` & `./grc scan --fips`) combining Python `ast` analysis (immune to comments/docstrings, tracking `usedforsecurity=False` context, EdDSA/X25519, RSA/DH key sizes, ECC curves, static IVs, PBKDF2 iterations, and PRNG misuse) with comment-stripping lexical/config analyzers for Go, Java/Kotlin, JS/TS, C/C++, Rust, .NET/C#, `grub`, `crypto-policies`, `openssl.cnf`, `java.security`, `Dockerfile`, Packer `.pkr.hcl`, `nginx.conf`, `.config`, and Kubernetes YAML.
3. **Phase 3 & Phase 4 — Declarative Algorithm Policy & Offline NIST CMVP Mapping (`rules/fips_algorithm_policy.json` & `rules/cmvp_catalog.json`)**:
   - Authored `rules/fips_algorithm_policy.json` with NIST citations (`SP 800-131A Rev. 2`, `SP 800-140C/D`, `SP 800-90A Rev. 1`, `FIPS 186-5`, `SP 800-52 Rev. 2`) distinguishing approved uses (e.g., `HMAC-SHA-1`, `Ed25519`, `AES-GCM`) from disallowed algorithms, modes (`AES-ECB`), weak parameters (`RSA < 2048`, `secp256k1`, static IVs), and deprecated TLS (`< 1.2`).
   - Authored `rules/cmvp_catalog.json` with a 90-day staleness warning, Active FIPS 140-3 certificates vs. post-`2026-09-21` Historical FIPS 140-2 certificates (`FAIL_HISTORICAL_CERT`), module/version/feature/approved-mode correlation, and FIPS container base image recognition.
4. **Phase 5 — FIPS Deliverables, Cross-Engine Reporter Deduplication & Triad `v1.5.0` Sync (`scripts/grc_reporter.py`, `./grc`, `GRC-xTEST` & `GRC-xBOT`)**:
   - Emits 6 sealed FIPS deliverables (`fips_findings.json`, CycloneDX 1.6 `cbom.cdx.json`, SARIF 2.1.0 `fips_findings.sarif`, `cmvp_mapping.md`, `fips_assessment.md` adhering strictly to §1.1 module-conformance framing, and `fips_provenance.json` + `sha256sum`) plus `--dry-run` preview.
   - Updated `scripts/grc_reporter.py` and `rules/custom-baseline-ruleset.yaml` for Schema v1.0.0 ingestion, `scope.assessed_controls` tracking, enhancement-to-base control rollup (`SC-8(1)` -> `SC-8`, `SC-28(1)` -> `SC-28`), and cross-engine deduplication (`also_reported_by`) while preserving `ruleset_validation.md` audit logs.
   - Added multi-language positive/negative fixture builders (`scripts/grc_fixtures.py`), `testing/test_fips_phases_2_5.py` (49 unit tests + all 8 engine suites passing), styled `./grc fetch` metadata keys in Purple matching the `MINI` wordmark with `Companion: GRC-xTEST & GRC-xBOT (v1.5.x+ Synced)`, and synchronized companion `GRC-xTEST` (`v1.5.0 — Iwakuni`, `fips-fixtures/` precision/recall corpus + red fetch keys) and `GRC-xBOT` (`v1.5.0 — Tsukuba`).

---

## v1.4.5 — Yokota

**FIPS 140-3 Phase 0: Cryptographic Catalog Honesty, `SC-13` Remapping & Verification Separation** · November 14, 2026 · Tag `v1.4.5`

### Security & Compliance Integrity Fixes

1. **Cryptographic Catalog Truthfulness (`rules/crypto_catalog.json` `v1.1.0` & `scripts/crypto_lib_scan.py`)**:
   - Replaced misleading boolean `fips_capable` fields with explicit tri-state `fips_status` (`VALIDATED_MODULE`, `CAPABLE_IF_CONFIGURED`, `NOT_VALIDATED`, `UNKNOWN`) and `fips_note` operator guidance.
   - Added standalone `pycryptodome` (`NOT_VALIDATED`), split standard `bouncycastle` (`NOT_VALIDATED`) from `bouncycastle-fips` (`CAPABLE_IF_CONFIGURED`), set `golang-x-crypto` & `crypto-js` & `node-forge` to `NOT_VALIDATED`, and removed `'pycryptodome'` from `pycrypto` remediation.
   - Replaced import-time mutation in `scripts/crypto_lib_scan.py` with `EMBEDDED_CRYPTO_CATALOG` + `load_crypto_catalog()`, enforced `_ECOSYSTEM_ALIASES` matching in `_match_rule()`, and eliminated false static `"PASS"` results (`NOT_VALIDATED` -> `MEDIUM`, `SC-13`; `CAPABLE_IF_CONFIGURED`/`UNKNOWN` -> `CANNOT_DETERMINE_STATICALLY`, `INFO`, `SC-13`).
2. **`AOC-03` Control Remapping & Enhancement Parsing (`rules/custom-baseline-ruleset.yaml` & `scripts/grc_reporter.py`)**:
   - Remapped all 8 `grc-aoc03-*` Semgrep rules from `SI-16` to `SC-13`, restored `NIST_CONTROLS_CATALOG["SI-16"]` to `Memory Protection` (`assessed_by: []`), and qualified `grc-aoc09-*` messages for FIPS-validated provider requirements.
   - Added `_extract_nist_controls()` to parse multi-control strings and control enhancements (`IA-5(1)`, `SC-28(1)`).
3. **Human & Runtime Verification Separation (`scripts/grc_reporter.py`)**:
   - Routed `CANNOT_DETERMINE_STATICALLY` and `NEEDS_REVIEW` crypto items out of confirmed POA&M weaknesses into `poam_data.md` Section 4 (`## 4. Needs Human or Runtime Verification`), `controls.md` (`🔍 NEEDS REVIEW`), and `scr_scn_package.json` (`verification_items`, `NEEDS_REVIEW`).
4. **Demo Evidence Regeneration, Cross-Repo Sync & Regression Tests**:
   - Programmatically regenerated `testing/demo-evidence/*` packages with valid `sha256sum` seals, synchronized `GRC-xMINI`, `GRC-xTEST`, and `GRC-xBOT` (`v1.2.2 — Motegi`) documentation/roadmaps for `v1.5.0 — Iwakuni`, and expanded unit tests to 42 passing.

---

## v1.4.4 — Yokota

**Native Qualys VMDR & Wiz Scanner Adapters, Multi-Scanner Detection & Synthetic Demo Generator** · November 02, 2026 · Tag `v1.4.4`

### Multi-Scanner Compliance Architecture & Synthetic Demo Tooling

1. **Native Qualys VMDR Scanner Adapter (`scripts/transform_scans.py`)**:
   - Implemented `QualysAdapter` normalizing Qualys VMDR vulnerability exports (`.csv` and `.xlsx`) into standard FedRAMP POA&M fields.
   - Maps Qualys numeric severity levels (`5 -> Critical`, `4 -> High`, `3 -> Moderate`, `2/1 -> Low`) and textual severity headers.
   - Normalizes QID source identifiers, vulnerability titles, threats, impacts, and scanner technical evidence (`[Scanner Evidence]: ...`).
   - Automatically correlates IP, DNS, NetBIOS, Port, and Protocol into consolidated asset identifiers (`Host (Port/Proto)`).
2. **Native Wiz Cloud Security Scanner Adapter (`scripts/transform_scans.py`)**:
   - Implemented `WizAdapter` normalizing cloud infrastructure and container workload findings from Wiz vulnerability reports (`.csv` and `.xlsx`).
   - Normalizes Wiz IDs (`WIZ-...`), vulnerability names, descriptions, affected package names, and file paths.
   - Captures cloud asset context across virtual machine workloads and Kubernetes container pods (`Asset Name (Asset Type)`).
   - Ingests fixed versions, remediation guidance, and sets vendor dependency tracking when fixes are unavailable.
3. **4-Way Dynamic Scanner Auto-Detection & Asset Alias Expansion (`scripts/transform_scans.py`)**:
   - Upgraded `detect_scanner_type()` with multi-marker heuristic scoring to accurately auto-detect Tenable, AWS Inspector, Qualys VMDR, and Wiz exports without manual flags.
   - Extended `extract_row_asset_aliases()` to parse `IP`, `DNS`, `Asset Name`, and `Resource Name` for seamless host reconciliation across mixed-scanner environments.
   - Added `qualys` and `wiz` to the `--scanner` CLI argument options.
4. **Vendor Remediation Plan URL Drafter Expansion (`scripts/transform_scans.py`)**:
   - Extended `build_remediation_plan_with_urls()` with official vendor reference builders:
     - Qualys: extracts advisory URLs, links to National Vulnerability Database (`https://nvd.nist.gov/vuln/detail/CVE-...`), and official Qualys Threat Research.
     - Wiz: extracts reference advisories, NVD links, and the official Wiz Vulnerability Database (`https://www.wiz.io/vulnerability-database`).
5. **Pure Standard-Library Synthetic Demo Dataset Generator (`scripts/generate_demo_data.py`)**:
   - Created `scripts/generate_demo_data.py` (zero third-party dependencies, standard library `zipfile` and `xml.etree.ElementTree`) generating full-fidelity compliance test datasets:
     - `previous_open_poam.xlsx`: 160 entries spanning MAR, MAY, JUL, AUG, OCT 2026 (`YYYY-MMM-#####` format) using the official FedRAMP v3.1 5-worksheet template.
     - `tenable_vulnerability_report.xlsx`: 80 findings (40 matched, 40 new).
     - `qualys_vulnerability_report.xlsx`: 30 findings (20 matched, 10 new).
     - `aws_inspector_report.xlsx`: 150 findings (10 matched, 140 new).
     - `wiz_vulnerability_report.xlsx`: 70 findings (10 matched, 60 new).
     - Automatic dual-environment distribution to both `artifacts/drop-off/` and `GRC-xTEST/scans/`.
6. **Regression Test Suite Expansion (`testing/test_transform_scans.py`, `scripts/grc_test.py`)**:
   - Added unit tests for Qualys and Wiz adapters and scanner auto-detection (`test_qualys_adapter_and_auto_detection`, `test_wiz_adapter_and_auto_detection`).
   - All 38 unit tests pass with zero errors, and all 7 compliance engines pass under `scripts/grc_test.py`.
7. **Repository Hygiene**:
   - Removed obsolete temporary internal modularization review file (`hygiene/REFACTOR_REVIEW_transform_scans.md`).

---

## v1.4.3 — Yokota

**Multi-Worksheet FedRAMP POA&M Ingestion & Unified 2-Tab Output Workbook (`FedRAMP-POAM.xlsx`)** · November 01, 2026 · Tag `v1.4.3`

### FedRAMP v3.1 5-Sheet Template Support & Single-Workbook Deliverable

1. **Multi-Worksheet FedRAMP POA&M Template Ingestion (`scripts/transform_scans.py`)**:
   - Added `get_workbook_sheets()`, `get_workbook_sheet_names()`, and updated `resolve_sheet_path(z, sheet_index=0)` to resolve worksheets in exact `<sheets>` tab order from `xl/workbook.xml` and `xl/_rels/workbook.xml.rels` across both standard and Strict OpenXML namespaces.
   - Updated `load_existing_poam_workbook()` so uploaded multi-worksheet FedRAMP workbooks (such as the 5-tab `Open POA&M Items`, `Closed POA&M Items`, `Configuration Findings`, `PL-2 Findings`, `Record of Changes` template) strictly read **only Worksheet #1 (`sheet_index=0`)** and ignore all remaining tabs.
   - Added `detect_poam_header_and_start_row()` and row-level instruction filters so FedRAMP v3.1 templates with `POAM ID` on Row 5 and `Guidance` / `Examples` / `Mandatory or Situational` on Rows 6–8 automatically start reading/writing data at Row 9 and never mistake template instruction rows for open vulnerabilities.
2. **Unified 2-Tab `FedRAMP-POAM.xlsx` Output Workbook in `artifacts/pick-up/` (`scripts/transform_scans.py`)**:
   - Added `_populate_worksheet_element()` and `write_combined_poam_workbook()` to generate a single combined 2-worksheet `.xlsx` deliverable named **`FedRAMP-POAM.xlsx`** inside `artifacts/pick-up/<YYYY-MM-DD_HHMMSS>/`:
     - **Tab 1 (`Open POA&M Items`, `xl/worksheets/sheet1.xml`)**: Active carry-over and newly detected Open POA&M entries with auto-calculating SLA formulas (`fullCalcOnLoad="1"`), FedRAMP header banner/logo, and risk rating dropdown validations.
     - **Tab 2 (`Closed POA&M Items`, `xl/worksheets/sheet2.xml`)**: Newly closed and historical Closed POA&M entries with unified `xl/sharedStrings.xml` indices, mapped `xl/styles.xml` cell formatting, and isolated drawing relationships (`xl/drawings/drawing2.xml`).
   - Automatic closed-tab carry-forward: When a previously generated 2-tab `FedRAMP-POAM.xlsx` is supplied via `--previous-open` (without `--previous-closed`), `transform_scans.py` automatically loads existing closed items from Tab 2 (`Closed POA&M Items`).
3. **Regression Tests & Documentation (`testing/test_transform_scans.py`, `scripts/grc_test.py`, `README.md`, `COMMANDS.md`, `docs/transform_scans-guide.md`)**:
   - Added `test_five_worksheet_fedramp_template_reads_only_first_worksheet_and_skips_guidance_rows` and `test_combined_fedramp_poam_workbook_contains_open_and_closed_tabs_in_single_file` in `testing/test_transform_scans.py` (36 unit tests + all 7 compliance engines passing via `./grc test`).
   - Added `cwd=REPO_ROOT` to `grc_bundle` subprocess calls in `scripts/grc_test.py`.

---

## v1.4.2 — Yokota

**Architecture & Maintainability Refactoring (Code Review Phase 2)** · November 01, 2026 · Tag `v1.4.2`

### Phase 2 Structural Refactoring & Externalized Policy Catalogs

1. **Externalized Policy & Benchmark Catalogs (`rules/` & `scripts/grc_common.py`)**:
   - Added [`rules/severity_policy.json`](../rules/severity_policy.json) and [`rules/stig_catalog.json`](../rules/stig_catalog.json) as single sources of truth for FedRAMP ConMon SLAs (`30 / 30 / 90 / 180` days), DISA STIG impact categories, OS-to-STIG mappings, and the 18 DISA STIG/SRG profiles.
   - Extended [`scripts/grc_common.py`](../scripts/grc_common.py) with `load_severity_policy()`, `normalize_severity()`, `get_severity_policy()`, `load_stig_catalog()`, `load_os_stig_mapping()`, and `write_output()`.
2. **`scripts/grc_bundle.py` (`CommitMetadata` Dataclass & Null-Delimited Git Parsing)**:
   - Added `@dataclass class CommitMetadata` (with `.unknown()` and `.to_dict()`) and `_git()` subprocess helper.
   - Upgraded `extract_commit_metadata()` to use `git log -1 -z` null-byte (`\x00`) field delimiters so commit subjects containing `|||` are parsed cleanly, and updated `git checkout` to `--detach <ref> --`.
3. **`scripts/grc_ami.py` (`Ec2Backend` Strategy Pattern)**:
   - Replaced interleaved `if self.mock_mode:` / `elif HAS_BOTO3:` / `else:` branches across 4 methods with a clean `Ec2Backend` Strategy hierarchy (`MockBackend`, `AwsCliBackend`, `Boto3Backend` with cached `self.ec2` client) and loaded `OS_STIG_MAPPING` from `rules/stig_catalog.json`.
4. **`scripts/crypto_lib_scan.py` (Synced Catalog & Dispatch Registries)**:
   - Synchronized `DEFAULT_CRYPTO_CATALOG` with `rules/crypto_catalog.json`, added `DependencyExtractor.PARSERS` dispatch table, and refactored `CryptoReporter` with `to_terminal()` and `FORMATTERS` dispatch dictionary.
5. **`scripts/sbom_analyzer.py` (`@dataclass` Models, Nested CycloneDX & Resolver Chain)**:
   - Converted `Component` and `STIGMapping` to `@dataclass` (with safe non-string field coercion in `Component.__post_init__`), added recursive `components[].components` CycloneDX traversal, loaded `DISA_STIG_CATALOG` from `rules/stig_catalog.json`, and refactored `STIGAnalyzer` to a Chain-of-Responsibility resolver list (`self._resolvers`).
6. **`scripts/grc_reporter.py` (`PARSERS` Registry & SBOM STIG Ingestion)**:
   - Added `_load_json()`, `PARSERS` registry dictionary, `_md_header()`, and `parse_sbom_stig()` (ingesting `stig_applicability.json` / `sbom_stig_map.json` into `scr_scn_package.json`).
7. **`scripts/transform_scans.py` (`PoamIdAllocator`, Scanner Adapters & Strict Date Validation)**:
   - Extracted `PoamIdAllocator` and `_close_item()` shared across `reconcile_poam_entries` and `reconcile_poam_entries_legacy` (retaining `MATCH_MODE = "legacy"` default).
   - Added `TransformConfig` dataclass, `TenableAdapter` / `InspectorAdapter` classes (with distinct fallback asset keys when `Host` or `Resource ID` is absent), `_resolve_poam_arg_or_prompt()` helper, and strict `--reference-date` validation.
8. **Expanded Regression Suite & CLI Banner (`testing/test_code_review_regressions.py`, `./grc`, `README.md`)**:
   - Added Phase 2 unit tests (34 total unit tests + all 7 compliance engines passing via `./grc test`).
   - Updated the `./grc fetch` terminal logo to render `GRCx` in Bold White (`\033[1;97m`) above `MINI` in Purple (`\033[38;5;135m`).

---

## v1.4.1 — Yokota

**Bug Fix & Compliance Integrity Patch (Code Review Phase 1)** · November 01, 2026 · Tag `v1.4.1`

### P0 & P1 Code Review Remediation Across All 7 Engines

1. **Shared Standard-Library Foundation (`scripts/grc_common.py` & `scripts/grc_fixtures.py`)**:
   - Extracted [`scripts/grc_common.py`](../scripts/grc_common.py) (`sha256_file`, `utc_now_iso`, `safe_rmtree` with provenance marker enforcement, `version_lt`, `version_matches_prefix`, `SLA_DAYS_POLICY`, and `SEVERITY_RANK`).
   - Extracted [`scripts/grc_fixtures.py`](../scripts/grc_fixtures.py) so `grc_ami.py` no longer imports `grc_test.py` at runtime.
2. **`scripts/grc_bundle.py` (P0 #1 Self-Deletion & Guarded Teardown)**:
   - Extracted standalone `clean_ephemeral_workspace()` so `clean --delete-bundle <missing_path>` never instantiates `GRCBundleManager` with `Path(__file__)` and refuses to delete `.py` scripts.
   - Protected `restore --force` and `clean` with `safe_rmtree`, added 40/64-hex SHA-1/SHA-256 ref parsing, combined `stdout + stderr`, guarded `git checkout` option injection (`--`), and fixed `.git` path-part pruning so `.github/` files are locked read-only.
3. **`scripts/grc_ami.py` (P0 #2 Silent Mock Fallback & XFS Cold-Mount)**:
   - Removed implicit fallback to `self.mock_mode = True` when AWS CLI/boto3 fails; live AWS errors now fail hard unless `--mock` is explicitly passed.
   - Added automatic EBS volume rollback (`_detach_and_delete_volume`) on attach/mount failure, required `--worker-id` in live `restore`, resolved worker AZ dynamically, added Nitro NVMe `/dev/disk/by-id/` resolution and `blkid` XFS/ext4 mount flag detection (`ro,norecovery,nouuid,noexec,nosuid`), enforced exact KMS key/ARN matching, and rejected unencrypted root snapshots by default (`--allow-unencrypted` override).
4. **`scripts/crypto_lib_scan.py` (P0 #5 Numeric Version Compare & P0 #6 Path Filter)**:
   - Replaced lexicographic string comparison with integer-tuple `version_lt` and segment-boundary `version_matches_prefix`.
   - Replaced substring path filtering (`"vendor" in root`) with in-place `os.walk` directory pruning (`dirs[:] = [d for d in dirs if d not in SKIP_DIRS]`).
   - Added `.so` soname version extraction (`libssl.so.1.1` $\rightarrow$ `"1.1"` $\rightarrow$ `FAIL_EOL`), `WARN_UNVERIFIED` for unknown versions, stdlib `xml.etree.ElementTree` `pom.xml` parsing, `tomllib` `pyproject.toml` parsing, and severity-rank sorting.
5. **`scripts/sbom_analyzer.py` (CLI `--catalog-dump` & Component-to-STIG Scoping)**:
   - Placed `--sbom` and `--catalog-dump` in a mutually exclusive CLI group.
   - Separated component matching into `ALWAYS_MATCH_NAME_MAP` and `PLATFORM_SERVICE_NAME_MAP` so client libraries (`pkg:pypi/redis`, `java-jwt`) map to `ASD_STIG` rather than server STIGs, and added RHEL 8 PURL (`distro=rhel-8` / `.el8`) detection.
6. **`scripts/grc_reporter.py` (P0 #3 Crypto `PASS` Exclusion & P0 #4 `NOT ASSESSED` State)**:
   - Excluded `compliance_status == "PASS"` crypto items from POA&M ingestion and preserved `manifest_file`.
   - Tracked `loaded_scanners` so missing scanner outputs (`semgrep_findings.json`, `checkov_findings.json`) report `NOT ASSESSED (NO EVIDENCE)` rather than `PASSED (CLEAN)` / `COMPLIANT`.
   - Unified HIGH SLA to 30 days, added deterministic `POAM-xxx-HASH` IDs anchored to provenance dates, word-boundary Checkov classification, and per-record error isolation.
7. **`scripts/transform_scans.py` & `scripts/grc_test.py`**:
   - Preserved `MATCH_MODE = "legacy"` as default per company policy and updated `--match-mode` CLI help text to match; removed `testing/sample-scans/` and `REPO_ROOT` from `fallback_dirs`; unified in-file and cross-file CVE/KEV merge logic; cleaned `calcChain.xml` relationships from `workbook.xml.rels` and `[Content_Types].xml`; defaulted non-interactive `--draft-remediations ask` to `"n"`.
   - Upgraded `scripts/grc_test.py` (including `grc_reporter.py`) and added `testing/test_code_review_regressions.py` (29 unit & regression tests passing).

---

## v1.4.0 — Yokota

**Minor Capability Release** · November 01, 2026 · Tag `v1.4.0`

### 5 Core Objectives of the Yokota Series

1. **Engine #7 — `scripts/grc_test.py` Compliance Invariant & Mock Engine**:
   - Absorbed synthetic mock generators and test harnesses across all sister engines (`transform_scans.py`, `grc_bundle.py`, `crypto_lib_scan.py`, `grc_ami.py`, `sbom_analyzer.py`, `grc_reporter.py`).
   - Slimmed sister engines (e.g. extracted 54 lines of synthetic mock fixtures from `scripts/grc_ami.py` into `grc_test.py`), keeping source code smaller and nimble.
   - Built self-contained invariant verification runners and integrated them into the root CLI via `./grc test [suite]`.
2. **Rebrand to GRC-xMINI under the GRC-x Initiative**:
   - Rebranded the core compliance runtime to **GRC-xMINI**, formalizing that both **GRC-xMINI** and **GRC-xTEST** are core components of the overarching **GRC-x Initiative**.
3. **Artifacts Directory Restructure (`artifacts/drop-off` and `artifacts/pick-up`)**:
   - Relocated intake and deliverable directories into `artifacts/`: `artifacts/drop-off/` (formerly `scans/`) and `artifacts/pick-up/` (formerly `evidence/`).
   - Maintained backward-compatibility in `scripts/transform_scans.py` with automatic fallback to legacy directories.
4. **Timestamped Deliverable Directories with Automatic Fallback**:
   - Deliverables inside `artifacts/pick-up/` now automatically generate a timestamped subfolder (`YYYY-MM-DD_HHMMSS`) instead of using input filenames.
   - Includes automatic graceful fallback to the legacy naming convention (`poam-<scan_basename>`) if system date/time is unavailable.
5. **New Terminal Logo & Fetch Banner**:
   - Replaced terminal fetch banner (`./grc fetch`) with high-contrast Bold Black `GRCx` (`\033[1;30m`) and custom cyber double-line `MINI` wordmark in Purple (`\033[38;5;135m`), synchronizing styling with `GRC-xTEST`.

---

## v1.3.4 — Sasebo

**Hygiene & Documentation Update** · November 01, 2026 · Tag `v1.3.4`

### Repository Hygiene, GRC-xTEST Rebranding, and Navigation Fork

- **Section 2 reverse-chronological order in `PATCH_LOG.md`**: Inverted Section 2 of `hygiene/PATCH_LOG.md` so that the newest releases (`v1.3.4`, `v1.3.3`, etc.) display at the top and older releases (`v1.0.0`) at the bottom.
- **Separation of planned releases from patch logs**: Removed all future/planned release entries from running patch logs (`hygiene/PATCH_LOG.md`, `PATCH_LOG_BUG.md`, `PATCH_LOG_MINOR.md`, `PATCH_LOG_MAJOR.md`). All future and planned work is now consolidated exclusively in [`hygiene/ROADMAP.md`](ROADMAP.md).
- **Zero personal email policy**: Conducted repository-wide audit and verified zero instances of personal email addresses (`eodartintlabs@gmail.com`) across tracked code, documentation, and metadata.
- **Rebranded test repository to `GRC-xTEST`**: Rebranded the synthetic testing repository from `grc-test-dummies` to `GRC-xTEST` ([`https://github.com/eodartintlabs-hue/grc-xtest.git`](https://github.com/eodartintlabs-hue/grc-xtest.git)). In addition to synthetic test bundles (`bundles/*.bundle`), `GRC-xTEST` now provides synthetic Tenable and AWS Inspector scan fixtures (`scans/*.csv`, `scans/*.xlsx`) for testing `scripts/transform_scans.py`.
- **Documentation renamed & restructured**:
  - `docs/test-dummies-guide.md` $\rightarrow$ [`docs/grc-xtest-guide.md`](../docs/grc-xtest-guide.md): Added Table of Contents, dual-platform desktop navigation instructions (`%USERPROFILE%\Desktop\GRC-x` and `~/Desktop/GRC-x`), testing pathways for bundles, and scan transform testing with `GRC-xTEST` fixtures.
  - `docs/scan-transform-guide.md` $\rightarrow$ [`docs/transform_scans-guide.md`](../docs/transform_scans-guide.md): Added Table of Contents and dual desktop pathways. Structured into 7 standard sections: Section 3 (Windows Command Prompt / PowerShell usage), Section 4 (macOS Terminal usage), Section 5 (Under the hood engine mechanics), Section 6 (Sample terminal outputs), and Section 7 (Expected output files & locations).
  - `docs/grc-bundle-use-case.md` $\rightarrow$ [`docs/grc_bundle-guide.md`](../docs/grc_bundle-guide.md): Updated title and links.
- **`README.md` Section 10 Product Roadmap focused**: Streamlined Section 10 of `README.md` to highlight the latest pushed release (`v1.3.4 — Sasebo`) with comprehensive links to the `hygiene/` directory (`ROADMAP.md`, `RELEASE_NOTES.md`, `PATCH_LOG.md`, `RELEASING.md`).

---

## v1.3.3 — Sasebo

**Bug fix** · October 31, 2026 · Tag `v1.3.3`

### Dynamic POA&M ID nomenclature (`YYYY-MMM-#####`)

- **Standardized dynamic POA&M naming convention**: Replaced the static year-based `POAM-2026-####` nomenclature for newly detected POA&M items with the dynamic FedRAMP standard:
  ```text
  YYYY-MMM-#####
  ```
  *(Example: `2026-SEP-00347` or `2026-OCT-00001`)*
- **Deterministic month abbreviations (`MONTH_ABBRS`)**: Utilized an explicit English lookup table (`JAN` .. `DEC`) ensuring deterministic 3-letter uppercase month abbreviations regardless of host OS language or locale settings.
- **5-digit zero-padded sequence**: Padded sequence numbers to 5 digits (`00001` .. `99999`) while maintaining strictly monotonic ID sequence progression across both OPEN and CLOSED workbooks.
- **Backward-compatible ID parsing**: Updated sequence parsing in `reconcile_poam_entries` and `reconcile_poam_entries_legacy` to seamlessly recognize both the new `YYYY-MMM-#####` convention and legacy `POAM-YYYY-####` formats when reconciling against previous workbooks.
- **Unit test suite expansion**: Added `test_poam_id_dynamic_nomenclature_year_month_sequence` in `testing/test_transform_scans.py` verifying direct formatting and end-to-end reconciliation numbering (16 unit tests passing).

---

## v1.3.2 — Sasebo

**Bug fix** · October 31, 2026 · Tag `v1.3.2`

### Multi-scan transformation & finding consolidation (up to 5 scans)

- **Interactive multi-scan selection prompt**: Fixed the scan ingestion workflow in `scripts/transform_scans.py` (`./grc transform`) which previously allowed selecting only one scan file at a time. Each time a scan file is selected interactively, the app prompts:
  ```text
  [?] Would you like to add an additional scan file to also be transformed? [y/N]:
  ```
  Entering `y` allows analysts to select additional scan files (up to **5 scan files** total) from `scans/` without running separate sessions or manually merging Excel workbooks afterward.
- **Finding consolidation (`merge_scan_entries`)**: Enforces 1 POA&M row per unique `(Vulnerability + Asset)` pair across all input scans:
  - Preserves the earliest `Original Detection Date` across scans.
  - Retains the highest risk rating (recomputing the FedRAMP SLA date accordingly).
  - Merges asset identifiers, host aliases, network ports, and protocols.
  - Aggregates all source scan filenames into the `Supporting Documents` column.
- **Combined asset discovery**: Combines scanned hosts and alias maps across all scans prior to reconciliation, ensuring auto-closure verification recognizes assets scanned in any of the provided files.
- **CLI multi-scan support**: Added multi-scan support for CLI flags (`--scan scan1.csv --scan scan2.csv` or comma-separated `--scan scan1.csv,scan2.csv`) and positional arguments, with strict validation capping input at 5 scans.
- **Reporting & output updates**: Updated terminal SLA aging banners, `poam_transform_summary.md`, and default output directory names (`evidence/poam-<scan>-and-<N>-more`) to reflect all ingested scan sources.
- **Unit test suite expansion**: Added tests in `testing/test_transform_scans.py` verifying multi-scan finding consolidation, deduplication invariants, SLA recalculation, CLI limit enforcement, and interactive simulated prompts (15 unit tests passing).

### Tri-ledger patch architecture (`hygiene/PATCH_LOG_*.md`)

- Partitioned the running release ledger into three dedicated category logs aligned with Semantic Versioning:
  - [`hygiene/PATCH_LOG_BUG.md`](PATCH_LOG_BUG.md): Tracks patch-level bug fixes, operational adjustments, scanner flag updates, and hygiene patches (`vX.Y.Z` where `Z > 0`).
  - [`hygiene/PATCH_LOG_MINOR.md`](PATCH_LOG_MINOR.md): Tracks backward-compatible minor feature releases introducing new engines, subcommands, or compliance frameworks (`vX.Y.0` where `Y > 0`).
  - [`hygiene/PATCH_LOG_MAJOR.md`](PATCH_LOG_MAJOR.md): Tracks major foundational baselines and lifecycle milestones (`vX.0.0`).
- [`hygiene/PATCH_LOG.md`](PATCH_LOG.md) serves as the master navigation hub and cross-series reference table.

---

## v1.3.0 — Sasebo

**Minor release** · October 29, 2026 · Tag `v1.3.0`

### Drop-in `scans/` folder and file selection

- Added a root **`scans/`** folder where analysts drop Tenable / AWS Inspector exports (`.csv`, `.xlsx`) and previous OPEN / CLOSED FedRAMP POA&M workbooks (`.xlsx`), so long file paths no longer need to be typed.
- Running `./grc transform` interactively lists detected files with numbers (`[1]`, `[2]`, …) and accepts either a number or a filename.
- All file inputs (`--scan` / `-s`, `--previous-open` / `-p`, `--previous-closed`, or the positional argument) search `scans/` first and match filenames case-insensitively, with or without an extension. They fall back to `testing/sample-scans/` and then to direct paths.
- `scans/` is re-checked when the analyst answers the prompt, so a file dropped in while the prompt is open is still found.

### POA&M data-integrity fixes (`scripts/transform_scans.py`)

- **Host-verified auto-close.** Before informational rows are filtered out, the engine records every scanned host (including Tenable plugin `19506`, *Nessus Scan Information*) and links `Host` / `IP Address` / `DNS Name` / `FQDN` aliases that appear together. A previous OPEN item is only closed as "Verified remediated" if its host, or an alias, was confirmed scanned. Items on unscanned hosts stay OPEN and are flagged for review, unless `--close-unscanned-hosts` is passed.
- **CISA KEV and BOD 22-01.** Tenable's `Exploit Available = Yes` is no longer treated as KEV membership. KEV status and BOD 22-01 due dates (Columns Z and AA) now come from an offline CISA KEV catalog ([`rules/cisa_kev_catalog.json`](../rules/cisa_kev_catalog.json), override with `--kev-catalog`), using CISA's own `dateAdded` and `dueDate`.
- **POA&M IDs.** The next `POAM-YYYY-NNNN` number is computed across both the previous OPEN and CLOSED workbooks, so closed IDs are never reused. Fallback matching by weakness name can no longer give two scan items the same ID. A `[WARNING]` is printed when the script runs without `-p`.
- **SLA and detection dates.** SLA dates are recalculated when duplicate rows on the same host are merged. `Plugin Publication Date` is no longer used as a fallback for the original detection date.

### Excel template handling

- All OpenXML namespace prefixes (`mc`, `x14`, `x14ac`, `x15`, `mx`, `mv`, `xm`, `xr`) are preserved instead of being renamed to `ns0`, `ns1`, ….
- Illegal XML 1.0 control characters are stripped, and cell text is capped at Excel's 32,767-character limit.
- `fullCalcOnLoad="1"` is set in `xl/workbook.xml`, `<dimension>` is updated, and cell styles are discovered from the template instead of hard-coded.
- `.xlsx` files are read with `ET.iterparse` streaming.

### New options and tests

- New flags: `--dry-run`, `--strict-fedramp-risk`, `--close-unscanned-hosts`, `--kev-catalog`.
- Added a 10-test standard-library `unittest` suite ([`testing/test_transform_scans.py`](../testing/test_transform_scans.py)) covering OpenXML round-tripping, host-verified closure, KEV lookup, and SLA recalculation.

### Docs

- Version strings updated to `v1.3.0 (Sasebo)` in `./grc`, `docs/scan-transform-guide.md`, `COMMANDS.md`, `INSTALL.md`, `README.md`, and `hygiene/*`.

> **Not in this release:** the workstation portability work (UID/GID fixes, pinned scanner image, Podman / SELinux support, `./grc doctor`) is planned for `v1.3.1`. See [`ROADMAP.md`](ROADMAP.md).

---

## v1.2.0 — Misawa

**Minor release** · October 20, 2026 · Tag `v1.2.0` (`c510bc3`)

### Scan-to-FedRAMP POA&M transformer

- Added [`scripts/transform_scans.py`](../scripts/transform_scans.py) (`./grc transform`), a standalone engine written only with the Python 3 standard library. It needs no Docker container, no `.bundle` file, and no `pip` installs.
- Auto-detects **Tenable** (Nessus, Tenable.sc, Tenable.io) and **AWS Inspector** exports in `.csv` or `.xlsx`, and maps each unique vulnerability and asset pair to one row across the 27 FedRAMP POA&M columns.

### Bundled FedRAMP templates

- [`templates/OPEN FedRAMP-POAM-Template.xlsx`](../templates/OPEN%20FedRAMP-POAM-Template.xlsx): Columns B–AB, data from row 5.
- [`templates/CLOSED LEGACY FedRAMP-POAM-Template.xlsx`](../templates/CLOSED%20LEGACY%20FedRAMP-POAM-Template.xlsx): Columns A–AA, data from row 3.
- The OPEN template's risk-rating dropdown and Column M (Scheduled Completion Date) formula were extended to support Critical (+30 days), High (+30), Moderate (+90), and Low (+180).

### Open-to-closed reconciliation

- Accepts a previous OPEN POA&M (`--previous-open`, or prompted).
- Findings still present keep their POA&M ID, Original Detection Date (Column L), and analyst-entered fields; Status Date (Column N) is updated.
- Findings no longer in the scan, or marked False Positive = Yes, move to the CLOSED workbook with a dated note.

### Remediation plans and SLA reporting

- If any OPEN entries lack a Remediation Plan (Column K), the analyst is asked (`y/n`) whether to draft them. Drafts include links to the Tenable plugin page, AWS ALAS advisory, AWS Inspector docs, and NVD.
- Reports how many OPEN entries are past their Scheduled Completion Date and how old each finding is, both in the terminal and in `poam_transform_summary.md`.

### Docs and samples

- Added the analyst guide [`docs/scan-transform-guide.md`](../docs/scan-transform-guide.md), sample Tenable and Inspector exports, a sample previous OPEN POA&M, and generated evidence in `testing/demo-evidence/`.
- Roadmap updated: Misawa and Sasebo swapped places, and the cloud lift and local LLM work moved to `v2.1.0+ — Kaneohe`.

---

## v1.1.0 — Kadena

**Minor release** · October 20, 2026 · Tag `v1.1.0` (`b2eea63`)

- **Rebrand to GRCx — "The GRC eXperience"**, replacing *GRC Bundle Review Pipeline* across documentation, CLI wrappers, and analyzer metadata (`scripts/sbom_analyzer.py`, `scripts/grc_bundle.py`).
- **Logo:** light and dark lockups in [`assets/logo/`](../assets/logo/), shown in `README.md` with a theme-adaptive `<picture>` header.
- **CLI banner:** `./grc fetch` now shows the GRCx banner and `GRCx v1.1.0 (Kadena)`.
- **New guides:** [`INSTALL.md`](../INSTALL.md) (setup through first scan, including viewing outputs in Cursor) and [`COMMANDS.md`](../COMMANDS.md) (every `./grc` command and flag).
- **Cleanup:** removed `docs/workspace-layout.md`, `docs/review-workflow.md`, and `docs/design-rules-and-aocs.md`, and shortened `README.md` Section 8 to link to the new guides.

---

## v1.0.6 — Yokosuka

**Patch (docs)** · October 19, 2026 · Tag `v1.0.6` (`bf1c799`)

- Added minimum and recommended hardware and software requirements to `README.md` Section 7 and to `docs/workspace-layout.md` (that file was later removed in `v1.1.0`).
- Added a 4-in-1 synthetic verification bundle ([`testing/demo-evidence/aoc-combo-4x/`](../testing/demo-evidence/aoc-combo-4x/)) combining AOC-02, AOC-04, AOC-07, and AOC-09. It produced 19 normalized POA&M findings across 7 NIST SP 800-53 controls.

---

## v1.0.5 — Yokosuka

**Patch (docs)** · October 19, 2026 · Tag `v1.0.5` (`48d1d34`)

- Added the first product roadmap ([`ROADMAP.md`](ROADMAP.md)) and a roadmap section in `README.md`. In this first version, Sasebo was `v1.2.0` and Misawa was `v1.3.0`; the two were swapped in `v1.2.0`.
- Added the Roadmap link to the navigation bar on every documentation page.

---

## v1.0.4 — Yokosuka

**Patch (bug fix)** · October 18, 2026 · Tag `v1.0.4` (`19c41dc`)

- **Fix:** `./grc scan` ran the seven containerized scanners and then went straight to `grc_reporter.py`, skipping `scripts/crypto_lib_scan.py` and `scripts/sbom_analyzer.py`. Full scans now run all nine engines before Phase 4 reports are generated.
- **Per-engine runs:** `./grc` and `docker/scan_orchestrator.sh` accept `--all` or `--engine <name>`. Engine names: `semgrep`, `gitleaks`, `checkov`, `syft`, `grype`, `trivy`, `oscap`, `crypto`, `sbom`. `grype` and `sbom` run `syft` first if `sbom.cdx.json` is missing.
- Added `--no-report` (skip Phase 4) and `./grc scan --help`.
- `bundle_provenance.json` and `ami_provenance.json` are now copied into `evidence/` in every scan mode.

---

## v1.0.3 — Yokosuka

**Patch (docs)** · October 18, 2026 · Tag `v1.0.3` (`48a43ff`)

- Moved synthetic test outputs into [`testing/demo-evidence/`](../testing/demo-evidence/) and added `evidence/.gitkeep`, so root `evidence/` holds only real reviews. Updated `live-demo.md`, `DATAFLOW.md`, and `GOVERNANCE.md` to match.
- Reworked the patch ledger table: removed duplicate version and codename columns, and added Commit and Author columns.

---

## v1.0.2 — Yokosuka

**Patch (docs)** · October 18, 2026 · Tag `v1.0.2` (`3445ac6`)

- Reorganized documentation into `amplifying-info/` (architecture, data flow, governance), `testing/` (test plan, live demo), and `hygiene/` (release tracking). `README.md` and `SECURITY.md` stay at the root so GitHub shows them natively.
- Updated all navigation bars, relative links, and SVG asset paths.

---

## v1.0.1 — Yokosuka

**Patch (docs)** · October 18, 2026 · Tag `v1.0.1` (`d038e81`)

- Adopted the Yokosuka codename in Git tags, docs, and the CLI banner.
- Renamed `grc-bundle Use Case.md` to [`docs/grc-bundle-use-case.md`](../docs/grc-bundle-use-case.md).
- Standardized the Git author identity on the GitHub `noreply` address.
- Added the patch ledger, release notes, and [`live-demo.md`](../testing/live-demo.md) (a presentation script covering AOC-09, AOC-10, and AOC-04).
- Added Phase 4 evidence packages for AOC-04, AOC-09, and AOC-10. These later moved to `testing/demo-evidence/` in `v1.0.3`.

---

## v1.0.0 — Yokosuka

**Beta baseline** · October 18, 2026 · Tag `v1.0.0` (`9bc27c3`)

First end-to-end beta of the **GRC Bundle & AMI Review Pipeline** (renamed GRCx in `v1.1.0`), released to designated integration testers. It targets FedRAMP High, DISA STIG, NIST SP 800-53 Rev. 5, and DoD RMF environments.

### Five-phase review lifecycle

1. **Pull & verify:** SHA-256 checksum and `git bundle verify` checks ([`scripts/grc_bundle.py`](../scripts/grc_bundle.py)), plus AMI KMS encryption checks ([`scripts/grc_ami.py`](../scripts/grc_ami.py)).
2. **Ephemeral restore:** read-only extraction (`chmod 0444` for bundles; `mount -o ro,noload,noexec,nosuid` for AMI snapshots) with `bundle_provenance.json` / `ami_provenance.json`.
3. **Air-gapped scan:** containerized analysis in `grc-scanner:local` with `--network none` and `/workspace:ro`.
4. **Compliance synthesis:** `poam_data.md`, `controls.md`, `ruleset_validation.md`, `scr_scn_package.json`, and `sha256sum` seals ([`scripts/grc_reporter.py`](../scripts/grc_reporter.py)).
5. **Teardown:** workspace cleanup and volume detachment (`./grc bundle clean`, `./grc ami clean`).

### Engines

- **Containerized (7):** Semgrep (37 custom rules in [`rules/custom-baseline-ruleset.yaml`](../rules/custom-baseline-ruleset.yaml)), Gitleaks, Checkov, Syft, Grype, Trivy, and OpenSCAP.
- **Host Python auditors (2):** [`scripts/crypto_lib_scan.py`](../scripts/crypto_lib_scan.py) (EOL / non-FIPS crypto libraries) and [`scripts/sbom_analyzer.py`](../scripts/sbom_analyzer.py) (SBOM-to-STIG applicability). These weren't run automatically by `./grc scan` until `v1.0.4`.

### Documentation

[`README.md`](../README.md), [`ARCHITECTURE.md`](../amplifying-info/ARCHITECTURE.md), [`DATAFLOW.md`](../amplifying-info/DATAFLOW.md), [`SECURITY.md`](../SECURITY.md), [`GOVERNANCE.md`](../amplifying-info/GOVERNANCE.md), [`TESTING.md`](../testing/TESTING.md), and [`test-dummies-guide.md`](../docs/test-dummies-guide.md) (paired with [`grc-test-dummies`](https://github.com/eodartintlabs-hue/grc-test-dummies)).
