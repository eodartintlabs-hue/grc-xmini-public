# GRC-xMINI v1.6.0 Implementation Plan — FIPS Language Profiles (`security-reviews/xmini_v1-6-0_impl-plan.md`)

> **Audience**: Coding agent (Antigravity) and repository maintainers executing the `v1.5.4` → `v1.6.0` → `v1.6.1` FIPS Language Profiles rollout.  
> **Source Review**: Incorporates all unanimous consensus amendments from the 6-agent panel debate ([`security-reviews/FIPS_Lang_Profile_Plan-DEBATE.md`](FIPS_Lang_Profile_Plan-DEBATE.md)) reviewing [`security-reviews/FIPS_LANGUAGE_PROFILES_IMPLEMENTATION_PLAN.md`](FIPS_LANGUAGE_PROFILES_IMPLEMENTATION_PLAN.md).  
> **Baseline**: `GRC-xMINI` `v1.5.3 — Iwakuni` @ `bf01e0c` (clean working tree), `scripts/fips_discovery.py` (`ENGINE_VERSION = "1.5.3"`, 3,645 lines), `scripts/crypto_lib_scan.py` (1,745 lines), `rules/finding_schema.json` (`1.0.0`).  
> **Target Releases**:
> - **`v1.5.4` (Patch — Iwakuni)**: Phase 0 (expanded parity harness) + Phase A (strictly zero-behavior-change profile restructure).
> - **`v1.6.0` (Minor — Triad Sync + Pre-Beta `GRC-xCLOUD` Check)**: Phase B (declarative JSON rule packs, airtight provenance + `K3`, file-level deploy & manifest hooks, `B3b` signal evaluation in profiles, schema `1.1.0` + `HISTORICAL` + mandatory `R2`, flagship `B5` checks & false-`PASS` fixes, Triad `v1.6.0` release sync + sub-`v1.0` `GRC-xCLOUD` compatibility check).
> - **`v1.6.1` (Patch)**: Phase C (extract remaining non-core modules: `fips_catalogs.py`, `fips_deliverables.py`, `fips_workspace.py`, identical output to `v1.6.0`).  
> **Date**: 2026-11-21 · **Owner**: Byron Turner  
> **Line Anchor Note**: Line numbers below refer to `v1.5.3` and will drift during execution; always anchor edits by function/class name.

---

## 0. Pre-Execution Owner Decisions Gate (Lock Before Phase 0)

Before capturing Phase 0 goldens or opening the first commit, confirm these six owner decisions surfaced by the review panel. Each lists the **panel-recommended default** used throughout this plan:

| # | Decision | Panel-Recommended Default | Impact if Changed |
|---|---|---|---|
| **D1** | **Will live/customer audits run on `v1.5.4` before `v1.6.0` ships?** | **No** (`v1.5.4` is an internal zero-diff refactor milestone) → ship `K3` strict catalog loading in **`v1.6.0` Phase B2**. | If **Yes**, pull `K3` into `v1.5.4` as a **pre-A9** bugfix commit (never post-A9) and note it in `v1.5.4` release notes. |
| **D2** | **Approve the 3 Phase `B5` false-`PASS` strictness fixes + Go CMVP `#5247` linkage?** | **Yes**: downgrade Go `fips140=on`, Node `--enable-fips`, and uncoupled Java `BCFIPS` (without `approved_only`) to `NEEDS_REVIEW`; fail co-registered standard `BC`. **Update (2026-11-21):** Go Cryptographic Module `v1.0.0` is now **Active** under NIST FIPS 140-3 Certificate **`#5247`** (Geomys LLC, validated `2026-04-27`, sunset `2031-04-26`) and has been added to `rules/cmvp_catalog.json` (`v1.1.0`). Link `GOFIPS140=v1.0.0` / `certified` + `fips140=only` to `#5247`, while noting version/OE alignment for `GOFIPS140=latest` or unpinned builds. | Leaving any of the three false-`PASS` modes at `PASS` violates Non-Negotiable Constraint 4. |
| **D3** | **Add `HISTORICAL` to schema `1.1.0` (`K2` / `R5`)?** | **Yes**: add `HISTORICAL` to `grc_common.VALID_FIPS_STATUSES` and `rules/finding_schema.json` `1.1.0` alongside `scope.languages`, and deprecate/remove stale draft `security-reviews/finding_schema.json`. | Collapsing to `NOT_VALIDATED` loses NIST CMVP historical-transition traceability in POA&Ms. |
| **D4** | **Lock amended `LanguageProfile` interface before `A1`?** | **Yes**: file-level `scan_deploy_file`, explicit `scan_manifest_file`, pull `evaluate_signal` + thin `EvaluationAPI` into parity-gated `B3b`, drop `dependency_rules`, and omit a hollow `rules/profiles/python.json` in `B1` unless real declarative `H7` patterns move into it. | Avoids reshaping `base.py` between `v1.5.4` and `v1.6.0` and avoids throwaway core branches in `B5`. |
| **D5** | **Approve expanded Phase 0 parity contract?** | **Yes**: include `-f sarif`, `fips_provenance.json`, `write_deliverables()` / `sha256sum` format & self-consistency, CLI exit codes, lightweight `grc_reporter` POA&M/dedup check, expanded synthetic fixture, anchored normalizer, and `GRC_REQUIRE_KB_GOLDENS=1`. | Skipping these leaves 435 lines of Phase C3 deliverables/sealing code unguarded. |
| **D6** | **Lock `v1.6.x` roadmap & Quartet release metadata** | Pick `v1.6.x` codenames (Japan military installation for `GRC-xMINI` / `GRC-xTEST`; racing circuit for `GRC-xBOT`), insert `v1.6.0` into `hygiene/ROADMAP.md`, and re-slot unshipped `v1.5.x` portability/`./grc doctor` items. **Owner Decision (2026-11-21):** `GRC-xCLOUD` remains **pre-beta on its independent sub-`v1.0` (`v0.x`, currently `v0.2.2 — Himawari`) track** and does **not** take a `v1.6.0` bump; document that rule in `hygiene/RELEASING.md` while keeping the packaging/schema `1.1.0` compatibility check in `B6`. | Required before `A9` (`v1.5.4`) and `B6` (`v1.6.0`). |

---

## 1. Goal, Core Architecture & Adopted Review Amendments

### 1.1 Core Architectural Decision (Locked)
Organize static FIPS 140-3 assessment of **Java, Go, Node.js, and Python** release bundles around dedicated **language profiles** while preserving **one engine** (`FIPSDiscovery`) that emits **one normalized findings envelope, one provenance record, and one SHA-256-sealed package** per workspace.

* **Do NOT split `fips_discovery.py` into four engines.** Release bundles are polyglot (KestrelBridge `v2.0.0` combines Go `fips140=only`, Java BC-FIPS approved-only, and Python source-built `cryptography` on one UBI 9 base); platform evidence (GRUB `fips=1`, crypto-policies, `openssl.cnf`, base images, IaC/TLS, CMVP matching, component scoping, deliverables, and sealing) is full-stack Operational Environment (OE) evidence that must execute once; and a single engine protects `grc_reporter.py` ranking (`_NATIVE_ENGINE_RANK`), deduplication, empty-workspace handling, and `GRC-xBOT` routing.
* **Basic profiles preserved:** C/C++ (`native.py`), Rust (`rust.py`), and C#/.NET (`dotnet.py`) port cleanly into the same `scripts/fips_profiles/` structure so no existing scanner is orphaned; only Go, Java, Node.js, and Python gain new rule depth in `v1.6.0`.

### 1.2 Key Plan Amendments Adopted from the Panel Debate
Compared to the initial draft (`FIPS_LANGUAGE_PROFILES_IMPLEMENTATION_PLAN.md`), this plan incorporates eight structural corrections:

1. **Expanded Phase 0 parity net:** Covers all 7 deliverables (adding SARIF, provenance JSON, `write_deliverables()` file list, `sha256sum` format/self-consistency, and CLI exit codes), anchored normalizer rules, reporter POA&M/deduplication parity, an expanded synthetic fixture, and `GRC_REQUIRE_KB_GOLDENS=1`.
2. **File-level deploy hook & explicit manifest hook:** Replaces broken per-line `scan_deploy_line` with file-level `scan_deploy_file(ctx, file_kind, rel, logical_lines)` (preserving backslash-continued command joining and file-wide Python Dockerfile precedence) and adds `scan_manifest_file(ctx, fpath, rel, fname)` so `go.mod`, `package.json`, `requirements*.txt`, `pip.conf`, and `Cargo.toml` reach profiles cleanly without double-counting `surface_counts["manifests"]`.
3. **Pull signal evaluation forward to parity-gated `B3b` (and drop `dependency_rules`):** Eliminates the `B5` ↔ `C1` dependency inversion so `B5` writes new evaluators directly in their final profile home; replaces `dependency_rules` with a declarative conflicting-signals map (`CONFLICTING_MODE_FLAGS`) and a narrow `EvaluationAPI`.
4. **No hollow `python.json` in `B1`:** Start `B1` with the three declarative packs (`go.json`, `java.json`, `node.json`). Keep Python 100% AST unless real declarative `H7` linkage patterns move into a pack—never ship an empty pack in `engine.catalogs`.
5. **Airtight provenance in `v1.6.0` Phase `B2`:** Pull `K3` (`load_crypto_catalog(..., strict=True)` in `FIPSDiscovery`), fix the hardcoded `rel_label="rules/..."` custom-path provenance bug in `build_envelope()`, and lazy-load `DEFAULT_CRYPTO_CATALOG` (`crypto_lib_scan.py:410`) to eliminate import-time disk I/O.
6. **Mandatory `R2` and `HISTORICAL` status in `v1.6.0` Phase `B4`:** Keep `v1.5.4` strictly 100% zero-behavior-change (remove optional post-A9 `R2`); promote `R2` (refuse to write/seal on 0 assessable files without `--allow-empty`) to mandatory in `v1.6.0`; add `HISTORICAL` to `VALID_FIPS_STATUSES` and schema `1.1.0`.
7. **Three must-fix false-`PASS` corrections in `B5` + Go CMVP `#5247` linkage:** Downgrade Go `fips140=on`, Node `--enable-fips`, and uncoupled Java `BCFIPS` to `NEEDS_REVIEW`; fail co-registered standard `BC`; link Go `fips140=only` (`GOFIPS140=v1.0.0` / `certified`) to Active NIST FIPS 140-3 Certificate **`#5247`** (added to `rules/cmvp_catalog.json` `v1.1.0`), with a version/OE alignment note for `GOFIPS140=latest` or unpinned builds.
8. **Full `RELEASING.md` §3, Triad `v1.6.0` sync & pre-beta `GRC-xCLOUD` check:** Include repo-wide version sweep, `PATCH_LOG_MINOR.md` routing, two-step post-tag commit, `ARCHITECTURE.md` Engine #8 reconciliation (`R7`), mandatory `R1`/`R3`/`R4`/`R6` fixes + regression tests in `GRC-xBOT v1.6.0`, and a `GRC-xCLOUD` packaging/schema `1.1.0` compatibility gate (keeping `GRC-xCLOUD` on its pre-beta sub-`v1.0` `v0.x` track). Keep `K4` (`grc_dependencies.py`) optional post-`v1.6.1`.

---

## 2. Non-Negotiable Constraints

1. **Python 3.9+ Standard Library only.** Zero third-party dependencies. JSON (not YAML) for all rule packs and schemas.
2. **Deterministic verdicts.** Same workspace + same catalogs + same engine version → byte-identical normalized outputs across all formats and deterministic finding ordering.
3. **Finding ID, POA&M ID & Cross-Engine Deduplication Stability.**
   * Envelope `finding_id` comes from `grc_common.make_finding_id(prefix, rule_id, path, line_start, subject_name)`.
   * `grc_reporter.py` derives POA&M IDs via `_make_finding_id(tool, rule_id, location)` (line ~453, later formatted as `POAM-XXX-<fp>` at line ~1869) and deduplicates cross-engine findings via `_deduplicate_findings()` (lines 1237–1266) on the tuple `(clean_file_only, line_number, norm_aoc, norm_skind, lower(subject.name))`.
   * **Contract:** In `v1.5.4` and `v1.6.1`, do NOT change `rule_id`, `aoc.id`, `subject.kind`, `subject.name`, path normalization, or `line_start`. Any `v1.6.0` change that alters any of those six fields on an existing finding must be documented in the commit message and `RELEASE_NOTES.md`.
4. **Never `PASS` on missing or non-strict evidence.** Profiles add evidence; they never relax `CANNOT_DETERMINE_STATICALLY` or `NEEDS_REVIEW`. Configuration modes that allow non-approved algorithms or runtime downgrade (`fips140=on`, `--enable-fips`, uncoupled `BCFIPS`) must never emit `PASS`.
5. **Platform evidence stays in core.** GRUB, crypto-policies, `openssl.cnf`, `java.security` parsing, base-image detection, IaC/HCL/nginx/shell TLS checks, CMVP matching, component scoping (`_scoped_signals_for_manifest`), envelope validation, provenance, deliverables, and sealing do not move into profiles.
6. **Backward-compatible public API re-exports from `fips_discovery.py`:** Preserve importability of `FIPSAssessmentEngine`, `WorkspaceCryptoScanner`, `CryptoAssetRecord`, `load_cmvp_catalog`, `check_cmvp_staleness`, `_next_available_evidence_dir`, `_strip_c_style_comments`, `_redact_snippet`, `_SECURITY_VAR_RE`, `_NONSEC_HINT_RE`, and engine methods (`run`, `write_deliverables`, `build_assessment_markdown`, and all other `build_*` methods as delegates) used by `testing/test_fips_phases_2_5.py` and `testing/test_code_review_regressions.py`.
7. **Standing KestrelBridge verification scope:** No AOC bundles; Use Cases 1–2 verify `kestrelbridge-v1.0.0`, `-v1.5.0`, and `-v2.0.0.bundle`; Use Cases 3–4 verify `kestrelbridge-fips.bundle` at each tag; always run on a scratch copy. KestrelBridge `v2.0.0` must retain **`COMPLIANT (Clean Out-of-Band Audit)`**.

---

## 3. Target Architecture & Profile Interface

### 3.1 Repository Layout

```text
scripts/
  fips_discovery.py          # Final state (after Phase C): CLI + FIPSAssessmentEngine orchestration + core evaluation + re-exports
  fips_catalogs.py           # Phase C2 (v1.6.1): policy/CMVP/profile-pack loaders, staleness, authenticity, match_cmvp_mapping
  fips_deliverables.py       # Phase C3 (v1.6.1): CBOM, SARIF, CMVP table, Markdown, provenance, terminal preview, write_deliverables + sha256sum
  fips_workspace.py          # Phase C4 (v1.6.1): WorkspaceCryptoScanner (walk, dispatch, counts) + platform scanners
  crypto_lib_scan.py         # CryptoScan engine; remains shared manifest/dependency parser layer (K1–K3; K4 optional post-v1.6.1)
  grc_common.py              # Shared utilities + ECOSYSTEM_ALIASES (K1) + VALID_FIPS_STATUSES (+HISTORICAL) + schema 1.1.0 & pack validators
  fips_profiles/
    __init__.py              # PROFILES registry, profile_for_file(fname), SIGNAL_OWNER registry, deploy/manifest dispatch helpers
    base.py                  # LanguageProfile, ScanContext, EvaluationAPI, SignalKind constants, CryptoAssetRecord, shared lexical helpers, declarative pattern runner (B1)
    python.py                # _PythonCryptoVisitor (AST), Dockerfile/manifest H7 hooks, Python signal evaluation
    go.py                    # Go lexical + //go:debug + go.mod/deploy hooks + Go signal evaluation
    java.py                  # Java/Kotlin lexical + Java provider/approved-only evaluation (java.security parsing stays in core)
    node.py                  # JS/TS lexical + package.json/Dockerfile/OPENSSL_CONF hooks + Node signal evaluation
    native.py                # C/C++ basic profile
    rust.py                  # Rust basic profile + Cargo.toml fips feature manifest hook + Rust signal evaluation
    dotnet.py                # C# basic profile + .NET signal evaluation
rules/
  finding_schema.json        # Authoritative schema -> bumped to 1.1.0 in B4 (+scope.languages, +HISTORICAL)
  profiles/                  # Added in v1.6.0 (Phase B1), NOT in v1.5.4
    go.json                  # Declarative table-shaped Go patterns
    java.json                # Declarative table-shaped Java patterns
    node.json                # Declarative table-shaped Node/JS patterns
    # python.json ONLY created if real declarative H7 linkage patterns are placed in it; never ship an empty pack
```

### 3.2 Amended Profile Interface (Designed Once in A1)

Design `LanguageProfile` up front in `scripts/fips_profiles/base.py` so `v1.5.4` introduces the clean shape without needing a breaking rewrite in `v1.6.0`:

```python
# scripts/fips_profiles/base.py (conceptual interface; stdlib only)
class ScanContext:
    """Bounded read/write surface passed from WorkspaceCryptoScanner to profiles."""
    workspace_root: Path
    assets: List[CryptoAssetRecord]           # append-only
    config_signals: List[Dict[str, Any]]      # append-only, exact existing dict shape
    def read_text(self, fpath: Path) -> Optional[str]: ...  # enforces 4 MB cap + utf-8 ignore

class EvaluationAPI:
    """Razor-thin engine bridge introduced in B3b; profiles never hold an engine reference."""
    policy: Mapping[str, Any]                 # read-only view (MappingProxyType)
    cmvp_catalog: Mapping[str, Any]           # read-only view
    def record_mode_flag(self, flag: str, tag: str, path: str = "") -> None: ...
    def add_finding(self, **kwargs: Any) -> None: ...
    def has_mode_flag(self, flag: str, path: str = "") -> bool: ...  # for coupled checks (e.g., Java approved-only)

class LanguageProfile:
    name: str                                 # "python" | "go" | "java" | "node" | "native" | "rust" | "dotnet"
    extensions: Tuple[str, ...]               # matched against fname.lower()
    ecosystem: str                            # pypi | go | maven | npm | system | cargo | nuget
    surface: str                              # "python" for Python; "polyglot_source" for all others (schema invariant)
    signal_kinds: FrozenSet[str] = frozenset()  # owned config_signal kind constants (populated in B3b)
    manifest_names: Tuple[str, ...] = ()      # optional manifest basenames/globs (populated in B3/B5)

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None: ...

    # B3: file-level deploy hook (receives backslash-joined logical lines for Dockerfiles or stripped lines for YAML)
    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,                       # "dockerfile" | "yaml"
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        return None

    # B3/B5: explicit manifest inspection hook (invoked on manifests WITHOUT incrementing surface_counts["manifests"] again)
    def scan_manifest_file(
        self,
        ctx: ScanContext,
        fpath: Path,
        rel: str,
        fname: str,
    ) -> None:
        return None

    # B3b: per-language signal evaluation hook
    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        raise NotImplementedError
```

* **Import pattern:** Match `fips_discovery.py`'s existing `try/except ImportError` + `sys.path.insert` pattern (lines 37–80) so both `python3 scripts/fips_discovery.py` and `import fips_discovery` from `testing/` work identically.
* **No `dependency_rules` hook:** Instead of a multi-argument mutating hook into `_evaluate_dependencies_and_cmvp`, replace the `explicitly_disabled` check (lines 2723–2729) with a declarative mapping:
  ```python
  CONFLICTING_MODE_FLAGS: Dict[str, str] = {
      "openssl_fips_enabled": "openssl_fips_disabled",
      "java_fips_enabled": "java_fips_disabled",
  }
  ```
  and keep the 8-line `cryptography-pyca` linkage guard (lines 2712–2720) either in core or as a narrow pure helper reading `scoped_flags` / `scoped_evid_by_flag`.

### 3.3 Exact `_dispatch_file` Parity Rules (Correction to Draft §3.4)
Verified against `scripts/fips_discovery.py:957-1058`:
* `is_manifest` is computed first using `DependencyExtractor.resolve_parser(fname)` (formerly `_resolve_parser`) plus `libcrypto.*`, `libssl.*`, and `openssl`. If true, `surface_counts["manifests"] += 1`.
* **Early-return config scanners** (lines 970–1011):
  1. `grub` → `_scan_grub` (`return`)
  2. `etc/crypto-policies/config` → `_scan_crypto_policy` (`return`)
  3. `*.cnf` / `*openssl*.conf` → `_scan_openssl_cnf` (`return`)
  4. `java.security` / `*.security` → `_scan_java_security` (`return`)
  5. `Dockerfile*` / `Containerfile` → `_scan_dockerfile` (`return`)
  6. `*.pkr.hcl` / `*.tf` → `_scan_iac_hcl` (`return`)
  7. `nginx.conf` / `*nginx*/*.conf` → `_scan_nginx_conf` (**`return`s early at line 1011** — draft §3.4 erroneously stated nginx fell through!)
* **Fall-through config scanners:** ONLY `app.config` / `web.config` / `*.config` (lines 1001–1005) and `*.yaml` / `*.yml` (lines 1012–1016) fall through with `counted_deploy = True`.
* **Source registry lookup:** Replaces **only** the `if/elif` chain at lines 1019–1053 in exact first-match order (`.py`, `.go`, `.java/.kt`, JS/TS, C/C++, `.rs`, `.cs`), preserving `.sh` as the trailing `elif` (lines 1054–1057) and preserving `not is_manifest` / `not counted_deploy` guards.
* **Manifest profile hook (`B3`/`B5`):** When `is_manifest` is true (or for `pip.conf` under `os_config`/`deploy_iac`), dispatch `profile.scan_manifest_file(ctx, fpath, rel, fname)` after the `is_manifest` count without re-incrementing `surface_counts["manifests"]`.

### 3.4 Complete Migration Map (`v1.5.3` → `v1.6.1`)

| Code (`v1.5.3` lines) | Est. Lines | Destination | Phase / Release |
|---|---|---|---|
| `CryptoAssetRecord`, `_strip_c_style_comments`, `_redact_snippet`, `_SECURITY_VAR_RE`, `_NONSEC_HINT_RE` | ~100 | `scripts/fips_profiles/base.py` (re-exported in `fips_discovery.py`) | **A1 (`v1.5.4`)** |
| `_scan_go` (1087–1150), `_scan_java` (1155–1220), `_scan_js_ts` (1225–1284) | 190 | `scripts/fips_profiles/{go,java,node}.py` | **A3–A5 (`v1.5.4`)** |
| `_scan_c_cpp` (1289–1320), `_scan_rust` (1325–1348), `_scan_csharp` (1352–1382) | 86 | `scripts/fips_profiles/{native,rust,dotnet}.py` | **A6 (`v1.5.4`)** |
| `_PythonCryptoVisitor` (300–919), `_scan_python` (1070–1083) | 633 | `scripts/fips_profiles/python.py` | **A7 (`v1.5.4`)** |
| Table-shaped regex detectors in Go, Java, Node | — | `rules/profiles/{go,java,node}.json` + runner in `base.py` | **B1 (`v1.6.0`)** |
| Language lines in `_scan_dockerfile` (1581–1612) & `_scan_yaml_config` (1695–1696) + Cargo `fips` feature loop (1741–1766) | ~55 | `scan_deploy_file` / `scan_manifest_file` hooks on profiles | **B3 (`v1.6.0`)** |
| Language branches of `_evaluate_config_signals` (java 1954–1990, python 1991–2009 + 2126–2127, go 2010–2043, node 2044–2076, rust 2077–2092, dotnet 2093–2125) | ~174 | Profile `evaluate_signal(api, sig)` hooks via `EvaluationAPI` | **B3b (`v1.6.0`)** |
| `load_algorithm_policy`, `load_cmvp_catalog`, `check_cmvp_staleness`, `verify_catalog_authenticity` (179–253), `_match_cmvp_mapping` (2851) + `B1` pack loader | ~130 | `scripts/fips_catalogs.py` | **C2 (`v1.6.1`)** |
| `build_cbom_cyclonedx`, `build_sarif`, `build_cmvp_mapping_markdown`, `build_assessment_markdown`, `build_provenance`, `build_terminal_preview`, `write_deliverables` (3035–3475) | ~460 | `scripts/fips_deliverables.py` | **C3 (`v1.6.1`)** |
| `WorkspaceCryptoScanner` core (`__init__`, `scan`, `_dispatch_file`, `_read_text`) + platform scanners (`_scan_grub` … `_scan_yaml_config`) | ~450 | `scripts/fips_workspace.py` | **C4 (`v1.6.1`)** |
| `FIPSAssessmentEngine.run`, core signal branches (kernel, crypto-policy, OpenSSL, base image), `_evaluate_assets`, `_evaluate_dependencies_and_cmvp` (with `CONFLICTING_MODE_FLAGS`), `_scoped_signals_for_manifest`, `_add_finding`, `_target_metadata`, `_default_evidence_slug`, `_limitations_list`, `files_inspected_summary`, `build_envelope`, CLI `build_parser`/`_compute_exit_code`/`_next_available_evidence_dir`/`main` | ~1,450 | **Stays in `scripts/fips_discovery.py`** | — |

**Acyclic Import Graph (Enforced in Phase C):**
`fips_discovery` → `{fips_workspace, fips_catalogs, fips_deliverables, fips_profiles, grc_common}`  
`fips_workspace` → `{fips_profiles, crypto_lib_scan, grc_common}`  
`fips_profiles` → `{fips_profiles.base, grc_common}`  
`fips_catalogs` → `{grc_common, crypto_lib_scan}` *(no disk I/O at import time after lazy-load fix)*  
Nothing imports `fips_discovery` except `testing/` and CLI invocations.

---

## 4. Three-Release Strategy & Companion Synchronization

| Release | Semver Type (`RELEASING.md` §1) | Scope | Output Diff | Companion Sync |
|---|---|---|---|---|
| **`v1.5.4`** | Patch (`Iwakuni`) | Phase 0 + Phase A (`A1`–`A9`) | **Zero diff** vs `v1.5.3` (except `engine.version`). *(Exception: only if D1 = live audits on `v1.5.4`, land `K3` pre-A9 — still zero diff on valid catalogs.)* | Decoupled patch — `GRC-xTEST`, `GRC-xBOT`, `GRC-xCLOUD` stay on `v1.5.x` / `v0.2.x`. |
| **`v1.6.0`** | Minor (*Owner codename*) | Phase B (`B1`, `B2`+`K3`, `B3`, `B3b`, `B4`+`K2`+`R2`, `B5`, `B6`) | Intentional diffs from `B2` (`engine.catalogs`), `B4` (schema `1.1.0`, `HISTORICAL`, `scope.languages`, per-language report, `R2`), and `B5` (new checks + 3 false-`PASS` fixes), each documented finding-by-finding. | **Triad Minor Sync + Pre-Beta `GRC-xCLOUD`:** `GRC-xMINI v1.6.0`, `GRC-xTEST v1.6.0`, `GRC-xBOT v1.6.0` (with mandatory `R1`/`R3`/`R4`/`R6`). `GRC-xCLOUD` stays **pre-beta sub-`v1.0` (`v0.x`)** — verify packaging/schema `1.1.0` compatibility and bump only within `v0.x` if engine-core sync changes it. |
| **`v1.6.1`** | Patch (*Same `v1.6` codename*) | Phase C (`C0`, `C2`, `C3`, `C4`, `C5`) | **Zero diff** vs `v1.6.0` goldens (except `engine.version`). | Decoupled patch — no companion sync required. |

---

## 5. Phase 0 — Expanded Parity & Golden Baseline Contract (Before Any Code Change)

### P0.1 Golden Capture & Comparison Harness (`testing/fips_parity.py`)
Pure Python 3 stdlib CLI supporting `capture` and `compare` subcommands. For each target workspace, execute and capture **all** of the following:

1. `./grc fips -w <ws> -f json` (`fips_findings.json` envelope)
2. `./grc fips -w <ws> -f cbom` (`cbom.cdx.json`)
3. `./grc fips -w <ws> -f sarif` (`fips_findings.sarif`) *(added per panel consensus)*
4. `./grc fips -w <ws> -f cmvp` (`cmvp_mapping.md`)
5. `./grc fips -w <ws> -f markdown` (`fips_assessment.md`)
6. `./grc fips -w <ws> --dry-run` (terminal preview)
7. `./grc fips -w <ws> -e <tmp_evidence_dir>` (full `write_deliverables()` run in a temp dir):
   - Capture normalized `fips_provenance.json`
   - Record exact sorted deliverable filename list (`7` files)
   - Verify `sha256sum` format (`^[a-f0-9]{64}  <filename>$` for every non-manifest deliverable) and **self-consistency** (re-hash each generated file in `<tmp_evidence_dir>` and assert exact match)
   - Record CLI exit code (also test `--fail-on FAIL` and `--fail-on NEEDS_REVIEW` exit codes)
8. `./grc crypto -w <ws> -f json` (protects `crypto_lib_scan.py` across `K1`/`K2`/`K3`)

**Strict Normalizer Rules (No Over-Broad Stripping):**
* **Envelope JSON:** drop `generated_at`, `engine.version`, and any key named `workspace_path` at any depth. **Do NOT sort `findings`** — ordering drift must fail parity.
* **CBOM JSON:** drop `serialNumber` (`uuid4`), `metadata.timestamp`, and `metadata.tools[*].version`. Verify the temp workspace basename never leaks into `metadata.component.name` (when provenance exists) or unexpected fields.
* **SARIF JSON:** drop `runs[*].tool.driver.version` and any `properties.generated_at` / timestamp fields; keep `results` order untouched.
* **Provenance JSON:** drop `generated_at` and `engine_version`; normalize absolute paths to `<WS>` or `<REPO>`.
* **Markdown / CMVP / Terminal text:** normalize **only anchored header patterns** (e.g., `^> \*\*Generated\*\*:` / `^> \*\*Engine\*\*:` / `FIPSDiscovery v\d+\.\d+\.\d+`), never blanket-drop any line containing a date or version substring (so catalog `last_updated` dates and dependency version table rows remain protected!). Assert **identical normalized line counts** alongside line-by-line diffs; replace absolute workspace/evidence paths with `<WS>` / `<EV>`.
* **CryptoScan JSON:** drop generation timestamp and engine version; replace absolute workspace paths with `<WS>`.

### P0.2 Golden Corpus & Expanded Synthetic Polyglot Fixture
1. **KestrelBridge corpus** (6 targets captured from `v1.5.3` on scratch copies into `testing/golden/fips/`):
   ```bash
   cd ~/Desktop/GRC-xMINI
   for tag in v1.0.0 v1.5.0 v2.0.0; do
     ./grc bundle restore ../GRC-xTEST/bundles/kestrelbridge-fips.bundle -w ./ephemeral_kb -r "$tag" -f --read-only
     python3 testing/fips_parity.py capture -w ./ephemeral_kb -o "testing/golden/fips/kestrelbridge-fips@$tag"
   done
   for v in v1.0.0 v1.5.0 v2.0.0; do
     ./grc bundle restore "../GRC-xTEST/bundles/kestrelbridge-$v.bundle" -w ./ephemeral_kb -f --read-only
     python3 testing/fips_parity.py capture -w ./ephemeral_kb -o "testing/golden/fips/kestrelbridge-$v"
   done
   ./grc bundle clean -w ./ephemeral_kb
   ```
   Expected baseline counts recorded in `testing/golden/fips/README.md`:
   * `v1.0.0`: `31 FAIL / 0 NEEDS_REVIEW / 0 CANNOT_DETERMINE_STATICALLY / 1 PASS`
   * `v1.5.0`: `6 FAIL / 2 NEEDS_REVIEW / 1 CANNOT_DETERMINE_STATICALLY / 17 PASS`
   * `v2.0.0`: `0 FAIL / 0 NEEDS_REVIEW / 0 CANNOT_DETERMINE_STATICALLY / 31 PASS` (`COMPLIANT (Clean Out-of-Band Audit)`)

2. **Expanded synthetic polyglot fixture** (built deterministically in `scripts/grc_fixtures.py` and captured into `testing/golden/fips/synthetic-polyglot/`): must exercise **every** branch and edge case of `_dispatch_file`:
   * All 7 source languages: `.py` (valid crypto + `usedforsecurity=False`), a separate broken `.py` triggering `SyntaxError` (must skip cleanly), `.go` (with `//go:debug fips140=only` before comment stripping + `/* crypto/md5 */` commented-out weak crypto that must NOT fire), `.java`, `.kt`, `.js`, `.ts`, `.c`, `.rs`, `.cs`.
   * Every config/deploy surface: `.sh`, `Dockerfile` (multi-line backslash-continued `RUN` command + UBI 9 base + Python linkage), `Containerfile`, `.tf` and `.pkr.hcl`, `.yaml` (K8s TLS + `GODEBUG`), `nginx.conf` (verify early return), `web.config` (verify fall-through), `java.security`, `etc/default/grub`, `etc/crypto-policies/config`, `openssl.cnf`.
   * Manifests & edge cases: `requirements.txt`, `go.mod`, `pom.xml`, `package.json`, `Cargo.toml` (with `aws-lc-rs` `fips` feature), a `libcrypto.so.3` shared-library file (tests `is_manifest` overlap counting), a symlink, and a >4 MB dummy file (tests `_read_text` 4 MB cap).

### P0.3 Wire Parity & Reporter Deduplication into `./grc test all`
Add `testing/test_fips_profile_parity.py`:
* Runs the synthetic polyglot fixture through `FIPSAssessmentEngine` + `write_deliverables()` + `CryptoScan` and compares against its committed golden.
* Runs KestrelBridge goldens when `../GRC-xTEST/bundles/` is present. **Strict release gate:** if `GRC_REQUIRE_KB_GOLDENS=1` is set in the environment and `../GRC-xTEST/bundles/` is absent, **fail loudly**; otherwise skip with a prominent printed skip count so local runs never silently appear 100% covered.
* **Lightweight reporter POA&M/dedup parity test:** feeds the synthetic fixture's `fips_findings.json` and `crypto_findings.json` into `grc_reporter.py`, asserting exact deduplicated finding count, `POAM-XXX-<fp>` IDs, `aoc_id`, `subject.kind`, `subject.name`, and `also_reported_by` stability.

**Phase 0 Acceptance:** Goldens committed; `GRC_REQUIRE_KB_GOLDENS=1 ./grc test all` passes; `python3 testing/fips_parity.py compare` reports zero differences against itself.

---

## 6. Phase A — Zero-Diff Profile Restructure (`v1.5.4 — Iwakuni`)

**Hard Rule:** `v1.5.4` is **100% zero-behavior-change** (`R2` is removed from `v1.5.4` and moved to `v1.6.0`; `K3` stays in `v1.6.0` Phase `B2` unless Owner Decision `D1` explicitly requires live audits on `v1.5.4`, in which case `K3` lands as a dedicated commit *before* `A9`). Each step is one commit and must pass the **parity gate** (`GRC_REQUIRE_KB_GOLDENS=1 ./grc test all` + zero diffs in `fips_parity.py compare`) before advancing.

| Step | Work | Acceptance |
|---|---|---|
| **A1** | Create `scripts/fips_profiles/__init__.py` and `scripts/fips_profiles/base.py`. Move `CryptoAssetRecord`, `_strip_c_style_comments`, `_redact_snippet`, `_SECURITY_VAR_RE`, and `_NONSEC_HINT_RE` into `base.py`; re-export from `fips_discovery.py`. Define `ScanContext`, `LanguageProfile` (including stubbed `scan_deploy_file`, `scan_manifest_file`, and `signal_kinds`), and `SignalKind` constants. | Parity gate (zero diffs) |
| **A2** | Populate `PROFILES` registry and `profile_for_file(fname)` in `scripts/fips_profiles/__init__.py`. Replace **only** the source `if/elif` chain in `_dispatch_file` (lines ~1019–1053) with registry lookup via thin adapter profiles calling existing `WorkspaceCryptoScanner._scan_*` methods. Preserve exact first-match order, `.sh` trailing `elif`, `nginx.conf` early return, `.config`/`.yaml` fall-through, `surface_counts`, `ecosystems_seen`, `is_manifest`, and `counted_deploy`. | Parity gate; synthetic fixture hits all 7 profiles |
| **A3** | Move Go scanner (`_scan_go`) → `scripts/fips_profiles/go.py` (`GoProfile.scan_file`). Remove `_scan_go` from `WorkspaceCryptoScanner`. | Parity gate |
| **A4** | Move Java/Kotlin source scanner (`_scan_java`) → `scripts/fips_profiles/java.py` (`JavaProfile.scan_file`). Keep `_scan_java_security` in core. | Parity gate |
| **A5** | Move JS/TS scanner (`_scan_js_ts`) → `scripts/fips_profiles/node.py` (`NodeProfile.scan_file`). | Parity gate |
| **A6** | Move C/C++ (`_scan_c_cpp`), Rust (`_scan_rust`), and C# (`_scan_csharp`) → `native.py`, `rust.py`, `dotnet.py`. | Parity gate |
| **A7** | Move Python last: `_PythonCryptoVisitor` and `_scan_python` → `scripts/fips_profiles/python.py` (`PythonProfile.scan_file`). Preserve `SyntaxError` skip behavior. | Parity gate |
| **A8** | Add `testing/test_fips_profiles.py`: one test class per profile with at least one should-match and one should-not-match test per detector family (hashes, ciphers, key sizes, TLS, PRNG, approved-mode signals), plus a registry invariant test asserting every extension maps to exactly one profile and `surface` matches schema keys. | New unit tests pass + parity gate |
| **A9** | **Release `v1.5.4 — Iwakuni` (`RELEASING.md` §3 full procedure):**<br>• Bump `ENGINE_VERSION = "1.5.4"` in `fips_discovery.py` and run full repo-wide version sweep (`grep -rn "v1\.5\.3"` across `./grc`, `README.md`, `COMMANDS.md`, `INSTALL.md`, `docs/fips_discovery-guide.md`, `docs/transform_scans-guide.md`, `scripts/transform_scans.py`).<br>• Update `docs/fips_discovery-guide.md` §1.1 for `fips_profiles/`.<br>• Reconcile `amplifying-info/ARCHITECTURE.md` §2.5 to document `fips_discovery.py` (Engine #8) and consistent engine counts (`R7`) without labeling profiles as engines.<br>• Update `hygiene/ROADMAP.md`: fix stale `R8` mention, insert the `v1.6.0` slot (using Owner Decision `D6` codename), and re-slot unshipped `v1.5.x` portability/`./grc doctor` items.<br>• Update `hygiene/PATCH_LOG_BUG.md`, `hygiene/PATCH_LOG.md`, and `hygiene/RELEASE_NOTES.md` (`_TBD after tagging_`), commit, tag `v1.5.4`, then land post-tag commit `docs(release): record v1.5.4 commit`. | Full `RELEASING.md` §3 checklist green; parity gate green; KestrelBridge `v2.0.0` `COMPLIANT (Clean Out-of-Band Audit)` |

---

## 7. Phase B — Profile Capabilities, Provenance Hardening & Flagship Checks (`v1.6.0`)

**Sequencing Principle:** `B1`, `B3`, and `B3b` are **strictly zero-diff parity commits** (only `B2` adds `engine.catalogs` entries). No finding behavior changes until `B4` and `B5`. From `B4` onward, every golden update is deliberate, isolated to one commit per change, and explained finding-by-finding in the commit message and `RELEASE_NOTES.md`.

### B1. Declarative JSON Rule Packs + `K1` Public API + Lazy Catalog Load (Zero-Diff Parity)
* **Create declarative packs for regex-driven flagship profiles only:** `rules/profiles/go.json`, `rules/profiles/java.json`, and `rules/profiles/node.json`. Each includes `catalog_metadata` (`title`, `version`, `last_updated`, `language`) and strictly declarative `asset_patterns` (no conditional mini-DSL).
  * **Do NOT create a hollow `rules/profiles/python.json`.** Python's AST visitor stays 100% in `python.py`. Create `python.json` only if declarative `H7` linkage patterns move into it during `B3`/`B5`.
* **Keep non-table conditional logic in Python:** e.g., Go `//go:debug` before comment stripping, Go `math/rand` file-wide `crypto/rand` guard, Java `Cipher.getInstance` slash-splitting/ECB default normalization, and Python's AST visitor.
* **Generic pattern runner (`scripts/fips_profiles/base.py`):** Precompile all regexes at pack load; reject invalid regexes, unknown fields, or unknown ecosystem/manifest names **fail-fast** (`exit 1`, clear stderr message).
* **Hand-written pack schema validator (`scripts/grc_common.py`):** Matches `validate_finding_envelope` style.
* **`K1` Public `crypto_lib_scan.py` API + Import-Time I/O Fix:**
  * Add public `DependencyExtractor.resolve_parser(fname)` (keep `_resolve_parser` alias).
  * Move `_ECOSYSTEM_ALIASES` to `grc_common.ECOSYSTEM_ALIASES` (keep `CryptoScanner._ECOSYSTEM_ALIASES` alias).
  * **Lazy-load `DEFAULT_CRYPTO_CATALOG`** (`crypto_lib_scan.py:410` — replace eager `DEFAULT_CRYPTO_CATALOG = load_crypto_catalog()` at import time with a `get_default_crypto_catalog()` lazy accessor / compatibility wrapper) so importing `crypto_lib_scan` performs zero disk I/O.
  * Switch `fips_discovery.py` and `fips_profiles/` to the public names; packs reference ecosystems/manifests by canonical name validated against `grc_common.ECOSYSTEM_ALIASES` and `DependencyExtractor.PARSERS`.
* **Tests:** Should-match and should-not-match unit tests for every pattern in `testing/test_fips_profiles.py`, plus fail-fast tests for malformed JSON, invalid regex, unknown keys, and unknown ecosystem names.
* **Acceptance:** Zero diffs on FIPS and CryptoScan goldens.

### B2. Airtight Provenance Milestone — Profile Packs, `--profiles-dir`, `K3`, & Path-Label Fix
Bundle all catalog-provenance integrity changes in one clean milestone so every catalog sealed in `engine.catalogs` and `fips_provenance.json` is guaranteed to be the exact file loaded and evaluated:
* **Profile packs in provenance:** Append one `get_catalog_descriptor(...)` entry per loaded profile pack (`rules/profiles/{go,java,node}.json`) to `engine.catalogs` in `build_envelope()` (and automatically into `fips_provenance.json` via `build_provenance()`).
* **Add `--profiles-dir <path>` CLI flag** (default `rules/profiles/`) alongside `--policy`, `--cmvp-catalog`, and `--crypto-catalog`.
* **`K3` Strict catalog loading (`scripts/crypto_lib_scan.py` + `scripts/fips_discovery.py`):**
  * Add `strict: bool = False` to `load_crypto_catalog(catalog_path=None, strict=False)`.
  * `FIPSDiscovery` calls `load_crypto_catalog(self.crypto_catalog_path, strict=True)`: if the file is missing, unreadable, invalid JSON, or missing valid `"rules"`, print a clear `[FATAL]` error to stderr and **exit 1 without writing any deliverables**.
  * Standalone `CryptoScan` (`./grc crypto`) retains embedded fallback when `strict=False`, but explicitly marks fallback usage in its warnings/metadata so provenance is never misleading.
* **Fix hardcoded `rel_label` custom-path provenance bug (`fips_discovery.py:3014-3016`):** Stop passing hardcoded `rel_label="rules/..."` when a caller overrides `--policy`, `--cmvp-catalog`, `--crypto-catalog`, or `--profiles-dir`. Let `get_catalog_descriptor(path)` compute repo-relative paths for in-repo files and real paths for external custom files.
* **Tests:** Strict-loading failure tests (missing file, corrupt JSON, wrong shape → exit 1, 0 files written); custom `--policy`/`--crypto-catalog`/`--profiles-dir` provenance path accuracy test.
* **Acceptance:** Goldens differ **only** by the added `engine.catalogs` entries for loaded profile packs; `./grc report` ingests the envelope cleanly.

### B3. File-Level Deploy Hooks & Explicit Manifest Hooks (Zero-Diff Parity)
* **File-level deploy hook (`scan_deploy_file`):**
  * `_scan_dockerfile` keeps backslash-continuation logical-line parsing and `dockerfile_base_image` extraction in core, then calls `profile.scan_deploy_file(ctx, "dockerfile", rel, logical_cmds)` for each registered profile.
  * `_scan_yaml_config` keeps K8s TLS `minVersion`/`tlsMinimumProtocolVersion` checks in core, then calls `profile.scan_deploy_file(ctx, "yaml", rel, stripped_lines)`.
  * Move language deploy signals into owning profiles:
    * `GoProfile`: `GODEBUG`/`GOFIPS140` + `GOEXPERIMENT=boringcrypto`.
    * `NodeProfile`: `--enable-fips` / `--force-fips`.
    * `PythonProfile`: full-file `has_sys_openssl_py` vs `has_pypi_wheel_py` precedence (`H7` linkage — cleanly stateless using local variables inside `scan_deploy_file`, zero cross-file leakage!).
* **Explicit manifest hook (`scan_manifest_file`):**
  * In `_dispatch_file`, when `is_manifest` is true (or `flc == "pip.conf"`), invoke matching profile `scan_manifest_file(ctx, fpath, rel, fname)` **without** re-incrementing `surface_counts["manifests"]`.
  * Move Cargo `fips` feature extraction out of `FIPSAssessmentEngine.run()` (lines 1741–1766) into `RustProfile.scan_manifest_file` (matching exact signal `path`, `line`, `snippet`, `evidence_tag`, and order), or verify zero-diff parity against the `synthetic-polyglot` golden.
* **Acceptance:** Zero diffs against `B2` goldens.

### B3b. Per-Language Signal Evaluation in Profiles (Zero-Diff Parity — Pulled Forward from C1)
Moving signal evaluation into profiles *before* `B5` prevents writing throwaway language branches in core only to rip them out in `v1.6.1`:
* Implement razor-thin `EvaluationAPI` in `scripts/fips_profiles/base.py` wrapping `_record_mode_flag`, `_add_finding`, read-only `policy` / `cmvp_catalog`, and `has_mode_flag` (profiles never hold a reference to `FIPSAssessmentEngine`).
* Populate `signal_kinds: FrozenSet[str]` and `evaluate_signal(api, sig)` on `JavaProfile`, `PythonProfile`, `GoProfile`, `NodeProfile`, `RustProfile`, and `DotNetProfile` using exact code moved from `_evaluate_config_signals` (lines 1954–2127). Keep kernel, crypto-policy, OpenSSL, and base-image branches in core.
* Maintain the single pass over `config_signals` in exact order: core kind → core branch; profile kind → owner profile's `evaluate_signal(api, sig)`; unknown kind → **raise `ValueError`** (never silently drop a signal).
* Replace the hard-coded `explicitly_disabled` conflict checks in `_evaluate_dependencies_and_cmvp` (lines 2723–2729) with declarative `CONFLICTING_MODE_FLAGS`. *(No `dependency_rules` hook.)*
* **Centralized Signal Registry Test (`testing/test_fips_profiles.py`):** Define all valid signal kinds as `SignalKind` constants in `base.py` and add a static AST/registry test verifying that every signal `"kind"` emitted across `fips_discovery.py` and `fips_profiles/*.py` has **exactly one owner** (either `CORE_SIGNAL_KINDS` or one profile's `signal_kinds`).
* **Acceptance:** Zero diffs against `B3` goldens; language branches removed from `_evaluate_config_signals`; signal-ownership test green.

### B4. Schema `1.1.0`, `HISTORICAL` Status (`K2`/`R5`), Mandatory `R2`, & Per-Language Reporting
1. **Schema bump to `1.1.0` (`rules/finding_schema.json` + `scripts/grc_common.py`):**
   * Bump `$id` and description in `rules/finding_schema.json` to `1.1.0` (and update `engine.build_envelope()` to emit `"schema_version": "1.1.0"`).
   * Deprecate or remove the stale draft copy `security-reviews/finding_schema.json` (turn any doc links to plain text per `RELEASING.md` §4).
   * Add **`HISTORICAL`** to `grc_common.VALID_FIPS_STATUSES` (line 356) and `rules/finding_schema.json` (`$defs.fips_extension.properties.fips_status.enum`).
   * Add optional `scope.languages` array to `rules/finding_schema.json` (preserving `additionalProperties: false` on `scope` and keeping `scope.files_inspected` keys untouched so `grc_reporter.py` lines 1361–1372 stay invariant):
     ```json
     "languages": {
       "type": "array",
       "items": {
         "type": "object",
         "required": ["language", "files_inspected", "counts"],
         "additionalProperties": false,
         "properties": {
           "language": { "type": "string" },
           "files_inspected": { "type": "integer", "minimum": 0 },
           "approved_mode_evidence": { "type": "array", "items": { "type": "string" } },
           "cmvp_status_note": { "type": "string" },
           "counts": {
             "type": "object",
             "required": ["FAIL", "WARN", "NEEDS_REVIEW", "CANNOT_DETERMINE_STATICALLY", "PASS"],
             "additionalProperties": false,
             "properties": {
               "FAIL": { "type": "integer", "minimum": 0 },
               "WARN": { "type": "integer", "minimum": 0 },
               "NEEDS_REVIEW": { "type": "integer", "minimum": 0 },
               "CANNOT_DETERMINE_STATICALLY": { "type": "integer", "minimum": 0 },
               "PASS": { "type": "integer", "minimum": 0 }
             }
           }
         }
       }
     }
     ```
   * Update `grc_common.validate_finding_envelope` to validate `scope.languages` and `HISTORICAL`; confirm `grc_reporter.py` tolerates `1.1.0` and `scope.languages` cleanly.
2. **`K2` / `R5` Historical Certificate Status Fix:**
   * When a dependency resolves only to a Historical FIPS 140-2 certificate (e.g., `bc-fips 1.0.2.5` → `#3673`, `openssl 1.x` → `#1747`), emit `fips_status: "HISTORICAL"` instead of `CAPABLE_IF_CONFIGURED` in both `FIPSDiscovery` and `CryptoScan` (where `crypto_catalog.json` / version mapping resolves to historical).
   * Verify KestrelBridge `v1.0.0` Java row no longer shows the contradictory `FAIL_HISTORICAL_FIPS (FIPS: CAPABLE_IF_CONFIGURED)` label.
3. **Per-Language Report Section:**
   * Add a **"Languages Assessed"** section to `fips_assessment.md` and `build_terminal_preview()`: one row per profile with files inspected, approved-mode evidence found (with CMVP-intent caveats where applicable), and `FAIL` / `NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY` / `PASS` counts.
4. **Mandatory `R2` — Refuse to Write/Seal Empty Workspaces:**
   * In `fips_discovery.py:main()` (lines 3587–3641), when `fi_total == 0` and `--allow-empty` is **not** set:
     * Distinguish an empty workspace (`workspace_files_total == 0`) from a populated workspace with zero assessable crypto/config files (`0 assessable files among N total workspace files`) using the new per-profile/surface counts.
     * Print a clear `[WARN]` message to stderr, **skip `write_deliverables(ev_dir)`** (do NOT create or seal an evidence folder in `artifacts/pick-up/`), and exit with code `2`.
     * Only write/seal an empty-scope package when `--allow-empty` is explicitly passed.
   * Add unit tests covering both empty-dir and non-assessable-dir runs with and without `--allow-empty`.
* **Acceptance:** Schema `1.1.0` validates; `v1.0.0` `bc-fips` emits `HISTORICAL`; per-language sections render for all 3 KestrelBridge tags; `R2` refuses to seal empty workspaces; `./grc report` posture unchanged for KestrelBridge; goldens updated deliberately and documented.

### B5. Flagship Language Checks & Three Must-Fix False-`PASS` Corrections (One Commit per Check)
**Strict Discipline:** Land each sub-step below in its **own commit**, accompanied by isolated should-match / should-not-match unit tests in `testing/test_fips_profiles.py`, a `GRC-xTEST` fixture, an immediate KestrelBridge `v2.0.0` `COMPLIANT (Clean Out-of-Band Audit)` check, and a documented golden diff. If any rule causes KestrelBridge `v2.0.0` to fail, **stop immediately** and consult Byron.

* **B5.1 — Go Profile (`scripts/fips_profiles/go.py` + `rules/profiles/go.json`):**
  1. **Must-Fix False-`PASS` #1 (`fips140=on` vs `fips140=only`):** Separate `go_fips_strict_enabled` (`fips140=only`) from `go_fips_permissive_on` (`fips140=on`) across `//go:debug`, `Dockerfile`, and `YAML`.
     * `fips140=on` permits non-approved algorithms (MD5, ChaCha20, RC4, non-approved TLS ciphers) silently → emit **`NEEDS_REVIEW`** (never `PASS`), with remediation to switch to `fips140=only`.
     * `fips140=only` → retain **`PASS`** (`CONFORMANT_INDICATOR`) so KestrelBridge `v2.0.0` stays compliant, citing Active **NIST FIPS 140-3 Certificate `#5247`** (`Go Cryptographic Module v1.0.0`, Geomys LLC, validated `2026-04-27`, sunset `2031-04-26`, now present in `rules/cmvp_catalog.json` `v1.1.0`) when `GOFIPS140=v1.0.0` / `certified` is pinned — and attaching a version/Operational Environment alignment caveat when `GOFIPS140` is omitted or set to `latest`/unvalidated snapshots.
  2. **`go.mod` minimum Go version check (`scan_manifest_file`):** Parse the `go X.Y` directive in `go.mod`. If `go < 1.24` while any `fips140` / `GOFIPS140` setting is present in the component/workspace, emit **`FAIL`** (Go's native FIPS 140-3 module arrived in Go 1.24).
  3. **`GOFIPS140=<version>` build-time version check (`scan_deploy_file`):** Detect `GOFIPS140=...` in Dockerfiles/YAML:
     * `GOFIPS140=v1.0.0` or `GOFIPS140=certified` paired with `fips140=only` maps to Active CMVP **`#5247`** (runtime OE alignment still required).
     * `GOFIPS140=latest` or any module version not listed in `cmvp_catalog.json["certificates"]["5247"]["module_versions"]` emits **`NEEDS_REVIEW`** (unvalidated snapshot / version alignment required), and `GOFIPS140=off` emits **`FAIL`**.
     * `GOFIPS140=<version>` without `fips140=only` remains **`NEEDS_REVIEW`** (build-time intent only; runtime strict mode not proven).
  4. *(Optional nice-to-have in deploy hook)*: If `CGO_ENABLED=0` and `GOEXPERIMENT=boringcrypto` appear together in the same build stage, emit `FAIL` / `NEEDS_REVIEW` (BoringCrypto cert `#4735` requires cgo on Linux).

* **B5.2 — Java Profile (`scripts/fips_profiles/java.py` + `rules/profiles/java.json` + core `_scan_java_security` signals):**
  1. **Enrich core `_scan_java_security` signal payload:** Emit full ordered provider list metadata (`top_provider`, `bcfips_position`, `co_registered_non_fips_bc`, `provider_type` e.g. `bcfips` vs `sunpkcs11-nss-fips`) so evaluation logic lives cleanly inside `JavaProfile.evaluate_signal`.
  2. **Must-Fix False-`PASS` #2 (Coupled `BCFIPS` + Approved-Only Mode):** Detect `org.bouncycastle.fips.approved_only=true` (in `Dockerfile` `JAVA_OPTS`/`ENTRYPOINT`, YAML env, `java.security`, or source `System.setProperty`) and `CryptoServicesRegistrar.setApprovedOnlyMode(true)` as approved-only evidence.
     * `BouncyCastleFipsProvider` at `security.provider.1` **with** approved-only evidence → **`PASS`** (preserves KestrelBridge `v2.0.0`).
     * `BouncyCastleFipsProvider` **without** approved-only evidence → **`NEEDS_REVIEW`** (under BC-FJA v2 `#4743` security policy, uncoupled BCFIPS runs in general non-approved mode).
     * `BCFIPS` registered below position 1, OR standard non-FIPS `BouncyCastleProvider` (`BC`) co-registered alongside `BCFIPS` → **`FAIL`**.
     * `SunPKCS11-NSS-FIPS` at position 1 → attach explicit runtime caveat that static config cannot verify NSS database FIPS mode.

* **B5.3 — Node.js Profile (`scripts/fips_profiles/node.py` + `rules/profiles/node.json`):**
  1. **Must-Fix False-`PASS` #3 (`--enable-fips` vs `--force-fips`):** Separate `node_fips_forced` (`--force-fips`) from `node_fips_enabled_mutable` (`--enable-fips` / runtime `crypto.setFips(true)`).
     * `--enable-fips` (allows runtime `crypto.setFips(false)` downgrade) → **`NEEDS_REVIEW`** (never `PASS`).
     * `--force-fips` → **`PASS`** with explicit caveat in finding message and `scope.limitations` that upstream Node.js statically links a non-FIPS OpenSSL build unless using a shared-OpenSSL OS package (e.g., RHEL/UBI 9 Node RPM) with an active OpenSSL FIPS provider.
  2. **`package.json` `scripts` & `NODE_OPTIONS` (`scan_manifest_file` + `scan_deploy_file`):** Detect `--force-fips` / `--enable-fips` in `package.json` `scripts` and `NODE_OPTIONS` env vars in Dockerfiles/YAML.
  3. **`OPENSSL_CONF` linkage (`scan_deploy_file`):** Detect `OPENSSL_CONF=<path>` and correlate against core `openssl_fips_enabled` / `openssl_fips_disabled` signals.

* **B5.4 — Python Profile (`scripts/fips_profiles/python.py`, optional declarative `H7` patterns):**
  1. **Extended `H7` linkage (`scan_manifest_file`):** Detect `--no-binary cryptography` / `--no-binary :all:` / `PIP_NO_BINARY` inside `requirements*.txt` and `pip.conf`, feeding into the same component-scoped `python_system_openssl` linkage evidence as Dockerfiles.
  2. **Explicit static limitations (`_limitations_list`):** When Python files are assessed, record two static caveats: (a) Python standard library `ssl` / `hashlib` modules link OpenSSL independently of `pyca/cryptography`, and (b) alternative build tools (`uv`, `poetry`) may ignore `pip.conf` directives; verify dynamic linkage at runtime.

### B6. Release `v1.6.0` — Triad Minor Sync & Pre-Beta `GRC-xCLOUD` Gate
1. **`GRC-xMINI v1.6.0` (`RELEASING.md` §3 complete procedure):**
   * Bump `ENGINE_VERSION = "1.6.0"` and run repo-wide version sweep (`grep -rn "v1\.5\.4"` across `./grc`, `README.md`, `COMMANDS.md`, `INSTALL.md`, `docs/fips_discovery-guide.md`, `docs/transform_scans-guide.md`, `scripts/transform_scans.py`).
   * Update `docs/fips_discovery-guide.md` (`--profiles-dir`, JSON packs, Languages Assessed section, schema `1.1.0`, `HISTORICAL`, updated §4.4.3 KestrelBridge baseline table if counts changed).
   * Log release in **`hygiene/PATCH_LOG_MINOR.md`** (NOT `PATCH_LOG_BUG.md`), `hygiene/PATCH_LOG.md`, `hygiene/RELEASE_NOTES.md`, and `hygiene/ROADMAP.md`; update `hygiene/RELEASING.md` §1 to document that the Triad (`GRC-xMINI`, `GRC-xTEST`, `GRC-xBOT`) advances together on `v1.x` minor releases while `GRC-xCLOUD` remains pre-beta on an independent sub-`v1.0` (`v0.x`) track synced by engine-core compatibility notes.
   * Execute two-step tag + post-tag commit (`docs(release): record v1.6.0 commit`).
2. **`GRC-xTEST v1.6.0` (Same military-installation codename as `GRC-xMINI`):**
   * Add fixtures covering every `B5` check (Go `fips140=on` vs `only`, `go.mod < 1.24`, Java uncoupled `BCFIPS` & co-registered `BC`, Node `--enable-fips` vs `--force-fips` & `package.json`, Python `requirements.txt`/`pip.conf` `--no-binary`).
   * Update assertions for `HISTORICAL`, schema `1.1.0`, and KestrelBridge expected counts.
3. **`GRC-xBOT v1.6.0` (Owner racing-circuit codename):**
   * Render `scope.languages` summary and `HISTORICAL` status in the `fips` playbook output (no routing changes needed — still one engine).
   * **Hard Release Blockers:** Fix **`R1`** (same-second `<ts>_fips` folder overwrite), **`R3`** (invalid tag silently defaulting to `v2.0.0`), **`R4`** (UTC folder timestamps matching `GRC-xMINI`), and **`R6`** (`GRC-xBOT` `README.md` / `QUICK_REFERENCE.md` `fips` routing), backed by explicit regression tests for `R1` and `R3`.
4. **`GRC-xCLOUD` Pre-Beta (`v0.x`, sub-`v1.0`) Compatibility Gate:**
   * Keep `GRC-xCLOUD` in **pre-beta sub-`v1.0`** (`v0.2.2 — Himawari` series or subsequent `v0.x` pre-beta increment — do **not** bump to `v1.6.0`).
   * Verify container/cloud packaging bundles `rules/profiles/*.json`, respects `--profiles-dir`, and ingests schema `1.1.0` (`scope.languages` + `HISTORICAL`) without schema-rejection errors. Only cut a `v0.x` pre-beta bump (`v0.2.3` / `v0.3.0`) if engine-core sync or packaging changes are required.

---

## 8. Phase C — Extract Remaining Non-Core Modules (`v1.6.1`)

Because `C1` (signal evaluation) moved forward into `B3b` and `K3` (strict catalog loading) moved forward into `B2`, **Phase C is strictly pure module extraction** with zero behavior change against `v1.6.0` goldens. Each step is one commit moving code verbatim (no opportunistic rewrites).

| Step | Work | Acceptance |
|---|---|---|
| **C0** | Re-capture goldens from the tagged `v1.6.0` commit across all 6 KestrelBridge targets, the synthetic polyglot fixture, and all `B5` fixtures via `testing/fips_parity.py capture`. | Baseline committed; self-compare zero diffs |
| **C2** | Extract `scripts/fips_catalogs.py`: move `load_algorithm_policy`, `load_cmvp_catalog`, `check_cmvp_staleness`, `verify_catalog_authenticity`, the `B1` profile-pack loader/validator, and `match_cmvp_mapping(name, version, ecosystem, mappings)`. Re-export `load_cmvp_catalog` and `check_cmvp_staleness` from `fips_discovery.py` and keep one-line `_match_cmvp_mapping` wrapper. | Parity gate (`GRC_REQUIRE_KB_GOLDENS=1 ./grc test all`) |
| **C3** | Extract `scripts/fips_deliverables.py`: move `build_cbom_cyclonedx`, `build_sarif`, `build_cmvp_mapping_markdown`, `build_assessment_markdown`, `build_provenance`, `build_terminal_preview`, and `write_deliverables` (including `sha256sum` sealing). Pass a frozen read-only `AssessmentResult` dataclass so builders cannot mutate findings. Keep `build_envelope` (schema validation owner) in `fips_discovery.py` and retain `build_*` / `write_deliverables` delegates on `FIPSAssessmentEngine`. | Parity gate (SARIF, provenance, file list, `sha256sum` format & self-consistency identical); `./grc report` unchanged |
| **C4** | Extract `scripts/fips_workspace.py`: move `WorkspaceCryptoScanner` (`__init__`, `scan`, `_dispatch_file`, `_read_text`) and platform scanners (`_scan_grub`, `_scan_crypto_policy`, `_scan_openssl_cnf`, `_scan_java_security`, `_scan_dockerfile`, `_scan_iac_hcl`, `_scan_shell`, `_scan_dotnet_config`, `_scan_nginx_conf`, `_scan_yaml_config`). Re-export `WorkspaceCryptoScanner` from `fips_discovery.py`. | Parity gate; `fips_discovery.py` has zero file-walking/parsing code (~1,450–1,600 lines) |
| **C5** | **Import-isolation test & Release `v1.6.1`:**<br>• Add fresh-interpreter `subprocess` import-isolation tests (`python3 -c "import <mod>"`) for `fips_catalogs`, `fips_deliverables`, `fips_workspace`, `fips_profiles`, and `crypto_lib_scan`, verifying acyclic imports and zero import-time disk I/O.<br>• Bump `ENGINE_VERSION = "1.6.1"`, complete `RELEASING.md` §3 version sweep, update `amplifying-info/ARCHITECTURE.md` and `docs/fips_discovery-guide.md` §1 with module layout and import graph (keeping engine counts unchanged per `R7`), update `PATCH_LOG_BUG.md` / `PATCH_LOG.md` / `RELEASE_NOTES.md`, tag `v1.6.1`, and land post-tag hash commit. *(Decoupled patch — no companion sync required.)* | Import-isolation, signal-ownership, and parity gates all green; KestrelBridge `v2.0.0` `COMPLIANT (Clean Out-of-Band Audit)` |

---

## 9. `scripts/crypto_lib_scan.py` Changes (`K1`–`K4`)

`DependencyExtractor` remains the single manifest-parsing layer shared by `CryptoScan` and `FIPSDiscovery`. Every touch to `crypto_lib_scan.py` must pass the Phase 0 CryptoScan goldens (`./grc crypto -w <ws> -f json`).

| Item | Change | Target Step | Acceptance |
|---|---|---|---|
| **K1** Public API + Lazy Load | Add public `DependencyExtractor.resolve_parser(fname)`; move `_ECOSYSTEM_ALIASES` → `grc_common.ECOSYSTEM_ALIASES` (keep private aliases); replace import-time `DEFAULT_CRYPTO_CATALOG = load_crypto_catalog()` (`crypto_lib_scan.py:410`) with lazy loading so importing `crypto_lib_scan` does zero disk I/O. | **`B1` (`v1.6.0`)** | FIPS & CryptoScan goldens unchanged; zero import-time disk reads |
| **K2** `HISTORICAL` Status (`R5`) | Report `HISTORICAL` (added to `grc_common.VALID_FIPS_STATUSES` and schema `1.1.0`) instead of `CAPABLE_IF_CONFIGURED` for dependencies mapped only to Historical FIPS 140-2 certificates. | **`B4` (`v1.6.0`)** | `v1.0.0` `bc-fips 1.0.2.5` reports `HISTORICAL`; golden diff restricted to that field and documented |
| **K3** Strict Catalog Loading | Add `strict: bool = False` to `load_crypto_catalog`. `FIPSDiscovery` uses `strict=True` (missing/corrupt/bad-shape catalog → `[FATAL]` + exit 1, zero deliverables written). Standalone `CryptoScan` warns explicitly if embedded fallback runs. | **`B2` (`v1.6.0`)** *(or pre-A9 `v1.5.4` if `D1` = live audits on `v1.5.4`)* | New fail-fast tests pass; valid-catalog goldens unchanged |
| **K4** Shared `grc_dependencies.py` | Extract `DependencyExtractor`, `PARSERS`, `_LOCKFILE_BASENAMES`, `_CANONICAL_SCHEMA_ECOSYSTEM` (~600 lines) into `scripts/grc_dependencies.py`. | **Optional / Post-`v1.6.1`** *(owner opt-in, e.g., `v1.6.2`)* | Deferred per unanimous panel consensus to avoid cross-engine churn in `v1.6.1` |

---

## 10. Open v3 Review Items Disposition (`R1`–`R8`)

| Item | Status / Disposition in This Plan |
|---|---|
| **R1** (High) `GRC-xBOT` same-second `<ts>_fips` overwrite | Bypass `GRC-xBOT` during `v1.5.4` verification (use `./grc fips` / `./grc scan --host-only`). **Hard release blocker + regression test in `GRC-xBOT v1.6.0` (`B6`).** |
| **R2** (Medium) Empty workspace writes & seals package | **Removed from `v1.5.4`** (preserves zero-behavior-change contract). **Promoted to mandatory in `v1.6.0` (`B4`)** paired with per-profile/surface counts; refuses to write/seal without `--allow-empty`. |
| **R3** (Medium) Invalid `GRC-xBOT` tag silently picks `v2.0.0` | Use `./grc bundle restore -r <tag>` for all captures. **Hard release blocker + regression test in `GRC-xBOT v1.6.0` (`B6`).** |
| **R4** (Low) `GRC-xBOT` local-time folder names | **Bundled into `GRC-xBOT v1.6.0` (`B6`)** alongside `R1` (standardize on UTC). |
| **R5** (Low) `FAIL_HISTORICAL_FIPS (FIPS: CAPABLE_IF_CONFIGURED)` | **Fixed in `v1.6.0` (`B4` / `K2`)** via `HISTORICAL` in `VALID_FIPS_STATUSES` and schema `1.1.0`. |
| **R6** (Medium) Docs routing (`GRC-xMINI` done in `74a81f5`) | Confirm and update `GRC-xBOT` `README.md` / `QUICK_REFERENCE.md` `fips` routing in **`GRC-xBOT v1.6.0` (`B6`)**. |
| **R7** (Low) Engine-count consistency ("8" vs "10") | Reconcile `amplifying-info/ARCHITECTURE.md` §2.5 (add Engine #8 `fips_discovery.py`) in **`A9` (`v1.5.4`)** and document modules without counting profiles or Phase C files as engines in `B6`/`C5`. |
| **R8** (Shipped in `v1.5.3`) | Remove stale open mention in `hygiene/ROADMAP.md` during **`A9` (`v1.5.4`)**. |

---

## 11. Out of Scope & Documented Static Limitations

* **Out of scope:** Splitting `FIPSDiscovery` into multiple engines; adding new languages beyond the existing 7; binary/runtime inspection (compiled Go FIPS symbols, live `openssl list -providers`, live JVM/NSS DB probes); adding unverified certificates to `rules/cmvp_catalog.json` (any future NIST CMVP cert additions beyond verified `#5247` must be independently verified on `csrc.nist.gov` and shipped via a catalog-update patch); `K4` (`grc_dependencies.py`) prior to `v1.6.1`.
* **Documented in `scope.limitations` (not fragile regexes):**
  * Go native Cryptographic Module (`fips140=only`) maps to Active NIST FIPS 140-3 Certificate **`#5247`** (`v1.0.0`, Geomys LLC, sunset `2031-04-26`), but static inspection cannot prove compiled binary module version (`GOFIPS140=v1.0.0` vs. unpinned `latest`) or runtime Operational Environment (OE) alignment on the deployed host.
  * Upstream Node.js statically links a non-FIPS OpenSSL build unless backed by a shared-OpenSSL OS package; `--force-fips` and `OPENSSL_CONF` reflect static intent only.
  * Python stdlib `ssl` and `hashlib` link OpenSSL independently of `pyca/cryptography`, and build tools like `uv` or `poetry` may bypass `pip.conf`.
  * Java `SunPKCS11-NSS-FIPS` configuration cannot statically verify that the underlying NSS database is initialized in FIPS mode.

---

## 12. Master Sign-Off Checklists

### Release `v1.5.4` (Patch — Iwakuni)
- [ ] Pre-execution owner decisions `D1`–`D6` confirmed.
- [ ] Phase 0 goldens captured from `v1.5.3` (JSON, CBOM, SARIF, CMVP, Markdown, terminal, provenance, deliverables list, `sha256sum` self-check, exit codes, CryptoScan JSON) and committed before `A1`.
- [ ] Expanded synthetic polyglot fixture + lightweight `grc_reporter` POA&M/dedup parity test + `GRC_REQUIRE_KB_GOLDENS=1` gate active.
- [ ] Every `A1`–`A8` commit passed parity gate with zero normalized diffs (`R2` untouched).
- [ ] KestrelBridge counts exact (`31/0/0/1`, `6/2/1/17`, `0/0/0/31`); `v2.0.0` `COMPLIANT (Clean Out-of-Band Audit)`.
- [ ] `RELEASING.md` §3 full version sweep, `ARCHITECTURE.md` Engine #8 reconciliation (`R7`), `ROADMAP.md` `v1.6.0` slot + stale `R8` fix, `PATCH_LOG_BUG.md`, `RELEASE_NOTES.md`, tag `v1.5.4`, and post-tag commit complete.

### Release `v1.6.0` (Minor — Triad Sync + Pre-Beta `GRC-xCLOUD` Gate)
- [ ] `B1` declarative packs (`go.json`, `java.json`, `node.json` — no hollow `python.json`), `K1` public API, and lazy-loaded `DEFAULT_CRYPTO_CATALOG` landed with zero golden diffs.
- [ ] `B2` provenance milestone landed: `--profiles-dir`, profile packs in `engine.catalogs`, `K3` strict catalog loading (fail-fast tests passing), and `rel_label` custom-path provenance bug fixed.
- [ ] `B3` (`scan_deploy_file` + `scan_manifest_file`) and `B3b` (`evaluate_signal` + `EvaluationAPI` + `CONFLICTING_MODE_FLAGS` + centralized signal-ownership test) both passed zero-diff parity gates before `B4`.
- [ ] `B4` landed: schema `1.1.0` (`scope.languages` + `HISTORICAL`), stale draft `security-reviews/finding_schema.json` deprecated/removed, `K2`/`R5` fixed (`v1.0.0` `bc-fips` → `HISTORICAL`), Languages Assessed section rendered, and mandatory `R2` refusing to seal empty workspaces without `--allow-empty`.
- [ ] Each `B5` check (`B5.1` Go, `B5.2` Java, `B5.3` Node, `B5.4` Python) landed in its own commit with isolated unit tests, golden diff explanation, and KestrelBridge `v2.0.0` remaining `COMPLIANT (Clean Out-of-Band Audit)`.
- [ ] `B6` release sync green: `GRC-xMINI v1.6.0` (`RELEASING.md` §3 sweep + `PATCH_LOG_MINOR.md` + post-tag commit), `GRC-xTEST v1.6.0` (`B5` fixtures + `HISTORICAL`), `GRC-xBOT v1.6.0` (`R1`/`R3`/`R4`/`R6` + regression tests), and `GRC-xCLOUD` packaging/schema `1.1.0` compatibility verified (remaining pre-beta sub-`v1.0` `v0.x`).

### Release `v1.6.1` (Patch)
- [ ] `C0` goldens re-captured from tagged `v1.6.0` commit before `C2`.
- [ ] `C2` (`fips_catalogs.py`), `C3` (`fips_deliverables.py` with read-only `AssessmentResult`), and `C4` (`fips_workspace.py`) each passed zero-diff parity gates (including SARIF, provenance, and `sha256sum` checks) with no behavior rewrites.
- [ ] Fresh-interpreter import-isolation tests and signal-ownership tests pass; `fips_discovery.py` matches §3.4 end state (~1,450–1,600 lines).
- [ ] `RELEASING.md` §3 full version sweep, `ARCHITECTURE.md` & `docs/fips_discovery-guide.md` module/import-graph docs (`R7`), `PATCH_LOG_BUG.md`, `RELEASE_NOTES.md`, tag `v1.6.1`, and post-tag commit complete.
