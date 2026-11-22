# FIPS Language Profiles — Implementation Plan (`security-reviews/FIPS_LANGUAGE_PROFILES_IMPLEMENTATION_PLAN.md`)

> **Audience**: Coding agent (Antigravity) implementing language profiles inside `scripts/fips_discovery.py` and moving supporting code out of it.
> **Baseline**: `GRC-xMINI` `v1.5.3 — Iwakuni` @ `bf01e0c` (clean working tree), `fips_discovery.py` `ENGINE_VERSION = "1.5.3"` (3,645 lines), `crypto_lib_scan.py` `1,745` lines.
> **Target releases**: `v1.5.4` (restructure, identical output) → `v1.6.0` (new profile capabilities, Triad/Quartet minor sync) → `v1.6.1` (Phase C: move remaining non-core code out of `fips_discovery.py`, identical output).
> **Date**: 2026-11-21 · **Owner**: Byron Turner
> **Line numbers** below refer to `v1.5.3` and will drift as the work proceeds; use the function names as the anchor.

---

## 1. Goal and decision

Organize FIPS 140-3 assessment of **Java, Go, Node.js, and Python** release bundles around a dedicated **language profile** for each language, while keeping **one engine** (`FIPSDiscovery`) that issues **one verdict and one sealed package** per workspace.

**Decision (owner, 2026-11-21):** do **not** split `fips_discovery.py` into four engines. Reasons, recorded so they are not re-litigated mid-implementation:

1. Release bundles are polyglot. KestrelBridge `v2.0.0` passes on Go (`fips140=only`), Java (BC-FIPS approved-only), and Python (source-built `cryptography`) on one UBI 9 base. A per-language engine would have to be chosen per bundle, and a wrong choice silently skips the other languages' crypto and can seal a false `COMPLIANT` package.
2. Most evidence is language-independent: GRUB `fips=1`, crypto-policies, OpenSSL `fips_sect`, base images, TLS in nginx/Kubernetes/Terraform, CMVP matching, scoping, deliverables, sealing. It must run once.
3. Four engines would mean four findings files, four packages, new reporter ranks (`_NATIVE_ENGINE_RANK`), new GRC-xBOT routes, and per-engine empty-workspace exits.

**What "language profile" means here:** a self-contained unit (Python module now; Python module + JSON rule pack in `v1.6.0`) that owns that language's source detectors, approved-mode signals, and library rules. The engine runs **every** profile whose files are present, then evaluates once.

C/C++, Rust, and C#/.NET are already scanned. They are ported as **basic profiles** in the same structure so nothing is orphaned; only the four flagship profiles get new depth in `v1.6.0`.

---

## 2. Non-negotiable constraints

1. **Python 3 standard library only** (3.9+). No new dependencies. JSON, not YAML, for rule packs.
2. **Deterministic verdicts.** Same workspace + same catalogs + same engine version → byte-identical normalized output.
3. **`finding_id` stability.** IDs come from `grc_common.make_finding_id(prefix, rule_id, path, line_start, subject_name)`. Do not change any `rule_id`, `subject.name`, path normalization, or line numbering in `v1.5.4`. Any `v1.6.0` change that alters an existing ID must be listed in the release notes.
4. **Never `PASS` on missing evidence.** Profiles add evidence; they never relax the existing `CANNOT_DETERMINE_STATICALLY` / `NEEDS_REVIEW` rules.
5. **Platform evidence stays in the core.** GRUB, crypto-policies, `openssl.cnf`, base-image detection, IaC/TLS, CMVP matching, component scoping (`_scoped_signals_for_manifest`), deliverables, provenance, and sealing are not moved into profiles.
6. **Public API used by tests stays importable from `fips_discovery`**: `FIPSAssessmentEngine`, `load_cmvp_catalog`, `check_cmvp_staleness`, `_next_available_evidence_dir` (see `testing/test_fips_phases_2_5.py`).
7. **Standing dry-run scope (project notes):** no AOC bundles; Use Cases 1–2 use `kestrelbridge-v1.0.0/-v1.5.0/-v2.0.0.bundle`; Use Cases 3–4 use `kestrelbridge-fips.bundle` at each tag; always run on a scratch copy. KestrelBridge `v2.0.0` must keep posture **`COMPLIANT (Clean Out-of-Band Audit)`**.

---

## 3. Target architecture

### 3.1 Layout

```
scripts/
  fips_discovery.py          # end state (after Phase C): CLI + FIPSAssessmentEngine orchestration + core evaluation
  fips_workspace.py          # Phase C4: WorkspaceCryptoScanner (walk, dispatch, counts) + platform scanners
  fips_catalogs.py           # Phase C2: policy/CMVP/profile-pack loaders, staleness, authenticity, CMVP matching
  fips_deliverables.py       # Phase C3: CBOM, SARIF, CMVP table, Markdown, provenance, terminal preview, sealing
  crypto_lib_scan.py         # CryptoScan engine; stays the shared manifest/dependency layer (see §9)
  fips_profiles/
    __init__.py              # PROFILES registry, profile_for_file(fname) lookup
    base.py                  # LanguageProfile base class, ScanContext, shared helpers
    python.py                # _PythonCryptoVisitor + scan (AST)
    go.py
    java.py                  # .java/.kt source only (java.security stays in core, see 3.3)
    node.py                  # .js/.mjs/.cjs/.ts/.tsx
    native.py                # C/C++ (basic profile)
    rust.py                  # basic profile
    dotnet.py                # C# (basic profile)
rules/
  profiles/                  # added in v1.6.0 (Phase B), not in v1.5.4
    go.json
    java.json
    node.json
    python.json
```

### 3.2 Profile interface (sketch, not final code)

```python
# scripts/fips_profiles/base.py
class ScanContext:
    """What a profile may read and write. Owned by WorkspaceCryptoScanner."""
    workspace_root: Path
    assets: List[CryptoAssetRecord]          # append-only
    config_signals: List[Dict[str, Any]]     # append-only, same dict shape as today
    def read_text(self, fpath: Path) -> Optional[str]: ...   # today's WorkspaceCryptoScanner._read_text

class LanguageProfile:
    name: str                    # "python", "go", "java", "node", "native", "rust", "dotnet"
    extensions: Tuple[str, ...]  # matched against fname.lower()
    ecosystem: str               # value added to ecosystems_seen today: pypi/go/maven/npm/system/cargo/nuget
    surface: str                 # "python" for Python, "polyglot_source" for the rest (schema v1.0.0 keys)
    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None: ...
```

`CryptoAssetRecord`, `_strip_c_style_comments`, `_redact_snippet`, `_SECURITY_VAR_RE`, and `_NONSEC_HINT_RE` move to `fips_profiles/base.py` and are re-exported from `fips_discovery.py` so existing imports keep working.

**Import pattern:** `fips_discovery.py` already imports sibling modules with a `try/except ImportError` + `sys.path.insert` fallback (lines 37–80). Use the same pattern for `fips_profiles` so both `python3 scripts/fips_discovery.py` and `import fips_discovery` from `testing/` work.

### 3.3 What stays in the core vs moves to profiles

| Today (v1.5.3) | v1.5.4 | v1.6.0 |
|---|---|---|
| `_PythonCryptoVisitor` (lines 300–925), `_scan_python` (1070) | → `python.py` | + JSON rule pack |
| `_scan_go` (1087), `_scan_java` (1155), `_scan_js_ts` (1225) | → `go.py`, `java.py`, `node.py` | + JSON rule packs, new checks (Phase B5) |
| `_scan_c_cpp` (1289), `_scan_rust` (1325), `_scan_csharp` (1352) | → `native.py`, `rust.py`, `dotnet.py` | unchanged (basic) |
| `_scan_grub`, `_scan_crypto_policy`, `_scan_openssl_cnf`, `_scan_iac_hcl`, `_scan_nginx_conf`, `_scan_shell` | core | core |
| `_scan_java_security` (1506) | core | core (it is an OS/JRE config file, dispatched before source scanners) |
| `_scan_dockerfile` (1539): base image + **language signals** (`go_fips_enabled`/`disabled`, `go_boringcrypto_enabled`, `node_fips_enabled`, `dockerfile_python_system_openssl`, `dockerfile_python_pypi_wheel`) | core, unchanged | core keeps base-image logic; language signals move to **profile deploy hooks** (Phase B3) |
| `_scan_yaml_config` (1687): `go_fips_enabled` from env | core, unchanged | language signal → Go profile deploy hook |
| `_scan_dotnet_config` (1657) | core | core |
| Cargo `fips` feature detection in `FIPSAssessmentEngine.run()` (~1745–1767) | core | `rust.py` (Phase C4) |
| `_dispatch_file` (957) routing and `surface_counts` | core; source branch becomes a registry lookup | core |

### 3.4 Migration map: where every part of `fips_discovery.py` ends up

Sizes are measured from `v1.5.3`. "Stays" means it remains in `fips_discovery.py` after all phases.

| Code (v1.5.3 lines) | Size | Destination | Phase |
|---|---|---|---|
| `_PythonCryptoVisitor` (300–919), `_scan_python` (1070) | 633 | `fips_profiles/python.py` | A7 |
| `_scan_go`, `_scan_java`, `_scan_js_ts` (1087–1284) | 190 | `fips_profiles/{go,java,node}.py` | A3–A5 |
| `_scan_c_cpp`, `_scan_rust`, `_scan_csharp` (1289–1382) | 86 | `fips_profiles/{native,rust,dotnet}.py` | A6 |
| `CryptoAssetRecord`, `_strip_c_style_comments`, `_redact_snippet`, `_SECURITY_VAR_RE`, `_NONSEC_HINT_RE` | ~100 | `fips_profiles/base.py` | A1 |
| Language lines inside `_scan_dockerfile` / `_scan_yaml_config` | ~30 | profile deploy hooks | B3 |
| Language branches of `_evaluate_config_signals` (java 1954–1990, python 1991–2009, go 2010–2043, node 2044–2076, rust 2077–2092, dotnet 2093–2125, python Dockerfile 2126–2127) | ~174 | profile `evaluate_signal` hooks | C1 |
| Language branches of `_evaluate_dependencies_and_cmvp` (pyca `cryptography` linkage 2712–2719, Java approved-mode conflict 2727–2729) | ~20 | profile `dependency_rules` hooks | C1 |
| `load_algorithm_policy`, `load_cmvp_catalog`, `check_cmvp_staleness`, `verify_catalog_authenticity` (179–253), `_match_cmvp_mapping` (2851) | ~96 | `fips_catalogs.py` | C2 |
| `build_cbom_cyclonedx`, `build_sarif`, `build_cmvp_mapping_markdown`, `build_assessment_markdown`, `build_provenance`, `build_terminal_preview`, `write_deliverables` (3035–3475) | 435 | `fips_deliverables.py` | C3 |
| `WorkspaceCryptoScanner` remainder: `__init__`, `scan`, `_dispatch_file`, `_read_text`, platform scanners `_scan_grub` … `_scan_yaml_config` (926–1698 minus moved scanners) | ~450 | `fips_workspace.py` | C4 |
| `FIPSAssessmentEngine.run`, platform branches of `_evaluate_config_signals` (kernel, crypto-policy, OpenSSL, base image), `_evaluate_assets`, `_evaluate_dependencies_and_cmvp` (core), `_scoped_signals_for_manifest`, `_add_finding`, `_target_metadata`, `_default_evidence_slug`, `_limitations_list`, `files_inspected_summary`, `build_envelope` | ~1,300 | **stays** | — |
| `build_parser`, `_compute_exit_code`, `_next_available_evidence_dir`, `main` | ~155 | **stays** | — |

**Why `_evaluate_assets` stays:** it judges assets by algorithm name, mode, key size, curve, and purpose against `fips_algorithm_policy.json`. It does not branch on language (`CryptoAssetRecord.language` is only read by the CBOM builder), so it is shared policy, not profile logic.

**Expected size of `fips_discovery.py`:** ≈ 2,650 lines after Phase A; ≈ 1,500–1,600 lines after Phase C (plus a few dozen lines of imports and re-exports). Total repository code grows, because profiles, modules, and tests are added.

**Dispatch order matters for parity.** `_dispatch_file` handles config files first and `return`s early for most of them; `.config`, `nginx`, and `.yaml` fall through; source files are matched last with an `if/elif` chain; `.sh` is the final `elif`. The registry lookup must replace **only** the source `if/elif` chain (lines ~1018–1056), keep the same first-match order (`.py`, `.go`, `.java/.kt`, JS/TS, C/C++, `.rs`, `.cs`), keep `.sh` as the fall-through after it, and keep the `is_manifest` / `counted_deploy` counting rules exactly as written.

---

## 4. Release split

| Release | Type (`hygiene/RELEASING.md` §1) | Scope | Output change |
|---|---|---|---|
| **`v1.5.4`** | Patch (repo hygiene / restructure) | Phase 0 + Phase A | **None**, apart from `engine.version` |
| **`v1.6.0`** | Minor (new capability) | Phase B | Yes: profile catalogs in `engine.catalogs`, per-language report sections, new findings from new checks |
| **`v1.6.1`** | Patch (restructure) | Phase C + `crypto_lib_scan.py` item K3 (and K1 if it did not land with B1) (§9) | **None** against `v1.6.0` goldens, apart from `engine.version` (K3 changes behavior only for a missing or invalid catalog file) |

Phase C comes after `v1.6.0` on purpose: C1 needs the profile hooks from B3, and C3 would otherwise conflict with the report changes in B4.

`v1.6.0` is a minor release, so per `RELEASING.md` "Companion Repository Synchronization" GRC-xTEST and GRC-xBOT move to `v1.6.x` with it. Confirm whether GRC-xCLOUD needs a matching bump (it moved to `v0.2.1` with `v1.5.3`). The owner picks the `v1.6.x` codename (`RELEASING.md` §2).

---

## 5. Phase 0 — Lock the baseline (before any code change)

**P0.1 Golden capture script.** Add `testing/fips_parity.py` (stdlib only) that, for a workspace, runs:

```bash
./grc fips -w <ws> -f json      # stdout only; writes nothing to artifacts/pick-up/
./grc fips -w <ws> -f cbom
./grc fips -w <ws> -f cmvp
./grc fips -w <ws> -f markdown
./grc fips -w <ws> --dry-run    # terminal preview
./grc crypto -w <ws> -f json    # CryptoScan output: protects crypto_lib_scan.py during K1/K2/K3 (§9)
```

and normalizes before saving or comparing:

- JSON envelope: drop `generated_at`; drop `engine.version`; drop any key named `workspace_path` at any depth.
- CBOM: drop `serialNumber` (random `uuid4`, line ~3101) and `metadata.timestamp` (~3104); drop engine version strings in `metadata.tools`.
- Markdown / terminal / CMVP text: strip lines containing a generation timestamp or the engine version string; replace absolute workspace paths with `<WS>`.
- CryptoScan JSON: drop generation timestamps and its engine version; replace absolute workspace paths with `<WS>`.

Findings are already sorted deterministically in `FIPSAssessmentEngine.run()` (~1772–1782), so a plain diff of normalized JSON is the parity test. Do not sort in the normalizer; order differences must fail the test.

**P0.2 Golden corpus.** Restore each target on a scratch copy and capture into `testing/golden/fips/<target>/`:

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

Add one synthetic polyglot workspace built by `grc_fixtures.py` (or a new fixture) that touches every branch of `_dispatch_file`: `.py`, `.go`, `.java`, `.kt`, `.js`, `.ts`, `.c`, `.rs`, `.cs`, `.sh`, `Dockerfile`, `.yaml`, `nginx.conf`, `web.config`, `java.security`, `etc/default/grub`, `etc/crypto-policies/config`, `openssl.cnf`, `Cargo.toml` with a `fips` feature. KestrelBridge may not exercise all seven source scanners; this fixture guarantees each moved scanner has parity coverage.

**P0.3 Record the expected counts** in the golden folder README:

| Target | FAIL | NEEDS_REVIEW | CANNOT_DETERMINE_STATICALLY | PASS |
|---|---|---|---|---|
| `v1.0.0` | 31 | 0 | 0 | 1 |
| `v1.5.0` | 6 | 2 | 1 | 17 |
| `v2.0.0` | 0 | 0 | 0 | 31 |

**P0.4 Wire parity into the test suite.** Add `testing/test_fips_profile_parity.py` that runs the synthetic fixture through `FIPSAssessmentEngine` and diffs against its golden file. (KestrelBridge goldens depend on GRC-xTEST being present; skip with a clear message when `../GRC-xTEST/bundles/` is absent rather than failing.)

**Acceptance (Phase 0):** goldens committed; `./grc test all` passes; `python3 testing/fips_parity.py compare ...` reports zero differences against itself.

---

## 6. Phase A — Restructure with identical output (`v1.5.4`)

Each step is its own commit. After every step run the **parity gate**: `./grc test all` + `python3 testing/fips_parity.py compare` for all goldens. A step is not done until the gate shows zero differences.

| Step | Work | Acceptance |
|---|---|---|
| **A1** | Create `scripts/fips_profiles/` with `__init__.py` and `base.py`. Move `CryptoAssetRecord`, `_strip_c_style_comments`, `_redact_snippet`, `_SECURITY_VAR_RE`, `_NONSEC_HINT_RE` into `base.py`; re-export them from `fips_discovery.py`. Add `ScanContext` and `LanguageProfile`. No behavior change. | Parity gate |
| **A2** | Add the registry (`PROFILES`, `profile_for_file`). Replace the source `if/elif` chain in `_dispatch_file` with a registry lookup that still calls the **existing** `WorkspaceCryptoScanner._scan_*` methods (thin adapter profiles). Preserve order, `surface_counts`, `ecosystems_seen`, `is_manifest`, and `counted_deploy` handling exactly. | Parity gate; synthetic fixture hits every profile once |
| **A3** | Move Go: body of `_scan_go` → `go.py` `GoProfile.scan_file`. Delete the method from `WorkspaceCryptoScanner`. | Parity gate |
| **A4** | Move Java source (`_scan_java`) → `java.py`. `_scan_java_security` stays in core. | Parity gate |
| **A5** | Move JS/TS (`_scan_js_ts`) → `node.py`. | Parity gate |
| **A6** | Move native, Rust, C# (`_scan_c_cpp`, `_scan_rust`, `_scan_csharp`) → `native.py`, `rust.py`, `dotnet.py`. | Parity gate |
| **A7** | Move Python last: `_PythonCryptoVisitor` and `_scan_python` → `python.py`. Keep the `SyntaxError → skip` behavior. | Parity gate |
| **A8** | Add `testing/test_fips_profiles.py`: one test class per profile with at least one should-match and one should-not-match sample per detector family (hashes, ciphers, key sizes, TLS, PRNG, approved-mode signal). Add a registry test asserting every extension maps to exactly one profile. | New tests pass; parity gate |
| **A9** | Release hygiene: `ENGINE_VERSION = "1.5.4"`; update `docs/fips_discovery-guide.md` §1.1 to describe profiles; `amplifying-info/ARCHITECTURE.md` if it lists engine internals; `hygiene/PATCH_LOG.md`, `PATCH_LOG_BUG.md`, `RELEASE_NOTES.md`, `ROADMAP.md` (also fix the stale `R8` mention in the `v1.5.x` roadmap row: `R8` shipped in `v1.5.3`). | Docs reviewed; guide §4 commands run as written |

**Phase A definition of done**

- Normalized output for every golden is identical to `v1.5.3`.
- KestrelBridge counts match §5 P0.3; `v2.0.0` still `COMPLIANT (Clean Out-of-Band Audit)` through `./grc scan --host-only` and `./grc report`.
- `fips_discovery.py` no longer contains any language source scanner; `WorkspaceCryptoScanner` only walks, dispatches, counts, and runs platform scanners.
- `./grc test all` passes, including the new parity and profile tests.

---

## 7. Phase B — Profile capabilities (`v1.6.0`)

Each step again ends with the parity gate, but goldens are **allowed to change** from B3 on. Every golden change must be regenerated deliberately (`fips_parity.py capture`) and explained, finding by finding, in the step's commit message and in the `v1.6.0` release notes.

### B1. JSON rule packs (still parity)

- Create `rules/profiles/{go,java,node,python}.json`, each with a `catalog_metadata` block (`title`, `version`, `last_updated`, `language`) so `get_catalog_descriptor()` picks up version and date.
- Move the **table-shaped** detectors (regex → asset name / API / purpose / mode / key size / curve capture) into `asset_patterns`. Go is the pilot: most of `_scan_go` is already this shape.
- Keep conditional logic in the profile's Python module. Examples: Go `//go:debug` must be read **before** comment stripping; the Go `math/rand` rule fires only when `crypto/rand` is absent and the line names a security variable; the whole Python AST visitor.
- Add a shared, generic pattern runner in `base.py`. Precompile all regexes at load; reject a pack with an invalid regex or unknown field (fail fast, exit 1, clear message).
- Add a schema check for rule packs (hand-written validator in `grc_common.py`, consistent with `validate_finding_envelope`).
- Packs must **not** redefine dependency manifests or ecosystem names. Manifest file names come from `crypto_lib_scan.DependencyExtractor.PARSERS`, and ecosystem groupings from the shared alias map (§9, K1). A pack may refer to them by name; the loader rejects unknown names.
- Every pattern needs a should-match and should-not-match sample in `testing/test_fips_profiles.py`.
- **Acceptance:** goldens unchanged.

### B2. Profile packs in provenance

- Append one descriptor per loaded profile pack to `engine.catalogs` in `build_envelope()` (~3013). The schema already allows any number of `{path, version, sha256, last_updated}` entries, so no schema change is needed.
- `fips_provenance.json` picks them up through `build_provenance()`.
- Add `--profiles-dir` (default `rules/profiles/`) alongside `--policy` / `--cmvp-catalog` / `--crypto-catalog`.
- **Acceptance:** goldens differ **only** by the added `engine.catalogs` entries (update normalizer or goldens accordingly); `./grc report` still ingests the envelope.

### B3. Language deploy hooks

Move language-specific signal extraction out of the shared deploy scanners into profiles, without moving the scanners themselves:

- `LanguageProfile.scan_deploy_line(ctx, file_kind, rel, idx, line)` is called by the core `_scan_dockerfile` and `_scan_yaml_config` for each line.
- Go profile owns `GODEBUG`/`GOFIPS140` env lines and `go_boringcrypto_enabled`.
- Node profile owns `--force-fips` / `--enable-fips` / `NODE_OPTIONS`.
- Python profile owns `dockerfile_python_system_openssl` / `dockerfile_python_pypi_wheel` (the H7 linkage checks).
- The core keeps base-image detection (`dockerfile_base_image`) and component scoping.
- **Acceptance:** goldens unchanged (this is still a move). Signal dicts keep the same `kind`, `path`, `line`, `snippet` values.

### B4. Per-language reporting

- Add a "Languages assessed" section to `fips_assessment.md` and the terminal preview: one row per profile that saw files, with file count, approved-mode evidence found (e.g. "Java: BC-FIPS approved-only ✓"), and FAIL / NEEDS_REVIEW / CANNOT_DETERMINE / PASS counts attributed by `CryptoAssetRecord.language` or signal kind.
- Machine-readable form: add an optional `scope.languages` array to the envelope. `rules/finding_schema.json` sets `additionalProperties: false` on `scope` and on `scope.files_inspected`, so this requires a **schema bump to `1.1.0`** in `rules/finding_schema.json` (authoritative; `security-reviews/finding_schema.json` is the older draft copy), the matching change in `grc_common.validate_finding_envelope`, and a check that `grc_reporter.py` tolerates the new key. Keep `files_inspected` keys unchanged (`python`, `polyglot_source`, …) so the reporter's empty-workspace logic (`scanner_files_inspected`, ~1361–1372) is untouched.
- **Acceptance:** report sections present for all three KestrelBridge tags; envelope validates; `./grc report` posture unchanged.

### B5. New checks per flagship profile (candidates — owner approves the list before work starts)

Each approved check needs: a rule entry (JSON or profile code), a should-match / should-not-match unit test, a GRC-xTEST fixture, and a written golden update. Before adding, grep the existing scanners: some may already be covered.

| Profile | Candidate check | Notes |
|---|---|---|
| **Go** | `go.mod` `go` directive below 1.24 while `fips140`/`GOFIPS140` settings are present | Go's native FIPS 140-3 module settings arrived in Go 1.24. |
| **Go** | `GOFIPS140=<version>` at build time recorded as approved-mode intent | Treat as **intent only**; validation status must come from `cmvp_catalog.json`. Do not add a certificate for the Go module without verifying it on the NIST CMVP site. |
| **Java** | `java.security` provider order: BCFIPS not first, or the standard `BC` provider registered alongside it | Signal emitted from core `_scan_java_security`; evaluation rule lives in the Java profile. |
| **Java** | `org.bouncycastle.fips.approved_only=true` system property or `CryptoServicesRegistrar.setApprovedOnlyMode(true)` | Approved-only mode evidence. |
| **Node** | `--force-fips` / `--enable-fips` in `package.json` `scripts` or `NODE_OPTIONS` | Today only `crypto.setFips` in source and Dockerfile lines are seen. |
| **Node** | `OPENSSL_CONF` pointing at a config that activates `fips_sect` | Link to the core `openssl.cnf` result. |
| **Python** | `--no-binary cryptography` / `PIP_NO_BINARY` declared in `requirements*.txt` or `pip.conf`, not only in Dockerfiles | Extends the H7 linkage evidence. |

Expected effect: KestrelBridge counts **may change**. `v2.0.0` must remain `COMPLIANT (Clean Out-of-Band Audit)` — if a new check would fail `v2.0.0`, stop and raise it with the owner (it is either a real gap in the fixture, to be fixed in GRC-xTEST, or a bad rule).

### B6. Release `v1.6.0`

- `ENGINE_VERSION = "1.6.0"`; update the guide's baseline table if counts changed (`docs/fips_discovery-guide.md` §4.4.3) and document `--profiles-dir`, the languages section, and profile packs.
- GRC-xTEST `v1.6.x`: new fixtures from B5; KestrelBridge expected counts.
- GRC-xBOT `v1.6.x`: show the per-language summary in the `fips` playbook output; no routing change is needed (one engine).
- Patch logs, release notes, roadmap per `hygiene/RELEASING.md`.

---

## 8. Phase C — Move remaining non-core code out of `fips_discovery.py` (`v1.6.1`)

**Goal:** after Phase C, `fips_discovery.py` holds only the CLI, the `FIPSAssessmentEngine` run loop, and the language-independent evaluation that decides verdicts (platform approved-mode evidence, algorithm policy, CMVP/dependency evaluation, component scoping, finding construction, envelope validation). Everything else lives in a module with one job. See the migration map in §3.4.

**Rules for every Phase C step**

- Output identical to the `v1.6.0` goldens (parity gate), apart from `engine.version`.
- Each step is one commit and moves code without rewriting it. Fixes found along the way go in separate commits with their own tests.
- Names used by tests or other scripts keep working through re-exports from `fips_discovery.py`: `FIPSAssessmentEngine`, `load_cmvp_catalog`, `check_cmvp_staleness`, `_next_available_evidence_dir`, and the engine methods `run`, `write_deliverables`, `build_assessment_markdown` (called in `testing/test_fips_phases_2_5.py` and `testing/test_code_review_regressions.py`). Keep the other `build_*` engine methods as one-line delegates as well.
- **Import direction** (no cycles): `fips_discovery` → `fips_workspace`, `fips_catalogs`, `fips_deliverables`, `fips_profiles`; `fips_workspace` → `fips_profiles`; `fips_profiles` → `fips_profiles.base`, `grc_common`; `fips_catalogs` → `grc_common`, `crypto_lib_scan` (alias map only, see K1). Nothing imports `fips_discovery` except tests and the CLI. Add a test that imports each module on its own in a fresh interpreter.
- These are **modules, not engines.** Engine counts in docs and GRC-xBOT stay as they are (see R7 in §10).

### C0. Re-baseline

Capture goldens from the `v1.6.0` tag with `testing/fips_parity.py capture` (all six KestrelBridge targets, the synthetic polyglot fixture, and the B5 fixtures). These are the Phase C parity baseline.

### C1. Per-language evaluation → profiles

- Add to `LanguageProfile`:
  - `signal_kinds: FrozenSet[str]` — the `config_signals` kinds the profile owns (for example the Go profile owns `go_fips_enabled`, `go_fips_disabled`, `go_boringcrypto_enabled`).
  - `evaluate_signal(api, sig) -> None` — receives one signal dict and records mode flags / findings through `api`.
  - `dependency_rules(api, mapping, scoped_flags, scoped_evid_by_flag, ...)` — optional; for the language-specific branches in `_evaluate_dependencies_and_cmvp`.
- `api` is a narrow `EvaluationAPI` object built by the engine. It exposes only `record_mode_flag(flag, tag, path)` (wraps `_record_mode_flag`), `add_finding(...)` (wraps `_add_finding`), and read-only access to the loaded policy and catalogs. Profiles must not reach into the engine directly.
- Move each language branch of `_evaluate_config_signals` into its owner profile: Java (1954–1990), Python (1991–2009 and the Dockerfile linkage flags at 2126–2127), Go (2010–2043), Node (2044–2076), Rust (2077–2092), .NET (2093–2125). Keep kernel, crypto-policy, OpenSSL, and base-image branches in the core.
- Keep the single pass over `config_signals` in the same order. For each signal: core kind → core branch; profile kind → owner's `evaluate_signal`; anything else → raise an internal error. A dropped signal must never fail silently.
- Move the pyca `cryptography` linkage branch (2712–2719) to the Python profile and the Java approved-mode conflict branch (2727–2729) to the Java profile via `dependency_rules`. The Java lines sit in the same `explicitly_disabled` block as the OpenSSL check (2724–2726), which stays in the core; the hook must set the same `explicitly_disabled` / `evid_tags` state. If a branch cannot move cleanly without changing its inputs, leave it in the core and note why in the commit message; do not reshape the CMVP evaluation to make it fit.
- Add a registry test: every signal kind that any scanner or profile can emit has exactly one owner.
- **Acceptance:** parity gate; the language branches no longer appear in `fips_discovery.py`.

### C2. `fips_catalogs.py`

- Move `load_algorithm_policy`, `load_cmvp_catalog`, `check_cmvp_staleness`, `verify_catalog_authenticity`, and the B1 profile-pack loader and validator.
- Turn `_match_cmvp_mapping` into a module function `match_cmvp_mapping(name, version, ecosystem, mappings)`; the engine keeps a one-line wrapper.
- Apply K3 (§9): FIPSDiscovery loads `crypto_catalog.json` strictly.
- **Acceptance:** parity gate; new tests for strict loading (missing file, invalid JSON, wrong shape → exit 1 with a clear message, nothing written).

### C3. `fips_deliverables.py`

- Move `build_cbom_cyclonedx`, `build_sarif`, `build_cmvp_mapping_markdown`, `build_assessment_markdown`, `build_provenance`, `build_terminal_preview`, and `write_deliverables` (including the `sha256sum` seal, 3469–3475).
- Builders take a read-only result object (envelope, assets, config signals, CMVP rows, mode flags, target metadata, catalog descriptors, staleness, CMVP integrity) instead of the engine, so a builder cannot change findings after evaluation.
- `build_envelope` **stays** in the engine because it owns schema validation (`validate_finding_envelope`).
- **Acceptance:** parity gate; `sha256sum` format and file list identical; `./grc report` ingests the package unchanged.

### C4. `fips_workspace.py`

- Move `WorkspaceCryptoScanner` (`__init__`, `scan`, `_dispatch_file`, `_read_text`) and the platform scanners `_scan_grub`, `_scan_crypto_policy`, `_scan_openssl_cnf`, `_scan_java_security`, `_scan_dockerfile`, `_scan_iac_hcl`, `_scan_shell`, `_scan_dotnet_config`, `_scan_nginx_conf`, `_scan_yaml_config`. Re-export `WorkspaceCryptoScanner` from `fips_discovery.py`.
- Move the Cargo `fips` feature registration from `FIPSAssessmentEngine.run()` (~1745–1767) to the Rust profile, called from the workspace scan.
- **Acceptance:** parity gate; `fips_discovery.py` contains no file-walking or file-parsing code.

### C5. Release `v1.6.1`

- `ENGINE_VERSION = "1.6.1"`.
- Update `amplifying-info/ARCHITECTURE.md` and `docs/fips_discovery-guide.md` §1 with the module layout and import direction.
- Patch logs, release notes, roadmap. No GRC-xTEST / GRC-xBOT change is needed for a patch (`RELEASING.md`, "Decoupled Patch Cadence").

**Phase C definition of done**

- Normalized output identical to `v1.6.0` for every golden; KestrelBridge `v2.0.0` still `COMPLIANT (Clean Out-of-Band Audit)`.
- `fips_discovery.py` ≈ 1,500–1,600 lines and contains no language-specific scanning or evaluation, no catalog loading, no deliverable rendering, and no file walking.
- Import-isolation and signal-ownership tests pass; `./grc test all` green.

---

## 9. `crypto_lib_scan.py` — what changes and what does not

**Short answer:** no change is needed for Phase A. Three small changes are needed later (K1–K3); one larger extraction is optional (K4). Its manifest parsers should **not** move into the language profiles.

**How FIPSDiscovery uses it today:** `fips_discovery.py` imports `SKIP_DIRS`, `CryptoScanner`, `DependencyExtractor`, and `load_crypto_catalog`, and reaches into two private members: `DependencyExtractor._resolve_parser` (in `_dispatch_file`, ~961) and `CryptoScanner._ECOSYSTEM_ALIASES` (in `_match_cmvp_mapping`, ~2858). `CryptoScanner.evaluate()` produces the library `status` / `fips_status` labels that `_evaluate_dependencies_and_cmvp` turns into findings.

**Why the parsers stay in `crypto_lib_scan.py`:** `crypto_lib_scan.py` is its own engine (CryptoScan: `./grc crypto`, `crypto_findings.json`, reporter rank 2). It only reads manifests and shared libraries; it does no source scanning. If the parsers (`DependencyExtractor`, lines 485–1065, plus `PARSERS` at 1068) moved into `fips_profiles/`, CryptoScan would either depend on FIPSDiscovery's profiles or keep a duplicate copy. Both are worse than today. Profiles use `DependencyExtractor` as the single manifest layer.

| Item | Change | Why | When | Acceptance |
|---|---|---|---|---|
| **K1** Public API | Add public `DependencyExtractor.resolve_parser(fname)` and move the alias map to `grc_common.ECOSYSTEM_ALIASES`; `CryptoScanner._ECOSYSTEM_ALIASES` and `_resolve_parser` stay as aliases. Switch `fips_discovery.py` / `fips_catalogs.py` / profiles to the public names. | Profiles and B1 packs need manifest names and ecosystem groups from one place; private-member access across engines breaks silently when CryptoScan is refactored. | With B1 (needed there), or C2 at the latest | CryptoScan and FIPS goldens unchanged |
| **K2** R5 label | For a version resolved to a Historical certificate, report `fips_status` as `HISTORICAL` (or `NOT_VALIDATED`) instead of `CAPABLE_IF_CONFIGURED`. `HISTORICAL` is not in `grc_common.VALID_FIPS_STATUSES` today, so either use `NOT_VALIDATED` or add the value there and in `rules/finding_schema.json`. | The B4 per-language section reuses this label; KestrelBridge `v1.0.0` would print a contradiction in the Java row. | Before B4 | v1.0.0 `bc-fips 1.0.2.5` line no longer says `CAPABLE_IF_CONFIGURED`; CryptoScan and FIPS goldens change only on that field, documented in the release notes |
| **K3** Strict catalog loading | Add `strict: bool = False` to `load_crypto_catalog`. FIPSDiscovery calls it with `strict=True`: a missing, unreadable, or wrongly shaped `crypto_catalog.json` exits 1 with a clear message. Standalone CryptoScan keeps the embedded fallback but says so in its output. | Today a broken catalog prints `[WARN]` and silently falls back to `EMBEDDED_CRYPTO_CATALOG` (lines 75–386), while `engine.catalogs` still records the SHA-256 of the file on disk. The sealed package would then name a catalog that was not used. (The embedded copy currently equals the JSON's 14 rules, and `test_code_review_regressions.py` line 402 already checks that.) | C2 | New strict-loading tests; goldens unchanged |
| **K4** Optional: shared dependency module | Move `DependencyExtractor`, `PARSERS`, `_LOCKFILE_BASENAMES`, `_CANONICAL_SCHEMA_ECOSYSTEM` (~455–1082, ≈ 600 lines) into `scripts/grc_dependencies.py`; `crypto_lib_scan.py` re-exports them. | FIPSDiscovery would stop importing from another engine for manifest parsing; `crypto_lib_scan.py` shrinks to ≈ 1,150 lines. | Owner decision; not before `v1.6.1` | `./grc crypto` goldens unchanged in all three formats |

**Not in scope for `crypto_lib_scan.py`:** source scanning, any import of `fips_profiles`, or changes to its CLI. Any change to `crypto_lib_scan.py` must pass the CryptoScan goldens captured in Phase 0 (`./grc crypto -w <ws> -f json`).

---

## 10. Open v3 review items and where they interact with this plan

Status from `hygiene/ROADMAP.md` (lines 28 and 39), `PATCH_LOG.md`, `RELEASE_NOTES.md`, and a code check on 2026-11-21: **R8 fixed in `v1.5.3`; R6 fixed in GRC-xMINI docs by `74a81f5` (GRC-xBOT docs not checked); R1–R5 and R7 open.** None blocks Phase A. They are noted here only where they get in the way.

| Item | Blocks? | Where it interacts | Action |
|---|---|---|---|
| **R1** (High) xBOT `<ts>_fips` overwrite | **Impedes verification** of Use Cases 3–4 | Running the xBOT `fips` playbook for two tags in the same second overwrote a sealed package during v3 testing. | During this work, verify via `./grc fips` / `./grc scan --host-only` (Use Cases 1–2). If you run xBOT, wait at least a second between runs and confirm a new folder per run. Fix R1 in GRC-xBOT; it can ship with the GRC-xBOT `v1.6.x` sync. |
| **R2** (Medium) empty workspace still writes and seals a package | No | Touches `main()` / `write_deliverables`, not the profile code. Phase B4's per-profile file counts give the data for R2 item 3 ("empty" vs "no assessable files among N"). | Optional: fix in `v1.5.4` as a separate commit **after** A9, with its own test, so parity diffs are not mixed with behavior change. Parity goldens use `-f json` / `--dry-run` and are not affected. |
| **R3** (Medium) invalid xBOT tag silently picks `v2.0.0` | Impedes verification | Mistyping a tag at the xBOT prompt audits the clean release and makes a parity check look like a regression (or hide one). | Use `./grc bundle restore -r <tag>` for all captures (§5). Fix in GRC-xBOT. |
| **R4** (Low) xBOT local-time folder names | No | — | Fix with R1. |
| **R5** (Low) `FAIL_HISTORICAL_FIPS (FIPS: CAPABLE_IF_CONFIGURED)` | **Impedes B4** | The per-language summary reuses `CryptoScanner` statuses; the contradictory label would appear in the new Java section for `bc-fips 1.0.2.5` (KestrelBridge `v1.0.0`). | Fix as K2 (§9) before B4. |
| **R6** (Medium) docs routing | No (GRC-xMINI part done) | — | Confirm GRC-xBOT `README.md` / `QUICK_REFERENCE.md` mention the `fips` workflow during the `v1.6.x` sync. |
| **R7** (Low) Priority 7 polish | No | Engine-count text ("8" vs "10") will be touched when docs describe profiles and the Phase C modules. | Do not describe profiles or Phase C modules as engines; keep the count of engines unchanged in A9/B6/C5 docs. |
| Owner decision: FIPS boundary severity (MEDIUM/90-day vs HIGH/30-day) | No | — | Unchanged by this work. |

---

## 11. Out of scope

- Splitting `FIPSDiscovery` into multiple engines or findings files.
- New languages beyond the seven already scanned.
- Binary/runtime evidence (e.g. inspecting compiled Go binaries for FIPS crypto symbols, live OpenSSL provider tests). If pursued later, that is a separate engine feeding FIPSDiscovery, not a profile.
- Changes to `cmvp_catalog.json` certificate content. Any certificate added for B5 must be verified on the NIST CMVP site first and goes through the normal catalog-update patch.
- R1–R4, R7 fixes beyond what §10 marks as needed (R5 is K2 in §9).

---

## 12. Reviewer checklist (owner sign-off per release)

**`v1.5.4`**
- [ ] Goldens captured from `v1.5.3` before the first code change (commit order shows it).
- [ ] Every Phase A commit passed the parity gate (zero normalized diffs).
- [ ] KestrelBridge 31/0/0/1, 6/2/1/17, 0/0/0/31; `v2.0.0` `COMPLIANT (Clean Out-of-Band Audit)`.
- [ ] `./grc test all` green; new parity and profile tests present.
- [ ] Docs and ledgers updated; stale `R8` roadmap mention fixed.

**`v1.6.0`**
- [ ] B1–B3 landed with unchanged goldens (apart from B2 catalog entries).
- [ ] Each B5 check approved by the owner, tested, fixture-backed, and its golden diff explained.
- [ ] Schema `1.1.0` validates; reporter output and posture unchanged for KestrelBridge.
- [ ] R5 fixed before the per-language section shipped.
- [ ] GRC-xTEST and GRC-xBOT on `v1.6.x`; GRC-xCLOUD bump decided.
- [ ] K1 (public `crypto_lib_scan` API) landed with B1; K2 (R5) landed before B4.

**`v1.6.1`**
- [ ] Goldens re-captured from the `v1.6.0` tag before the first Phase C commit.
- [ ] Every C1–C4 commit passed the parity gate; each commit moves code without rewriting it.
- [ ] Signal-ownership and import-isolation tests pass.
- [ ] K3 strict catalog loading tested; CryptoScan goldens unchanged.
- [ ] `fips_discovery.py` matches the §3.4 end state; ARCHITECTURE.md and the guide describe the modules.
