# FIPS & CryptoScan Parity Goldens (v1.6.0 Baseline)

This directory contains deterministic baseline golden artifacts captured using `testing/fips_parity.py` prior to the Phase 1-3 modular engine refactor and re-baselined for GRC-xMINI `v1.6.0` (Zama).

Each golden target directory captures 9 normalized artifacts:
- `fips_findings.json` (`./grc fips -f json`)
- `cbom.cdx.json` (`./grc fips -f cbom`)
- `fips_findings.sarif` (`./grc fips -f sarif`)
- `cmvp_mapping.md` (`./grc fips -f cmvp`)
- `fips_assessment.md` (`./grc fips -f markdown`)
- `terminal_preview.txt` (`./grc fips --dry-run`)
- `fips_provenance.json` (`./grc fips -e <tmp_ev>` full `write_deliverables()` run)
- `deliverables_meta.json` (7-file deliverable manifest, live `sha256sum` digest verification, and CLI exit codes)
- `crypto_findings.json` (`./grc crypto -f json`)

## Baseline Targets and Determination Counts (v1.6.0)

| Target | FAIL | NEEDS_REVIEW | CANNOT_DETERMINE_STATICALLY | PASS | Total Findings | files_inspected.total |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `kestrelbridge-fips@v1.0.0` | 31 | 0 | 0 | 1 | 32 | 22 |
| `kestrelbridge-fips@v1.5.0` | 6 | 2 | 1 | 17 | 26 | 21 |
| `kestrelbridge-fips@v2.0.0` | 0 | 0 | 0 | 31 | 31 | 23 |
| `kestrelbridge-v1.0.0` | 31 | 0 | 0 | 1 | 32 | 22 |
| `kestrelbridge-v1.5.0` | 6 | 2 | 1 | 17 | 26 | 21 |
| `kestrelbridge-v2.0.0` | 0 | 0 | 0 | 31 | 31 | 23 |
| `synthetic-polyglot` | 15 | 1 | 0 | 42 | 58 | 29 |
| `xtest-b5-positive` | 0 | 0 | 0 | 41 | 41 | 19 |
| `xtest-b5-negative` | 34 | 3 | 0 | 0 | 37 | 17 |

### Detailed Target Breakdown

#### 1. `kestrelbridge-fips@v1.0.0` & `kestrelbridge-v1.0.0`
- **Bundle**: `kestrelbridge-fips.bundle` (tag `v1.0.0`) and standalone `kestrelbridge-v1.0.0.bundle`
- **Commit**: `03b0865e80217c9e86fab131902399a04ceeeaf1`
- **Determination Counts**: 31 FAIL / 0 NEEDS_REVIEW / 0 CANNOT_DETERMINE_STATICALLY / 1 PASS
- **Files Inspected**: Total 22 (workspace files: 28; python: 6, polyglot_source: 3, manifests: 4, deploy_iac: 5, os_config: 4)

#### 2. `kestrelbridge-fips@v1.5.0` & `kestrelbridge-v1.5.0`
- **Bundle**: `kestrelbridge-fips.bundle` (tag `v1.5.0`) and standalone `kestrelbridge-v1.5.0.bundle`
- **Commit**: `636d72e7` (fips) / `45d656c9` (standalone)
- **Determination Counts**: 6 FAIL / 2 NEEDS_REVIEW / 1 CANNOT_DETERMINE_STATICALLY / 17 PASS
- **Files Inspected**: Total 21 (workspace files: 22; python: 7, polyglot_source: 3, manifests: 4, deploy_iac: 5, os_config: 2)

#### 3. `kestrelbridge-fips@v2.0.0` & `kestrelbridge-v2.0.0`
- **Bundle**: `kestrelbridge-fips.bundle` (tag `v2.0.0`) and standalone `kestrelbridge-v2.0.0.bundle`
- **Commit**: `02336a30` (fips) / `0dde61d5` (standalone)
- **Determination Counts**: 0 FAIL / 0 NEEDS_REVIEW / 0 CANNOT_DETERMINE_STATICALLY / 31 PASS
- **Files Inspected**: Total 23 (workspace files: 24; python: 7, polyglot_source: 3, manifests: 4, deploy_iac: 5, os_config: 4)

#### 4. `synthetic-polyglot`
- **Generated via**: `scripts/grc_fixtures.py::create_fips_polyglot_parity_fixture`
- **Commit**: `0000000000000000000000000000000000000000` (`synthetic-polyglot-parity` @ `v1.0.0`)
- **Determination Counts**: 15 FAIL / 1 NEEDS_REVIEW / 0 CANNOT_DETERMINE_STATICALLY / 42 PASS
- **Files Inspected**: Total 29 (workspace files: 30; python: 3, polyglot_source: 8, manifests: 6, deploy_iac: 8, os_config: 4)

#### 5. `xtest-b5-positive`
- **Directory**: `GRC-xTEST/fips-fixtures/positive`
- **Determination Counts**: 0 FAIL / 0 NEEDS_REVIEW / 0 CANNOT_DETERMINE_STATICALLY / 41 PASS
- **Files Inspected**: Total 19 (workspace files: 19; python: 1, polyglot_source: 6, manifests: 6, deploy_iac: 1, os_config: 5)

#### 6. `xtest-b5-negative`
- **Directory**: `GRC-xTEST/fips-fixtures/negative`
- **Determination Counts**: 34 FAIL / 3 NEEDS_REVIEW / 0 CANNOT_DETERMINE_STATICALLY / 0 PASS
- **Files Inspected**: Total 17 (workspace files: 17; python: 1, polyglot_source: 6, manifests: 4, deploy_iac: 2, os_config: 4)

## Parity Verification

All 9 targets were verified with `testing/fips_parity.py compare`, achieving 0 diffs across all 9 parity artifacts per target.
