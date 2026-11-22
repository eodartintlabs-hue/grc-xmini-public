# GRC-x Suite Test — Use Case 2: Bundle from GitHub.com to the Workstation (`security-reviews/grcx-suite_test-uc2_plan.md`)

> **Audience**: Owner (Byron Turner) for decisions; Antigravity for the detailed runbook and implementation.
> **Level**: General overview. This plan says *what* the use case must prove and *where the gaps are*.
> **Target application**: [`GoogleCloudPlatform/microservices-demo`](https://github.com/GoogleCloudPlatform/microservices-demo) ("Online Boutique"), at the tag and commit pinned in [UC1](grcx-suite_test-uc1_plan.md) §4.
> **Baseline**: `GRC-xMINI v1.6.1 — Zama` @ `aa59677`.
> **Series**: [UC1](grcx-suite_test-uc1_plan.md) → UC2 (this doc) → [UC3](grcx-suite_test-uc3_plan.md) → [UC4](grcx-suite_test-uc4_plan.md) → [UC5](grcx-suite_test-uc5_plan.md)
> **Depends on**: UC1 reference result.
> **Date**: 2026-11-22

---

## 1. Story

The analyst receives the application as a Git bundle — the way a vendor delivery arrives — and processes it on their workstation with GRC-xMINI's bundle intake.

## 2. Flow

```mermaid
flowchart LR
  GH[(GitHub.com)] -->|"git clone --mirror"| MR[Mirror repo]
  MR -->|"git bundle create --all"| BN[online-boutique.bundle<br/>+ SHA-256]
  BN -->|grc bundle verify| V[Verified]
  V -->|"grc bundle restore -r tag --read-only"| WS[Ephemeral workspace]
  WS -->|"grc scan --host-only"| PKG[(Sealed package)]
  PKG -->|normalize + compare| CMP{Matches UC1?}
```

1. `git clone --mirror` the repository; `git bundle create <name>.bundle --all` (keeps all tags).
2. Record the bundle's SHA-256 immediately after creation.
3. `./grc bundle verify <bundle>`.
4. `./grc bundle restore <bundle> -w ./ephemeral_ob -r <pinned tag> -f --read-only`.
5. Same scans as UC1 (`--dry-run`, then `scan --host-only` or `scan all`).
6. Normalize and compare against the UC1 reference result.
7. `./grc bundle clean -w ./ephemeral_ob`; remove the mirror and bundle.

## 3. What it proves

| Check | Pass condition |
|---|---|
| **S1** | The commit restored from the bundle equals the pinned commit; the bundle SHA-256 recorded at creation equals the one recorded in provenance. |
| **S2** | Normalized FIPS findings are identical to the UC1 reference; only target/provenance fields differ. |
| **S3** | Seal verifies; folder is named `<UTC>_<bundle-stem>@<ref>`; no overwrite of earlier runs. |
| **S4** | Provenance shows `checksum_status` verified, not `NOT_CHECKED`. |
| **S6** | Workspace, mirror, and bundle removed; only the evidence package remains. |

Also exercised: hardened restore (`core.hooksPath=/dev/null`, `protocol.file.allow=never`, `GIT_LFS_SKIP_SMUDGE=1`), multi-tag `-r` selection, and `bundle_provenance.json` handling on a real-world bundle.

## 4. Gaps

- **No `bundle create` in GRC-xMINI.** `grc_bundle.py` has `restore`, `verify`, and `clean` only. GitHub URL intake (`GRC_GITHUB_HOSTS`) is on the `v1.7.x` roadmap. For this test the bundle is made with plain `git` (decision D3).
- **Expected digest.** Antigravity must confirm how the recorded SHA-256 is passed to `bundle verify` / `restore` so provenance is verified rather than `NOT_CHECKED`. If there is no way to pass it, that is a finding for this use case.

## 5. Owner decisions

| # | Decision | Suggested default |
|---|---|---|
| **D3** | Build a `./grc bundle create` / GitHub intake helper before UC2, or use plain `git` now. | Plain `git` for the smoke test; log the gap against `v1.7.x` GitHub intake. |

## 6. Out of scope

- Implementing `v1.7.x` GitHub URL intake.
- Bundles from sources other than the pinned public repository.

## 7. Deliverables

1. Antigravity's detailed UC2 runbook.
2. Bundle SHA-256 record, normalized result, and UC1-vs-UC2 comparison.
3. UC2 results note with any findings (ID, severity, required change, acceptance).
