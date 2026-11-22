# GRC-x Suite Test — Use Case 1: Local Workstation Scan (`security-reviews/grcx-suite_test-uc1_plan.md`)

> **Audience**: Owner (Byron Turner) for decisions; Antigravity for the detailed runbook and implementation.
> **Level**: General overview. This plan says *what* the use case must prove and *where the gaps are*.
> **Target application**: [`GoogleCloudPlatform/microservices-demo`](https://github.com/GoogleCloudPlatform/microservices-demo) ("Online Boutique").
> **Baseline**: `GRC-xMINI v1.6.1 — Zama` @ `aa59677` (schema `1.1.0`, language profiles, Go CMVP `#5247`).
> **Series**: UC1 (this doc) → [UC2](grcx-suite_test-uc2_plan.md) → [UC3](grcx-suite_test-uc3_plan.md) → [UC4](grcx-suite_test-uc4_plan.md) → [UC5](grcx-suite_test-uc5_plan.md)
> **Date**: 2026-11-22

---

## 1. Story

The analyst already has the application checked out on their workstation and scans it in place with GRC-xMINI. No bundle, no cloud, no co-pilot.

## 2. Why Online Boutique

- **Polyglot.** Five languages — Go, Java, .NET (C#), Node.js, Python — so one target exercises all four flagship FIPS profiles plus the .NET basic profile.
- **Deployment surfaces.** Dockerfiles, Kubernetes manifests, Kustomize, Helm, and Terraform feed the deploy/IaC scanners and profile deploy hooks.
- **Not FIPS-configured.** Expect mostly `FAIL` / `NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY` and a non-`COMPLIANT` posture. That is the point: a realistic "ordinary commercial app" and the first real-world false-positive test of the profiles. KestrelBridge `v2.0.0` remains the clean reference.
- **Public data.** Safe to process anywhere, including the cloud paths in UC3–UC5.

## 3. Role in the series

UC1 produces the **reference result**. UC2–UC5 each process the **same commit** by a different route and must produce the same normalized FIPS findings. This doc also owns the series-wide preparation (§4).

## 4. Preparation (series-wide, done once)

1. **Pin the target (decision D1).** Choose one Online Boutique release tag; record the tag and its full commit SHA in the results folder. Every later use case uses exactly this commit.
2. **Record versions.** GRC-xMINI, GRC-xBOT, GRC-xTEST, and GRC-xCLOUD versions/commits, plus Python and git versions on the workstation.
3. **Create the results folder** for the series (Antigravity to choose the location, e.g. under `testing/`), with one sub-folder per use case.
4. **Normalization tool.** Use `testing/fips_parity.py` normalization so results from different routes can be compared byte-for-byte.

## 5. Flow

```mermaid
flowchart LR
  GH[(GitHub.com)] -->|git clone, pinned tag| LC[Local checkout]
  LC -->|"grc fips --dry-run"| PRE[Preview counts]
  LC -->|"grc scan --host-only"| PKG[(Sealed package<br/>artifacts/pick-up/)]
  PKG -->|normalize| REF[Reference result]
```

1. `git clone` the repository and check out the pinned tag (scratch location, not inside GRC-xMINI).
2. `./grc fips -w <checkout> --dry-run` — preview counts, nothing written.
3. `./grc scan --host-only -w <checkout>` — or `./grc scan all` if Docker Desktop is running.
4. Review the package in `artifacts/pick-up/`; verify the `sha256sum` seal.
5. Save the normalized `fips_findings.json` as the **reference result**.
6. Remove the scratch checkout.

## 6. What it proves

| Check | Pass condition |
|---|---|
| **S2 (reference)** | A normalized reference result exists for the pinned commit and is reproducible: a second UC1 run on the same commit gives identical normalized output. |
| **S3** | The package's `sha256sum` seal verifies; a second run creates a new folder and does not overwrite the first. |
| **S6** | The scratch checkout is removed; nothing is left inside the GRC-xMINI tree except the evidence package. |
| **Profiles** | Every language profile reports files inspected (Go, Java, C#, Node.js, Python); no surface reports 0 unexpectedly. |

## 7. Watch for

- **False positives** in the Go/Java/Node lexical rules on real code. Record each confirmed one as a GRC-xTEST fixture plus a should-not-match test. **Do not change rules mid-run**; fixes go into a normal patch afterwards.
- **Target identity without a bundle.** With no `bundle_provenance.json`, check what target identifier and commit the package records (see the R8 trust note in `KESTRELBRIDGE_FIPS_REVIEW_v3.md`).
- **Large or generated files** (vendored code, lockfiles, minified JS) and how the 4 MB read cap affects coverage.

## 8. Gaps

None expected. Any gap found here blocks the rest of the series and is fixed first.

## 9. Owner decisions

| # | Decision | Suggested default |
|---|---|---|
| **D1** | Which Online Boutique tag to pin for the whole series. | Latest release tag at preparation time; record its SHA. |

## 10. Out of scope

- Making Online Boutique FIPS-compliant or tuning rules to suit it during the run.
- Deploying or running Online Boutique itself (only its source is assessed).

## 11. Deliverables

1. Antigravity's detailed UC1 runbook.
2. Pinned tag + commit SHA, version record, and the normalized reference result.
3. UC1 results note: counts, false-positive list, any findings (ID, severity, required change, acceptance).
