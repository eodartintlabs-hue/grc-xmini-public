# GRC-x Suite Test — Use Case 3: Workstation Bundle Processed in xCLOUD (GKE) via GRC-xBOT (`security-reviews/grcx-suite_test-uc3_plan.md`)

> **Audience**: Owner (Byron Turner) for decisions; Antigravity for the detailed runbook, manifests, and fixes.
> **Level**: General overview. This plan says *what* the use case must prove and *where the gaps are*.
> **Target application**: Online Boutique at the tag and commit pinned in [UC1](grcx-suite_test-uc1_plan.md) §4.
> **Baseline**: `GRC-xMINI v1.6.1 — Zama` @ `aa59677`. GRC-xBOT and GRC-xCLOUD versions recorded in UC1 preparation.
> **Series**: [UC1](grcx-suite_test-uc1_plan.md) → [UC2](grcx-suite_test-uc2_plan.md) → UC3 (this doc) → [UC4](grcx-suite_test-uc4_plan.md) → [UC5](grcx-suite_test-uc5_plan.md)
> **Depends on**: UC1 reference result; UC2 bundle procedure.
> **Date**: 2026-11-22

---

## 1. Story

The analyst bundles the application on their workstation and uses GRC-xBOT to send the bundle to GRC-xCLOUD running in Google Kubernetes Engine (GKE). xCLOUD processes it and GRC-xBOT pulls the evidence back.

This use case also **stands up the GKE platform** that UC4 and UC5 reuse.

## 2. Flow

```mermaid
flowchart LR
  subgraph WS[Workstation]
    BN[Bundle + SHA-256<br/>from UC2 procedure]
    BOT[GRC-xBOT]
  end
  subgraph GKE[GKE: grc-xcloud namespace]
    API[xCLOUD API<br/>private endpoint]
    INTAKE[(Intake store)]
    STAGES[Verify → Restore → Scan → Report<br/>scan stage: no egress]
    EVID[(Evidence store)]
  end
  BN --> BOT -->|"upload + submit<br/>--bundle-uri pvc://intake/... --ref tag"| API
  API --> INTAKE --> STAGES --> EVID
  EVID -->|pull evidence| BOT
```

1. Create the bundle as in UC2 (unique file name per run).
2. GRC-xBOT uploads it to xCLOUD intake and submits the run with the pinned `--ref`, passing the expected SHA-256.
3. xCLOUD runs its stage Jobs; evidence is written to the cloud evidence store.
4. GRC-xBOT retrieves the evidence package to the workstation.
5. Normalize and compare against the UC1 reference.
6. Clean up the intake copy and the local bundle.

## 3. What it proves

| Check | Pass condition |
|---|---|
| **S1** | Commit and bundle SHA-256 identical on the workstation, in intake, and in provenance. |
| **S2** | Normalized FIPS findings identical to UC1. |
| **S3** | Seal verifies after retrieval; repeat runs do not overwrite each other in intake or evidence. |
| **S4** | Provenance shows `checksum_status` verified. |
| **S5** | The scan stage has **no network egress** on GKE, proven by a probe that is expected to fail and does. |
| **S6** | Intake copy, Job workspaces, and local bundle removed after the run. |
| **S7** | GRC-xBOT does not change any verdict; any AI-written text is labeled `[AI-DRAFT — REQUIRES ISSO/ENGINEER REVIEW]`. |

## 4. Prerequisites — open GRC-xCLOUD findings

From the 2026-11-17 GRC-xCLOUD Demo 1 dry-run notes. **Re-check each before starting**; some may be fixed.

| ID | Issue | Blocks |
|---|---|---|
| **DR3-M1** | GRC-xBOT never sends `expected_sha256`, so provenance shows `NOT_CHECKED`. | S4 |
| **DR2-L1** | `--pull-evidence` ignored. | Retrieval step |
| **DR2-H1** | The egress test cannot fail on the owner's cluster. | S5 |
| **DR2-M1** | `status` auto-upload overwrites a same-named intake bundle. | S3 on repeat runs (work around with unique names) |
| **XC-H1** | Scanner isolation: NetworkPolicy and Workload Identity are Pod-wide, so stages sharing one Pod share policy. | S5 |
| **XC-M8** | Single shared bearer token, no audit logging. | Not blocking UC3; **required for UC5** |

## 5. GKE platform (built here, reused by UC4 and UC5)

Antigravity designs and documents:

- Cluster mode (Autopilot vs Standard) with **NetworkPolicy enforcement confirmed** for the xCLOUD design.
- Workload Identity for stage service accounts; least privilege per stage.
- Private images in Artifact Registry.
- **Private API endpoint** for xCLOUD — no public load balancer.
- Storage classes for intake and evidence volumes.
- Budget alerts and a scale-to-zero / teardown procedure.

## 6. Owner decisions

| # | Decision | Suggested default |
|---|---|---|
| **D2** | GCP project, region, and GKE mode. | One dedicated project; whichever GKE mode Antigravity confirms enforces NetworkPolicy for the xCLOUD design. |
| **D6** | Which open xCLOUD findings to fix before UC3 vs work around. | Fix DR3-M1, DR2-L1, DR2-H1 (and XC-H1 if the egress probe shows it matters); work around DR2-M1 with unique names; schedule XC-M8 before UC5. |

## 7. Out of scope

- Artifactory and GitHub-side bundling (UC4).
- Agent-driven runs (UC5).
- Running real vendor bundles in GKE.

## 8. Deliverables

1. Antigravity's detailed UC3 runbook, GKE/xCLOUD manifests, and fixes for the findings chosen in D6.
2. Egress-probe evidence (expected failure).
3. Normalized result and UC1-vs-UC3 comparison.
4. UC3 results note with findings (ID, severity, required change, acceptance) and the teardown record.
