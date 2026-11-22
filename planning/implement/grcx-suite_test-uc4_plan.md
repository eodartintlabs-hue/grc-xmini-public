# GRC-x Suite Test — Use Case 4: GitHub.com → Artifactory OSS (GKE) → xCLOUD (GKE) (`security-reviews/grcx-suite_test-uc4_plan.md`)

> **Audience**: Owner (Byron Turner) for decisions; Antigravity for the detailed runbook, manifests, and new components.
> **Level**: General overview. This plan says *what* the use case must prove and *where the gaps are*.
> **Target application**: Online Boutique at the tag and commit pinned in [UC1](grcx-suite_test-uc1_plan.md) §4.
> **Baseline**: `GRC-xMINI v1.6.1 — Zama` @ `aa59677`; GRC-xBOT and GRC-xCLOUD as recorded in UC1 preparation.
> **Series**: [UC1](grcx-suite_test-uc1_plan.md) → [UC2](grcx-suite_test-uc2_plan.md) → [UC3](grcx-suite_test-uc3_plan.md) → UC4 (this doc) → [UC5](grcx-suite_test-uc5_plan.md)
> **Depends on**: UC1 reference result; UC3 GKE platform and xCLOUD deployment.
> **Date**: 2026-11-22

---

## 1. Story

An organization stages incoming software in an artifact repository before review. The application is pulled from GitHub.com, bundled, stored in Artifactory OSS running in GKE, and handed from there to GRC-xCLOUD in the same cluster for processing.

## 2. Flow

```mermaid
flowchart LR
  GH[(GitHub.com)]
  subgraph GKE[GKE cluster]
    subgraph NSX[grc-xcloud namespace]
      BUNDLER[Bundler job<br/>NEW]
      INTAKE[(Intake store)]
      STAGES[Verify → Restore → Scan → Report<br/>scan stage: no egress]
      EVID[(Evidence store)]
    end
    subgraph NSA[artifactory namespace]
      ART[(Artifactory OSS<br/>Generic repo)]
    end
  end
  USER[User via GRC-xBOT or CLI] -->|trigger| BUNDLER
  GH -->|clone pinned tag| BUNDLER
  BUNDLER -->|bundle + SHA-256| ART
  ART -->|fetch by digest<br/>NEW intake source| INTAKE
  INTAKE --> STAGES --> EVID
  EVID -->|pull evidence| USER
```

1. The user triggers a run (through GRC-xBOT or a CLI) naming the repository and pinned tag.
2. The **bundler job** clones the pinned tag from GitHub, creates the bundle, and computes its SHA-256.
3. The bundler uploads the bundle and its digest to an Artifactory **Generic** repository.
4. xCLOUD fetches the bundle from Artifactory into intake, pinned to that digest.
5. Same xCLOUD pipeline as UC3; the user retrieves the evidence.
6. Normalize and compare against the UC1 reference.
7. Clean up the intake copy; apply a retention rule to the Artifactory copy.

## 3. What it proves

| Check | Pass condition |
|---|---|
| **S1** | Commit and bundle SHA-256 identical at every hop: bundler → Artifactory → intake → provenance. |
| **S2** | Normalized FIPS findings identical to UC1. |
| **S3** | Seal verifies; no overwrite in Artifactory, intake, or evidence on repeat runs. |
| **S4** | Provenance shows `checksum_status` verified against the bundler's digest. |
| **S5** | Only the bundler (to GitHub and Artifactory) and the intake fetch (to Artifactory) have egress; the scan stage has none. Proven by expected-to-fail probes. |
| **S6** | Intake copy and bundler workspace removed; Artifactory retention applied. |

## 4. Key design facts

- **Artifactory does not make Git bundles.** It stores and serves artifacts. A separate component must clone and bundle. This **bundler job does not exist** in the Quartet today.
- **Artifactory OSS supports Generic repositories**, but its REST API is smaller than Pro's. Before committing to this design, Antigravity confirms the upload, download, checksum, and property endpoints the flow needs are available in OSS.
- **xCLOUD intake currently accepts `pvc://intake/...`.** Fetching from Artifactory needs a **new intake source** (e.g. an Artifactory `https://` URL plus digest pinning), with egress allowed **only** from the intake stage to the Artifactory service.
- **Credentials:** separate, least-privilege credentials for bundler → Artifactory (write) and xCLOUD → Artifactory (read). Neither is the xCLOUD API token.
- **Artifactory OSS needs its own database and storage** in the cluster. Size it, and include it in budget alerts and teardown.

## 5. Gaps

1. Bundler job (design, image, egress policy, credentials).
2. xCLOUD Artifactory intake source with digest pinning.
3. Artifactory OSS deployment (Helm), Generic repository, retention rule.
4. Trigger path from GRC-xBOT or a CLI.

## 6. Owner decisions

| # | Decision | Suggested default |
|---|---|---|
| **D4** | Where the bundler lives: a new xCLOUD "stage 0", or a separate job/service outside xCLOUD. | Separate job in the xCLOUD namespace with its own egress policy (GitHub + Artifactory only), so the xCLOUD scan path stays unchanged. |

## 7. Out of scope

- Artifactory Pro features, remote/virtual repository proxying, and Xray scanning.
- Agent-driven runs (UC5).
- Running real vendor bundles in GKE.

## 8. Deliverables

1. Antigravity's detailed UC4 runbook; Artifactory OSS deployment; bundler job; xCLOUD intake change.
2. Digest trail across all hops and egress-probe evidence.
3. Normalized result and UC1-vs-UC4 comparison.
4. UC4 results note with findings (ID, severity, required change, acceptance) and the teardown record.
