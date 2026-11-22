# Product Roadmap (`hygiene/ROADMAP.md`)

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

> **Current release**: `v1.6.0 — Zama` (Restricted Beta)  
> This file covers **planned** work only. For what has already shipped, see [`RELEASE_NOTES.md`](RELEASE_NOTES.md) and [`PATCH_LOG.md`](PATCH_LOG.md). Versioning and codename rules are in [`RELEASING.md`](RELEASING.md).  
> Plans may change. A feature is only considered delivered once it appears in the release notes.

---

## Where things stand

GRC-xMINI `v1.6.0` provides the 5-phase bundle and AMI review pipeline across eight host-native Python stdlib compliance and testing engines (`transform_scans.py`, `grc_bundle.py`, `grc_ami.py`, `crypto_lib_scan.py`, `fips_discovery.py`, `sbom_analyzer.py`, `grc_reporter.py`, and `grc_test.py`) plus shared `grc_common.py` / `grc_fixtures.py` utilities, externalized `rules/` catalogs (`severity_policy.json`, `stig_catalog.json`, `crypto_catalog.json`, `fips_algorithm_policy.json`, `cmvp_catalog.json` with Go Cryptographic Module NIST FIPS 140-3 `#5247`, and `finding_schema.json` `v1.1.0`), and declarative language profile rule packs under `rules/profiles/{go,java,node}.json`. In `v1.6.0`, `fips_discovery.py` externalized declarative profile packs with `--profiles-dir` (`B1`–`B3`), implemented Finding Schema `1.1.0` with `scope.languages` and `HISTORICAL` / `FAIL_HISTORICAL_CERT` status tracking, added flagship language profile checks (`B5`) for Go (CMVP #5247, `fips140=only` vs `on`, `go.mod < 1.24`, `GOFIPS140`, BoringCrypto), Java (`BCFIPS` + `approved_only`, priority 1, non-FIPS `BC` conflict, NSS DB), Node (`--force-fips` vs `--enable-fips`, `OPENSSL_CONF`), and Python (`requirements*.txt` / `pip.conf` H7 linkage), enforced strict fail-fast catalog loading (`K3`) and empty-workspace refusal (`R2`), and synchronized the GRCx Initiative Triad with `GRC-xTEST` (`v1.6.0 — Zama`) and `GRC-xBOT` (`v1.6.0 — Autopolis`) alongside pre-beta `GRC-xCLOUD` (`v0.2.x — Himawari`) isolation. Next up before `v2.0.0 — Pearl Harbor` general availability are **`v1.6.1 — Zama`** (Phase C non-core module extraction), and **`v1.7.x`** workstation portability (`./grc doctor`) & hardened GitHub URL intake.

```mermaid
flowchart LR
    Z["v1.6.0 — Zama (Shipped)<br/>Declarative Packs, Schema 1.1.0 & Triad Sync"] --> Z1["v1.6.1 — Zama<br/>FIPS Module Extraction (Phase C)"]
    Z1 --> P["v1.7.x — Pre-GA Follow-Ons<br/>Workstation Portability (./grc doctor) & GitHub Intake"]
    P --> B["v2.0.0 — Pearl Harbor<br/>GA + Helm auditing"]
    B --> C["v2.1.0 — Kaneohe<br/>Cloud lift, local LLM, OSCAL"]
    C --> D["v2.2.0 — Wahiawa<br/>Supply-chain attestation"]
```

| Version | Codename | Focus | Status |
| :--- | :--- | :--- | :--- |
| `v1.6.0` | Zama | FIPS Language Profiles Phase B: declarative JSON packs (`rules/profiles/`), `--profiles-dir` & strict catalog loading (`K1`, `K3`), deploy/manifest/signal profile hooks (`B3`/`B3b`), Finding Schema `1.1.0` + `HISTORICAL` (`K2`/`R5`) + mandatory empty-workspace refusal (`R2`), flagship `B5` checks & false-`PASS` fixes, Triad sync (`GRC-xTEST v1.6.0 — Zama`, `GRC-xBOT v1.6.0 — Autopolis`), and pre-beta `GRC-xCLOUD v0.x` compatibility gate | Shipped |
| `v1.6.1` | Zama | FIPS Discovery Phase C zero-diff module extraction (`fips_catalogs.py`, `fips_deliverables.py`, `fips_cli.py`, fresh-interpreter import-isolation gate, core engine `<= 1,800` lines) | Next |
| `v1.7.x` | *TBD (Japan series)* | Pre-`v2.0.0` follow-ons re-slotted from `v1.5.x`: workstation portability (`./grc doctor`, non-root UID/GID, pinned `Dockerfile.scanner`, Colima/Podman/SELinux), hardened GitHub URL intake (`GRC_GITHUB_HOSTS`), and optional CMVP signature / reporter wording refinements | Planned |
| `v2.0.0` | Pearl Harbor | General availability; Helm chart compliance engine | Planned |
| `v2.1.0` | Kaneohe | Cloud execution, air-gapped local LLM, NIST OSCAL export, `./grc diff` | Backlog |
| `v2.2.0` | Wahiawa | Cosign / Sigstore and SLSA provenance checks; container image auditing | Backlog |

---

## v1.6.1 — Zama: Non-Core FIPS Module Extraction (Phase C)

**Goal.** Complete pure, zero-behavior-change extraction of remaining non-core `FIPSDiscovery` responsibilities against re-baselined `v1.6.0` goldens:

- Extract `scripts/fips_catalogs.py` (policy/CMVP/profile-pack loaders, staleness & authenticity helpers, and CMVP version-range matcher).
- Extract `scripts/fips_deliverables.py` (JSON envelope, CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown/CMVP reports, terminal preview, provenance, and `sha256sum`-sealed writer).
- Extract `scripts/fips_cli.py` (argument parser, evidence directory naming, and CLI orchestration), keeping `scripts/fips_discovery.py` as the executable CLI entrypoint (`<= 1,800` lines) with all backward-compatible re-exports and a fresh-interpreter import-isolation test.

---

## v1.7.x — Pre-GA Follow-Ons: Workstation Portability & Hardened GitHub Intake

> *Re-slotted from the earlier `v1.5.x` backlog so `v1.5.4` (zero-diff profile restructure) and `v1.6.0`/`v1.6.1` (`Zama` FIPS profiles & Triad sync) ship cleanly first.*

**Problem.** Some defaults in `./grc` and the scanner container assume a specific workstation setup, and remote repository reviews currently require pre-packaged `.bundle` files or local clones.

**Planned changes:**

1. **Container file ownership.** On native Linux, containers running as root leave `evidence/` files owned by `root:root`, which locks out the host user. Containers will run with the host user's UID/GID (`--user $(id -u):$(id -g)`) and writable scratch caches (`/tmp/.cache`) so `semgrep`, `checkov`, `syft`, `grype`, and `trivy` work as non-root.
2. **Pinned scanner image.** `Dockerfile.scanner` will use version-pinned, SHA-256-verified `linux/amd64` and `linux/arm64` releases of Syft, Grype, Trivy, Semgrep, and Checkov, replacing the floating `install.sh` downloads. This prevents upstream changes from breaking `./grc docker-build`.
3. **Container runtime support & SELinux labels.** Replace macOS-specific Docker checks with a detector that supports Docker Desktop, Colima, Rancher Desktop, Linux Docker Engine, and rootless Podman, and apply `:ro,Z` mount labels on SELinux-enforcing hosts.
4. **`./grc doctor`.** A pre-flight check for `git`, `python3` (3.9 or later), container runtime status, disk space, and CPU architecture. `./grc fetch` will detect the host OS and CPU instead of hard-coding `Darwin ARM64`.
5. **Hardened GitHub URL intake (`Phase 1`).** Strict `https://` scheme validation and configurable host allowlists (`GRC_GITHUB_HOSTS`, defaulting to `github.com`) with hardened `git` flags (`-c core.hooksPath=/dev/null`, `-c protocol.file.allow=never`, `GIT_LFS_SKIP_SMUDGE=1`, no submodule recursion by default).
6. **Optional CMVP signature verification & reporter wording transition.** Add optional `cosign` / `ssh-keygen -Y verify` catalog authenticity checks alongside SHA-256 integrity hashes, and evaluate transitioning overall Phase 4 summary labels to `NO_FINDINGS` / `FINDINGS` / `NOT_ASSESSED` alongside `NEEDS_REVIEW`.

---

## v2.0.0 — Pearl Harbor: General Availability

The first production release, following beta integration sign-off. It also adds a Helm chart compliance engine.

### Helm chart compliance engine (`./grc scan --engine helm`)

**Goal.** Extend Phase 3 infrastructure-as-code auditing (AOC-07, AOC-11, AOC-140) to Kubernetes Helm charts before deployment.

**Planned implementation:**

- **Offline rendering.** Find `Chart.yaml` files in restored bundles, render manifests offline with `helm template` using the default `values.yaml` and environment overrides (for example, `values-prod.yaml`), and audit both the raw templates and the rendered output.
- **DISA Kubernetes STIG and NSA/CISA hardening checks**, including:
  - privileged pods (`privileged: true`) and containers allowed to run as root (`runAsNonRoot: false`);
  - missing `seccompProfile` or `readOnlyRootFilesystem`;
  - image tags that aren't pinned to a digest (for example, `:latest` instead of `@sha256:`);
  - missing CPU and memory limits (SC-6) and missing `NetworkPolicy` isolation (SC-7);
  - plaintext secrets in `values.yaml` (SC-12, SC-28).

---

## v2.1.0 — Kaneohe: Cloud Lift, Local LLM, and OSCAL

### Cloud execution on AWS EC2 and Bottlerocket

**Goal.** Run GRCx as an automated worker inside AWS Commercial and AWS GovCloud (IL4–IL6) enclaves, not only on an analyst's workstation.

- **Hardened EC2 worker.** Terraform and CloudFormation modules for a STIG-hardened EC2 instance with a least-privilege IAM profile (`ec2:CreateVolume`, `AttachVolume`, `DetachVolume`, `DeleteVolume`, plus scoped KMS decrypt) for in-region EBS snapshot cold-mounts (`./grc ami`).
- **Bottlerocket support.** Run the scanner suite on AWS Bottlerocket, a minimal, immutable, SELinux-enforcing container OS with no SSH or shell.
- **No internet access.** Run in private subnets using S3 and EC2 VPC endpoints, keeping the `--network none` air gap during Phase 3.

### Air-gapped local LLM (`./grc report --ai-enrich`)

**Goal.** Reduce manual drafting of POA&M weakness descriptions, remediation steps, milestones, and false-positive justifications. All inference stays on the host or enclave, so no CUI or vulnerability data leaves it.

- Run quantized open-weight models (Google Gemma or OpenAI GPT-OSS) inside the compliance worker. They will turn normalized scanner output and Tenable / Inspector rows into 3PAO-ready POA&M text.
- **Memory-based model selection.** `./grc` will read available memory (`sysctl hw.memsize` on macOS, `/proc/meminfo` on Linux) and pick a model size to match:

  | Host RAM | Planned behavior |
  | :--- | :--- |
  | Under 8 GB | No LLM; use rule-based templates |
  | 8–16 GB | Small model (roughly 2B–4B parameters, 4-bit quantized) |
  | 16–32 GB | Mid-size model (roughly 9B–12B parameters) |
  | 32–64 GB+ | Large model (roughly 20B–27B parameters, for example Gemma 27B or GPT-OSS 20B) |

  Specific model versions will be chosen closer to implementation.

### NIST OSCAL 1.1.x export

- Produce OSCAL Assessment Results (`assessment-results.json`) and OSCAL POA&M (`poam.json`) alongside `scr_scn_package.json`, for ingestion into systems such as eMASS.

### Release-to-release comparison (`./grc diff`)

- Compare findings between two reviews of the same system.

---

## v2.2.0 — Wahiawa: Supply-Chain Attestation

- **Provenance check in Phase 1.** Verify Cosign / Sigstore signatures and SLSA v1.0 provenance before a bundle is restored.
- **Container image auditing (`./grc image`).** Audit OCI image tarballs directly.

---

## Later

Remaining candidate codenames for future `v2.x` releases: Kunia, Kekaha.
