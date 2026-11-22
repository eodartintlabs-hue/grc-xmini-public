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

> **Current release**: `v1.5.4 — Iwakuni` (Restricted Beta)  
> This file covers **planned** work only. For what has already shipped, see [`RELEASE_NOTES.md`](RELEASE_NOTES.md) and [`PATCH_LOG.md`](PATCH_LOG.md). Versioning and codename rules are in [`RELEASING.md`](RELEASING.md).  
> Plans may change. A feature is only considered delivered once it appears in the release notes.

---

## Where things stand

GRC-xMINI `v1.5.4` provides the 5-phase bundle and AMI review pipeline across eight host-native Python stdlib compliance and testing engines (`transform_scans.py`, `grc_bundle.py`, `grc_ami.py`, `crypto_lib_scan.py`, `fips_discovery.py`, `sbom_analyzer.py`, `grc_reporter.py`, and `grc_test.py`) plus shared `grc_common.py` / `grc_fixtures.py` utilities and externalized `rules/` catalogs (`severity_policy.json`, `stig_catalog.json`, `crypto_catalog.json` `v1.1.0`, `fips_algorithm_policy.json`, `cmvp_catalog.json` `v1.1.0` with Go Cryptographic Module NIST FIPS 140-3 `#5247`, and `finding_schema.json` `v1.0.0`). In `v1.5.4`, `fips_discovery.py` restructured all seven language source analyzers (`python`, `go`, `java`, `node`, `native`, `rust`, `dotnet`) into internal [`scripts/fips_profiles/`](../scripts/fips_profiles/) modules with zero behavior change, backed by a 9-artifact golden parity harness (`testing/fips_parity.py`, `GRC_REQUIRE_KB_GOLDENS=1`), 127 host-native unit tests, and reconciled engine-count documentation (`R7`). Companion repositories stand at `GRC-xTEST` (`v1.5.x — Iwakuni`), `GRC-xBOT` (`v1.5.x — Tsukuba`), and pre-beta `GRC-xCLOUD` (`v0.2.x — Himawari`). Next up before `v2.0.0 — Pearl Harbor` general availability are **`v1.6.0 — Zama`** (FIPS Language Profiles Phase B & Triad minor sync), **`v1.6.1 — Zama`** (Phase C non-core module extraction), and **`v1.7.x`** workstation portability (`./grc doctor`) & hardened GitHub URL intake.

```mermaid
flowchart LR
    I["v1.5.4 — Iwakuni (Shipped)<br/>FIPS Profile Restructure, Parity Gate & Go CMVP #5247"] --> Z["v1.6.0 / v1.6.1 — Zama<br/>Declarative Packs, Flagship FIPS Checks & Module Extraction"]
    Z --> P["v1.7.x — Pre-GA Follow-Ons<br/>Workstation Portability (./grc doctor) & GitHub Intake"]
    P --> B["v2.0.0 — Pearl Harbor<br/>GA + Helm auditing"]
    B --> C["v2.1.0 — Kaneohe<br/>Cloud lift, local LLM, OSCAL"]
    C --> D["v2.2.0 — Wahiawa<br/>Supply-chain attestation"]
```

| Version | Codename | Focus | Status |
| :--- | :--- | :--- | :--- |
| `v1.6.0` | Zama | FIPS Language Profiles Phase B: declarative JSON packs (`rules/profiles/`), `--profiles-dir` & strict catalog loading (`K1`, `K3`), deploy/manifest/signal profile hooks (`B3`/`B3b`), Finding Schema `1.1.0` + `HISTORICAL` (`K2`/`R5`) + mandatory empty-workspace refusal (`R2`), flagship `B5` checks & false-`PASS` fixes, Triad sync (`GRC-xTEST v1.6.0 — Zama`, `GRC-xBOT v1.6.0 — Autopolis` with `R1`/`R3`/`R4`/`R6`), and pre-beta `GRC-xCLOUD v0.x` compatibility gate | Next |
| `v1.6.1` | Zama | FIPS Discovery Phase C zero-diff module extraction (`fips_catalogs.py`, `fips_deliverables.py`, `fips_cli.py`, fresh-interpreter import-isolation gate, core engine `<= 1,800` lines) | Planned |
| `v1.7.x` | *TBD (Japan series)* | Pre-`v2.0.0` follow-ons re-slotted from `v1.5.x`: workstation portability (`./grc doctor`, non-root UID/GID, pinned `Dockerfile.scanner`, Colima/Podman/SELinux), hardened GitHub URL intake (`GRC_GITHUB_HOSTS`), and optional CMVP signature / reporter wording refinements | Planned |
| `v2.0.0` | Pearl Harbor | General availability; Helm chart compliance engine | Planned |
| `v2.1.0` | Kaneohe | Cloud execution, air-gapped local LLM, NIST OSCAL export, `./grc diff` | Backlog |
| `v2.2.0` | Wahiawa | Cosign / Sigstore and SLSA provenance checks; container image auditing | Backlog |

---

## v1.6.0 — Zama: FIPS Language Profiles, Provenance Hardening & Triad Minor Sync

**Goal.** Complete Phase B of the `FIPSDiscovery` language-profile architecture while keeping `FIPSDiscovery` as a single assessment engine, closing static false-`PASS` gaps across flagship languages, and advancing the Triad (`GRC-xMINI`, `GRC-xTEST`, `GRC-xBOT`) in lockstep alongside a pre-beta `GRC-xCLOUD v0.x` compatibility gate.

**Planned deliverables:**

1. **Declarative JSON rule packs & zero-I/O imports (`B1`, `K1`).** Externalize regex-driven asset patterns for flagship lexical profiles into `rules/profiles/{go,java,node}.json` (keeping Python's AST visitor and non-table conditional logic in Python), precompile and schema-validate packs fail-fast, expose public `DependencyExtractor.resolve_parser` / `grc_common.ECOSYSTEM_ALIASES`, and lazy-load `DEFAULT_CRYPTO_CATALOG` so `crypto_lib_scan` performs zero disk I/O at import time.
2. **Airtight catalog provenance & strict loading (`B2`, `K3`).** Add `--profiles-dir <path>`, seal loaded profile packs into `engine.catalogs` and `fips_provenance.json`, enforce `load_crypto_catalog(..., strict=True)` in `FIPSDiscovery` (aborting `exit 1` with zero deliverables written on missing/corrupt catalogs), and fix custom-path `rel_label` provenance reporting.
3. **File-level deploy, manifest & per-language signal evaluation hooks (`B3`, `B3b`).** Route `Dockerfile` / Kubernetes YAML language signals (`scan_deploy_file`), manifest feature checks (`scan_manifest_file`, including Cargo `fips` features), and per-language config-signal evaluation (`evaluate_signal` via `EvaluationAPI` and declarative `CONFLICTING_MODE_FLAGS`) into owning profiles with centralized signal-ownership testing.
4. **Finding Schema `1.1.0`, `HISTORICAL` status, per-language reporting & mandatory `R2` (`B4`, `K2`/`R5`).** Add `HISTORICAL` to `fips_status` (eliminating contradictory `CAPABLE_IF_CONFIGURED` labels on Historical FIPS 140-2 certificates), add `scope.languages` and a "Languages Assessed" report table, and refuse to write/seal empty-workspace deliverables (`exit 2`) unless `--allow-empty` is explicitly passed (`R2`).
5. **Flagship `B5` language checks & three must-fix false-`PASS` corrections (`B5`).**
   - **Go (`B5.1`):** Separate permissive `fips140=on` (`NEEDS_REVIEW`) from strict `fips140=only` (`PASS` citing Active CMVP `#5247` when `GOFIPS140=v1.0.0`/`certified` is pinned), check `go.mod` `go >= 1.24`, and validate `GOFIPS140` build-time module versions.
   - **Java (`B5.2`):** Require coupled `BouncyCastleFipsProvider` at `security.provider.1` **plus** `approved_only=true` / `setApprovedOnlyMode(true)` for `PASS` (`NEEDS_REVIEW` when uncoupled; `FAIL` when below position 1 or co-registered with non-FIPS `BC`).
   - **Node.js (`B5.3`):** Separate mutable `--enable-fips` (`NEEDS_REVIEW`) from `--force-fips` (`PASS` with shared-OpenSSL caveat), plus `package.json` `scripts`, `NODE_OPTIONS`, and `OPENSSL_CONF` correlation.
   - **Python (`B5.4`):** Extend `H7` source-build linkage detection (`--no-binary cryptography`, `PIP_NO_BINARY`) into `requirements*.txt` and `pip.conf`, with explicit stdlib `ssl`/`hashlib` and `uv`/`poetry` static caveats.
6. **Triad `v1.6.0` minor sync & pre-beta `GRC-xCLOUD` gate (`B6`).** Ship `GRC-xTEST v1.6.0 — Zama` (`B5` fixtures & `1.1.0`/`HISTORICAL` assertions), `GRC-xBOT v1.6.0 — Autopolis` (`scope.languages`/`HISTORICAL` rendering plus `R1` folder collision, `R3` invalid-tag fail-fast, `R4` UTC folder timestamps, and `R6` docs alignment), and verify pre-beta `GRC-xCLOUD` (`v0.x` `Himawari` track) packaging and schema `1.1.0` compatibility without bumping `GRC-xCLOUD` to `v1.6.0`.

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
