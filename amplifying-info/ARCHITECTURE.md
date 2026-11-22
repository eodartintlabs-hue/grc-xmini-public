# System Architecture & Technology Stack (`amplifying-info/ARCHITECTURE.md`)

<p align="center">
  <a href="../README.md"><b>📖 README</b></a> &nbsp;·&nbsp;
  <a href="ARCHITECTURE.md"><b>🏛️ Architecture & Tech Stack</b></a> &nbsp;·&nbsp;
  <a href="DATAFLOW.md"><b>🔄 Data Flow</b></a> &nbsp;·&nbsp;
  <a href="../SECURITY.md"><b>🛡️ Security Policy</b></a> &nbsp;·&nbsp;
  <a href="GOVERNANCE.md"><b>⚖️ Governance & Mandates</b></a> &nbsp;·&nbsp;
  <a href="../testing/TESTING.md"><b>🧪 Verification Plan</b></a> &nbsp;·&nbsp;
  <a href="../testing/live-demo.md"><b>🎬 Live Demo</b></a> &nbsp;·&nbsp;
  <a href="../hygiene/RELEASE_NOTES.md"><b>🚀 Release Notes</b></a> &nbsp;·&nbsp;
  <a href="../hygiene/PATCH_LOG.md"><b>🩹 v1 Patch Log</b></a> &nbsp;·&nbsp;
  <a href="../hygiene/ROADMAP.md"><b>🗺️ Roadmap</b></a> &nbsp;·&nbsp;
  <a href="../docs/transform_scans-guide.md"><b>📊 Scan-to-POA&M Guide</b></a> &nbsp;·&nbsp;
  <a href="../docs/grc_bundle-guide.md"><b>📑 Bundle Walkthrough</b></a> &nbsp;·&nbsp;
  <a href="../docs/grc-xtest-guide.md"><b>🎯 GRC-xTEST Guide</b></a>
</p>

> **Classification**: Internal DevSecOps & Security Compliance Architecture Specification  
> **Active Release**: `v1.6.1 — Zama` (Restricted Beta)  
> **Target Workstation**: Apple Silicon (`arm64` / M-Series SoC)  
> **Runtime Isolation**: Linux Kernel Namespace (`debian:bookworm-slim`, `--network none`, `:ro` Bind Mounts)  
> **Host Python Footprint**: 100% Python 3 Standard Library (`0` Host Third-Party Packages; 8 Host-Native Engines + 7 Containerized OSS Scanners)  

---

## Table of Contents

1. [Visual Technology Stack Diagram](#1-visual-technology-stack-diagram)
2. [Component Reference & Cost Breakdown](#2-component-reference--cost-breakdown)
   * [2.1 Bare Metal & Hardware Layer](#21-bare-metal--hardware-layer)
   * [2.2 Operating System & Virtualization Layer](#22-operating-system--virtualization-layer)
   * [2.3 Container & Isolation Runtime](#23-container--isolation-runtime)
   * [2.4 Version Control & Supply Chain Layer](#24-version-control--supply-chain-layer)
   * [2.5 Custom Orchestration & Compliance Engines](#25-custom-orchestration--compliance-engines)
   * [2.6 Integrated Security Scanning Engines](#26-integrated-security-scanning-engines)
   * [2.7 Cloud Infrastructure & Storage (Optional AMI Audits)](#27-cloud-infrastructure--storage-optional-ami-audits)
3. [Technology Stack Summary Matrix](#3-technology-stack-summary-matrix)

---

## 1. Visual Technology Stack Diagram

**GRCx** (*The GRC eXperience*) is organized into **4 Core Security & Compliance Domains** at the top, coordinated through a **Unified Application Dispatcher (`./grc`)**, executed inside an **Air-Gapped Container Bus**, synthesized into **Phase 4 SCR/SCN Compliance Deliverables**, and anchored on an **Apple Silicon Hardware Foundation**:

<p align="center">
  <img src="../docs/assets/tech-stack.svg" alt="GRCx Technology Stack" width="100%" />
</p>

---

## 2. Component Reference & Cost Breakdown

### 2.1 Bare Metal & Hardware Layer

#### MacBook Pro | 48GB RAM | M5 Pro
* **Classification**: `[Bare Metal]`
* **General Purpose**: Serves as the high-assurance auditor host workstation. The unified memory architecture (UMA, 48GB Unified RAM) and high-performance M5 Pro ARM64 cores deliver local, hardware-accelerated processing capable of running 7 parallel static analysis engines simultaneously without thermal throttling or remote compute offloading.
* **Item Produced**: Provides the physical compute, hardware cryptographic acceleration (AES-NI / ARMv8 crypto extensions), and memory buses that execute all ephemeral review containers and Python scripts in 8–15 seconds per bundle.
* **Individual Cost**: **$1,999 – $3,499** (one-time physical hardware acquisition; $0 per-scan operational cost).

---

### 2.2 Operating System & Virtualization Layer

#### macOS Golden Gate
* **Classification**: `[Third-Party Software]`
* **General Purpose**: The host operating system running directly on Apple Silicon. It provides kernel-level process isolation, secure user keychain access, POSIX filesystem ACLs (`chmod 0444` write-locks), and the runtime environment for the primary `./grc` dispatcher.
* **Item Produced**: Host system kernel primitives, read-only filesystem mounts, and POSIX signals coordinating the auditor's local command-line environment.
* **Individual Cost**: **$0** (bundled and licensed with Apple hardware; lifetime free OS upgrades).

#### Linux Virtual Machine Kernel (OrbStack / Docker Desktop Guest VM)
* **Classification**: `[Open-Source Tools]` / `[Third-Party Software]`
* **General Purpose**: A lightweight Linux 6.x guest microVM running hypervisor-accelerated on macOS. It exposes the native Linux container runtime APIs, namespace isolation primitives, and filesystem cgroups required by Docker to run Linux-based security scanners on ARM64 macOS.
* **Item Produced**: Linux container virtualization backend exposing unix sockets (`/var/run/docker.sock`) and namespace isolation to the host `./grc` tool.
* **Individual Cost**: **$0** (OrbStack personal/open-source tier or Docker Desktop personal tier; $0 for native Linux kernel).

---

### 2.3 Container & Isolation Runtime

#### Docker Engine (`grc-scanner:local`)
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: The container engine that hosts the complete scanner toolchain inside an ephemeral, reproducible Debian Bookworm container. It strictly enforces the runtime air-gap via `--network none` (disabling all outbound network traffic) and mounts codebases as read-only (`:ro`) to guarantee zero code execution and zero telemetry leakage.
* **Item Produced**: The `grc-scanner:local` multi-architecture container image and ephemeral, network-isolated container execution instances that run scans across target repositories.
* **Individual Cost**: **$0** (Open-source Docker Engine / Moby Project / Docker Community Edition).

---

### 2.4 Version Control & Supply Chain Layer

#### Local Git (`git` CLI)
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: The local command-line distributed version control utility used by the host to cryptographically verify Git release bundles, parse commit objects, inspect detached heads, and extract commit trees without checking out active working directories.
* **Item Produced**: Verifies `.bundle` checksums (`git bundle verify`), extracts raw repository trees for inspection, and manages repository tracking.
* **Individual Cost**: **$0** (Open-source GNU GPLv2 software).

#### GitHub (Remote VCS & Release Repository)
* **Classification**: `[Third-Party Service]`
* **General Purpose**: The central upstream code repository hosting the **GRCx** source, compliance documentation, and the companion **`GRC-xTEST`** repository (`https://github.com/eodartintlabs-hue/grc-xtest`). It provides release distribution, issue tracking, and collaborative governance.
* **Item Produced**: Hosted Git remote endpoints (`origin`), version-tagged release archives, and companion synthetic test bundle fixtures.
* **Individual Cost**: **$0** (GitHub Free Tier for public and private repositories).

---

### 2.5 Custom Orchestration & Compliance Engines

GRC-xMINI implements **8 host-native Python 3 standard-library compliance and testing engines** (`transform_scans.py`, `grc_bundle.py`, `crypto_lib_scan.py`, `grc_ami.py`, `sbom_analyzer.py`, `grc_reporter.py`, `grc_test.py`, and `fips_discovery.py`) coordinated by the Unified CLI Dispatcher (`./grc`) alongside shared utilities (`scripts/grc_common.py`, `scripts/grc_fixtures.py`). During a full `./grc scan all` run, the **7 containerized open-source scanning engines** (§2.6) execute in `grc-scanner:local` (`--network none`) alongside the **3 host-native Phase 3 scanners** (`crypto_lib_scan.py`, `fips_discovery.py`, `sbom_analyzer.py` — 10 Phase 3 scanning/applicability engines total), feeding into Phase 4 synthesis (`grc_reporter.py`).

#### Unified CLI Dispatcher (`./grc`)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: The master command-line interface and dispatch wrapper written for the audit workstation. It normalizes all sub-commands (`transform`, `bundle`, `ami`, `scan`, `fips`, `crypto`, `sbom`, `report`, `test`, `docker-build`, `fetch`), validates pre-flight dependencies, and provides intuitive ANSI-colored operator feedback.
* **Item Produced**: Interactive CLI execution workflows, standardized terminal outputs, exit status codes, and automated command routing between host scripts and Docker containers.
* **Individual Cost**: **$0** (Proprietary / in-house custom code developed for this pipeline).

#### Scan-to-FedRAMP POA&M Transformation Engine (`scripts/transform_scans.py` — Engine #1)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: Standalone, zero-dependency Python engine (`./grc transform`) that ingests multi-vendor vulnerability exports (**Tenable**, **AWS Inspector**, **Qualys VMDR**, **Wiz** in `.csv`/`.xlsx`) and reconciles them against a previous **OPEN FedRAMP POA&M** (`.xlsx`), transitioning remediated items to the **CLOSED** tab, enforcing FedRAMP High SLA clocks (30/90/180 days), and enriching advisories against offline CISA KEV and vendor references.
* **Item Produced**: Timestamped FedRAMP POA&M workbooks (`.xlsx`), SLA breach/age reports, and `sha256sum`-sealed analyst deliverables in `artifacts/pick-up/`.
* **Individual Cost**: **$0** (In-house custom Python script; 100% Python standard library).

#### Git Bundle Extraction & Verification Engine (`scripts/grc_bundle.py` — Engine #2)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: A zero-dependency Python script responsible for Phase 1 (cryptographic verification) and Phase 2 (ephemeral restore) of Git release bundles. It calculates SHA-256 digests, executes hardened `git bundle verify` / unbundling (`core.hooksPath=/dev/null`, `protocol.file.allow=never`), restores ref trees into an isolated workspace, and locks all files with `chmod 0444`.
* **Item Produced**: `bundle_provenance.json` (cryptographic metadata, bundle SHA-256, `<bundle-stem>@<ref>` identifier, target commit ID, and restoration timestamp) and the read-only locked `ephemeral_workspace/`.
* **Individual Cost**: **$0** (In-house custom Python script; relies exclusively on Python standard library).

#### Static Cryptographic Dependency & Module Inventory (`scripts/crypto_lib_scan.py` — Engine #3)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: Parses dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `build.gradle`, `Cargo.toml`, `go.mod`) and shared libraries (`libssl.so*`, `libcrypto.so*`) against `rules/crypto_catalog.json` (v1.1.0) to flag EOL/deprecated cryptographic packages (`FAIL_*`), identify non-validated modules (`NOT_VALIDATED`), and surface `CAPABLE_IF_CONFIGURED` libraries (`CANNOT_DETERMINE_STATICALLY`) for human or runtime FIPS 140-3 verification.
* **Item Produced**: `crypto_findings.json` and `crypto_matrix.md` detailing discovered cryptographic dependencies, version baselines, `fips_status`, AOC-09 / SC-13 / SI-7 tags, and verification guidance.
* **Individual Cost**: **$0** (In-house custom Python script).

#### AMI EBS Snapshot Cold-Mount Engine (`scripts/grc_ami.py` — Engine #4)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: Automates the ingestion, KMS customer-managed key (CMK) encryption verification, and read-only cold-mounting of AWS EBS volume snapshots associated with Amazon Machine Images (AMIs) without booting or executing the underlying virtual machine.
* **Item Produced**: `ami_provenance.json` (AMI ID, snapshot ID, KMS key ARN, guest OS detection from `/etc/os-release`, and mount telemetry) and the cold-mounted filesystem at `ephemeral_ami_workspace/mnt`.
* **Individual Cost**: **$0** (In-house custom Python script with built-in `--mock` mode for offline execution).

#### CycloneDX / SPDX to DISA STIG Applicability Mapper (`scripts/sbom_analyzer.py` — Engine #5)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: Ingests CycloneDX and SPDX SBOM JSON documents, indexes software components (web servers, database engines, operating systems, runtime packages), and cross-references them against [`rules/stig_catalog.json`](../rules/stig_catalog.json) DISA STIG and DoD Cloud Computing SRG benchmarks.
* **Item Produced**: `stig_applicability.json` and `stig_matrix.md` identifying exact STIG IDs, benchmark version titles, and applicable security profiles required for system accreditation.
* **Individual Cost**: **$0** (In-house custom Python script).

#### Phase 4 SCR/SCN Compliance Reporting Engine (`scripts/grc_reporter.py` — Engine #6)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: The central synthesis and compliance engine. It normalizes and deduplicates finding payloads across all 7 containerized security scanners and the host-native cryptographic, FIPS 140-3, and SBOM STIG engines, calculates FedRAMP High SLA remediation deadlines (30/90/180 days), evaluates full NIST SP 800-53 Rev. 5 control coverage, validates the 37-rule AST baseline, and seals all deliverables.
* **Item Produced**: 
  1. `poam_data.md` (FedRAMP POA&M remediation table with vulnerability IDs, severities, and SLA deadlines)
  2. `controls.md` (NIST SP 800-53 Rev. 5 implementation matrix)
  3. `ruleset_validation.md` (Audit verification of 37 custom AST rules)
  4. `scr_scn_package.json` (Machine-readable GRC/eMASS integration payload)
  5. `sha256sum` (Cryptographic manifest sealing all raw and processed evidence)
* **Individual Cost**: **$0** (In-house custom Python script).

#### Comprehensive Invariant & Golden Parity Test Engine (`scripts/grc_test.py` — Engine #7)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: Host-native verification and regression test runner (`./grc test`) orchestrating the Python `unittest` suite (`testing/test_*.py`), golden parity gates (`testing/fips_parity.py`), and end-to-end invariant checks across every host-native compliance engine.
* **Item Produced**: Deterministic pass/fail verification matrices and release-gate enforcement (`GRC_REQUIRE_KB_GOLDENS=1`).
* **Individual Cost**: **$0** (In-house custom Python script).

#### Static Cryptographic Discovery, CBOM & FIPS 140-3 Assessment Engine (`scripts/fips_discovery.py` — Engine #8)
* **Classification**: `[Custom-Made Tool]`
* **General Purpose**: Evaluates static evidence of FIPS 140-3 module validation, approved-mode configuration intent, and algorithm/protocol conformance across application code, dependency manifests, container/IaC configs (`Dockerfile`, Kubernetes YAML, Terraform, Packer, `nginx.conf`), and OS rootfs configs (`/etc/default/grub`, `/etc/crypto-policies/config`, `openssl.cnf`, `java.security`). In `v1.6.1 — Zama` (Phase C), `fips_discovery.py` orchestrates through internal modular components:
  * [`scripts/fips_workspace.py`](../scripts/fips_workspace.py): Workspace filesystem walking, dispatcher, and 10 host/OS/IaC/container configuration scanners.
  * [`scripts/fips_catalogs.py`](../scripts/fips_catalogs.py): Catalog loaders, staleness tracking, SHA-256 authenticity verification, and CMVP version-range mapping.
  * [`scripts/fips_deliverables.py`](../scripts/fips_deliverables.py): Frozen, read-only `AssessmentResult` snapshot and 7 deliverable generators sealed with `sha256sum`.
  * [`scripts/fips_profiles/`](../scripts/fips_profiles/): 7 internal language profile modules (`python` AST profile plus `go`, `java`, `node`, `native`, `rust`, `dotnet` lexical profiles) backed by declarative rule packs in `rules/profiles/` (`go.json`, `java.json`, `node.json`).
  * **Architectural Invariant (`R7`)**: These are internal architectural sub-modules of Engine #8 `FIPSDiscovery`, maintaining strictly **8 host-native engines** (+ 7 containerized scanners). Import directions are strictly acyclic: `fips_discovery.py` imports internal modules, while `fips_workspace`, `fips_catalogs`, `fips_deliverables`, and `fips_profiles` perform zero disk I/O at import time and never import `fips_discovery`. Evaluates against [`rules/fips_algorithm_policy.json`](../rules/fips_algorithm_policy.json), [`rules/cmvp_catalog.json`](../rules/cmvp_catalog.json) (`v1.1.0`), and strictly loaded [`rules/crypto_catalog.json`](../rules/crypto_catalog.json) (`v1.1.0`).
* **Item Produced**: `fips_findings.json` (Finding Envelope `v1.1.0` with `scope.languages`), `cbom.cdx.json` (CycloneDX 1.6 CBOM), `fips_findings.sarif` (SARIF 2.1.0), `cmvp_mapping.md`, `fips_assessment.md`, `fips_provenance.json`, and `sha256sum`.
* **Individual Cost**: **$0** (In-house custom Python script; 100% Python 3.9+ standard library).

#### Declarative Baseline Ruleset & Externalized Policy Catalogs (`rules/`)
* **Classification**: `[Custom-Made Tool]` / `[Policy]`
* **General Purpose**: High-assurance policy definitions comprising [`rules/custom-baseline-ruleset.yaml`](../rules/custom-baseline-ruleset.yaml) (37 tailored Semgrep AST rules across Python, Go, Java, JS/TS), [`rules/crypto_catalog.json`](../rules/crypto_catalog.json) (`v1.1.0`), [`rules/fips_algorithm_policy.json`](../rules/fips_algorithm_policy.json), [`rules/cmvp_catalog.json`](../rules/cmvp_catalog.json) (`v1.1.0`), declarative profile packs in [`rules/profiles/`](../rules/profiles/) (`go.json`, `java.json`, `node.json`), [`rules/stig_catalog.json`](../rules/stig_catalog.json), [`rules/severity_policy.json`](../rules/severity_policy.json), and [`rules/finding_schema.json`](../rules/finding_schema.json) (`v1.1.0`).
* **Item Produced**: Policy rulesets, declarative language profile packs, and offline reference catalogs enforced by Semgrep and the host-native compliance engines during Phase 3 & Phase 4 analysis.
* **Individual Cost**: **$0** (In-house custom compliance policies tailored for FedRAMP High, NIST FIPS 140-3, and DISA STIG).

---

### 2.6 Integrated Security Scanning Engines

#### Semgrep OSS
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: An open-source, AST-based static analysis engine. Runs offline inside the container (`--metrics=off`) to evaluate custom compliance rules across syntax trees without invoking compilers or build systems.
* **Item Produced**: `semgrep_findings.json` containing syntax-accurate code findings mapped directly to AOC 02 through AOC 140.
* **Individual Cost**: **$0** (Open-source LGPL 2.1 version).

#### Gitleaks
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: A high-speed Go-based secret scanner that uses regular expressions and Shannon entropy detection to find hardcoded passwords, AWS credentials, RSA private keys, and API tokens.
* **Item Produced**: `gitleaks_findings.json` highlighting leaked secret locations, rule IDs, and entropy scores.
* **Individual Cost**: **$0** (Open-source MIT License).

#### Checkov
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: Static code analysis engine for Infrastructure-as-Code (IaC). Evaluates Terraform templates, Kubernetes manifests, Dockerfiles, and CloudFormation scripts for federal compliance misconfigurations.
* **Item Produced**: `checkov_findings.json` detailing passed and failed security checks across infrastructure configurations.
* **Individual Cost**: **$0** (Open-source Apache 2.0 License; configured with `BC_SKIP_MAPPING=TRUE` to run offline without Bridgecrew cloud services).

#### Syft
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: A specialized CLI utility that catalog-indexes the codebase or cold-mounted filesystem to produce an authoritative Software Bill of Materials (SBOM) across language dependencies and OS packages.
* **Item Produced**: `sbom.cdx.json` (CycloneDX standard SBOM) detailing package names, versions, licenses, and PURLs.
* **Individual Cost**: **$0** (Open-source Apache 2.0 License).

#### Grype
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: An open-source vulnerability scanner designed to match CycloneDX SBOM component inventories against pre-cached vulnerability databases (NVD, GHSA, Red Hat, Alpine).
* **Item Produced**: `grype_findings.json` cataloging CVE identifiers, EPSS exploit scores, CVSS ratings, and available remediation versions.
* **Individual Cost**: **$0** (Open-source Apache 2.0 License; operates completely offline using pre-cached databases).

#### Trivy
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: A multi-purpose security scanner that audits source directory trees, lockfiles, and container layers for known CVEs and insecure configuration defaults.
* **Item Produced**: `trivy_findings.json` providing independent secondary verification of package CVEs and exposed file vulnerabilities.
* **Individual Cost**: **$0** (Open-source Apache 2.0 License; operates with `--offline-scan --skip-db-update`).

#### OpenSCAP (`oscap`)
* **Classification**: `[Open-Source Tools]`
* **General Purpose**: An enterprise-grade, NIST-certified Security Content Automation Protocol (SCAP) evaluation engine. Evaluates cold-mounted AMI operating system configurations against formal DISA STIG XCCDF benchmarks.
* **Item Produced**: `oscap_results.xml` and HTML compliance assessment reports documenting pass/fail adherence to DoD STIG benchmarks.
* **Individual Cost**: **$0** (Open-source LGPL 2.1 software).

---

### 2.7 Cloud Infrastructure & Storage (Optional AMI Audits)

#### AWS CLI & AWS EBS / KMS
* **Classification**: `[Third-Party Software]` / `[Third-Party Service]`
* **General Purpose**: Used exclusively during Phase 1 & 2 of AMI reviews to inspect EBS volume snapshots, verify customer-managed KMS key encryption, and attach volumes in read-only mode to audit instances. The pipeline features a native `--mock` mode that requires zero AWS access or cloud credentials.
* **Item Produced**: AWS snapshot attachment handles, KMS CMK metadata descriptors, and volume device blocks (`/dev/xvdf`).
* **Individual Cost**: **$0 – $0.05 per audit** (EBS snapshot read API calls and temporary EBS volume attachment fees; $0 when operated in offline `--mock` mode).

---

## 3. Technology Stack Summary Matrix

| Component | Classification | General Purpose | Primary Item / Artifact Produced | Cost |
| :--- | :--- | :--- | :--- | :--- |
| **MacBook Pro \| 48GB RAM \| M5 Pro** | `[Bare Metal]` | Auditor hardware host & compute foundation | ARM64 hardware execution & memory bandwidth | $1,999 – $3,499 (one-time) |
| **macOS Golden Gate** | `[Third-Party Software]` | Host operating system & process supervisor | POSIX filesystem permissions & process control | $0 (bundled) |
| **Linux Virtual Machine** | `[Open-Source Tools]` | Container virtualization layer | Linux kernel namespaces & cgroups | $0 |
| **Docker Engine** | `[Open-Source Tools]` | Container runtime & air-gap enforcement | `grc-scanner:local` image & `--network none` sandbox | $0 |
| **Local Git** | `[Open-Source Tools]` | Cryptographic bundle verification & extraction | Verified ref trees & `git bundle verify` | $0 |
| **GitHub** | `[Third-Party Service]` | Remote repository & release bundle distribution | Hosted git remotes & companion test fixtures | $0 (Free Tier) |
| **`./grc`** | `[Custom-Made Tool]` | Unified CLI dispatcher & orchestration | Command routing, pre-flight checks, status outputs | $0 |
| **`transform_scans.py`** | `[Custom-Made Tool]` | Multi-vendor scan-to-FedRAMP POA&M engine (#1) | Reconciled `.xlsx` POA&M workbooks & SLA reports | $0 |
| **`grc_bundle.py`** | `[Custom-Made Tool]` | Phase 1 & 2 Git bundle verification & restore (#2) | `bundle_provenance.json` & read-only workspace | $0 |
| **`crypto_lib_scan.py`** | `[Custom-Made Tool]` | Cryptographic library deprecation & FIPS inventory (#3) | `crypto_findings.json` & `crypto_matrix.md` | $0 |
| **`grc_ami.py`** | `[Custom-Made Tool]` | Phase 1 & 2 AMI snapshot cold-mount & metadata (#4) | `ami_provenance.json` & mounted rootfs | $0 |
| **`sbom_analyzer.py`** | `[Custom-Made Tool]` | CycloneDX/SPDX to DISA STIG applicability mapper (#5) | `stig_applicability.json` & `stig_matrix.md` | $0 |
| **`grc_reporter.py`** | `[Custom-Made Tool]` | Phase 4 SCR/SCN synthesis & compliance reporter (#6) | `poam_data.md`, `controls.md`, `ruleset_validation.md`, `scr_scn_package.json`, `sha256sum` | $0 |
| **`grc_test.py`** | `[Custom-Made Tool]` | Comprehensive invariant & golden parity test engine (#7) | Engine & unit test verification matrices | $0 |
| **`fips_discovery.py`** *(incl. `fips_profiles/`)* | `[Custom-Made Tool]` | FIPS 140-3 discovery, CBOM, SARIF & CMVP engine (#8) | `fips_findings.json`, `cbom.cdx.json`, `fips_findings.sarif`, `cmvp_mapping.md`, `fips_assessment.md`, `fips_provenance.json`, `sha256sum` | $0 |
| **Baseline Rules & Catalogs (`rules/`)** | `[Custom-Made Tool]` | 37 AST security rules & externalized FIPS/CMVP/STIG catalogs | Policy definitions for Semgrep & host-native engines | $0 |
| **Semgrep OSS** | `[Open-Source Tools]` | AST-based Static Application Security Testing (SAST) | `semgrep_findings.json` | $0 |
| **Gitleaks** | `[Open-Source Tools]` | Hardcoded secrets & credential detection | `gitleaks_findings.json` | $0 |
| **Checkov** | `[Open-Source Tools]` | Infrastructure-as-Code (IaC) compliance scanner | `checkov_findings.json` | $0 |
| **Syft** | `[Open-Source Tools]` | Software Bill of Materials (SBOM) generator | `sbom.cdx.json` | $0 |
| **Grype** | `[Open-Source Tools]` | Offline CVE vulnerability matcher | `grype_findings.json` | $0 |
| **Trivy** | `[Open-Source Tools]` | Filesystem vulnerability & misconfig scanner | `trivy_findings.json` | $0 |
| **OpenSCAP (`oscap`)** | `[Open-Source Tools]` | SCAP / XCCDF DISA STIG benchmark evaluator | `oscap_results.xml` | $0 |
| **AWS CLI & EBS / KMS** | `[Third-Party Service]` | Cloud snapshot inspection & KMS key validation | AWS snapshot descriptors (optional) | $0 – $0.05 / scan ($0 mock) |
