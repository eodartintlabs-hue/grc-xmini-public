# NIST CMVP Cryptographic Module Mapping & Approved-Mode Traceability

> **Target Identifier**: `<WS_NAME>`  
> **Generated**: <GENERATED_AT>
> **CMVP Reference Snapshot**: `v1.1.0` (Retrieved `2026-11-21`)  
> **Primary Control**: NIST SP 800-53 Rev. 5 `SC-13` (Cryptographic Protection) & `IA-7`  

---

## 1. Module Validation & Configuration Intent Matrix

> **Assessment Framing**: FIPS 140-3 validates cryptographic modules through NIST CMVP, never whole applications or source repositories. Static mapping identifies candidate CMVP certificates and configuration intent only; runtime Operational Environment (OE) verification is mandatory. Note that all FIPS 140-2 certificates moved to **Historical** status on **2026-09-21**.

| Dependency / Module | Version | Ecosystem | Manifest | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence | Verification Condition |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- | :--- |
| **bc-fips** | `2.0.0` | `java` | `pom.xml` | `PASS` (`CONFORMANT_INDICATOR`) | `#4743` (FIPS 140-3 · Active) | `conf/java.security:security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `src/Approved.java:6` | BC-FJA 2.x requires JVM provider registration and CryptoServicesRegistrar.setApprovedOnlyMode(true). |
| **cryptography** | `42.0.5` | `python` | `requirements.txt` | `PASS` (`CONFORMANT_INDICATOR`) | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `conf/openssl.cnf:fips_activated`, `etc/crypto-policies/config:FIPS`, `src/approved.c:4`, `src/approved.c:5`, `Dockerfile:FROM cgr.dev/chainguard/python:latest-fips`, `pip.conf:pip-conf-no-binary`, `requirements.txt:no-binary-cryptography` | PyCA cryptography must be dynamically linked against the host's validated OpenSSL 3 FIPS provider (not default static PyPI wheels) with FIPS mode enabled. |
| **aws-lc-rs** | `1.9.3` | `rust` | `Cargo.lock` | `PASS` (`CONFORMANT_INDICATOR`) | `#4759` (FIPS 140-3 · Active) | `Dockerfile:FROM cgr.dev/chainguard/python:latest-fips`, `Cargo.toml:aws-lc-rs[fips]` | aws-lc-rs / rustls requires Cargo feature 'fips' (or 'aws-lc-fips-sys') to link the CMVP-validated AWS-LC FIPS module. |

---
*Catalog Integrity (`rules/cmvp_catalog.json`)*: SHA-256 `ad725921075a91abe2902d901aa8dd6947be5c3b273e8dd685e2975bb7ca2f2d` (CHECKSUM_ONLY)

