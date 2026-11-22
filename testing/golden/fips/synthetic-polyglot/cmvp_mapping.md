# NIST CMVP Cryptographic Module Mapping & Approved-Mode Traceability

> **Target Identifier**: `synthetic-polyglot-parity`  
> **Generated**: <GENERATED_AT>
> **CMVP Reference Snapshot**: `v1.1.0` (Retrieved `2026-11-21`)  
> **Primary Control**: NIST SP 800-53 Rev. 5 `SC-13` (Cryptographic Protection) & `IA-7`  

---

## 1. Module Validation & Configuration Intent Matrix

> **Assessment Framing**: FIPS 140-3 validates cryptographic modules through NIST CMVP, never whole applications or source repositories. Static mapping identifies candidate CMVP certificates and configuration intent only; runtime Operational Environment (OE) verification is mandatory. Note that all FIPS 140-2 certificates moved to **Historical** status on **2026-09-21**.

| Dependency / Module | Version | Ecosystem | Manifest | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence | Verification Condition |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- | :--- |
| **aws-lc-rs** | `1.7.0` | `rust` | `Cargo.toml` | `PASS` (`CONFORMANT_INDICATOR`) | `#4759` (FIPS 140-3 · Active) | `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Cargo.toml:aws-lc-rs[fips]` | aws-lc-rs / rustls requires Cargo feature 'fips' (or 'aws-lc-fips-sys') to link the CMVP-validated AWS-LC FIPS module. |
| **golang.org/x/crypto** | `0.28.0` | `go` | `go.mod` | `FAIL` (`NOT_VALIDATED`) | *None (`NOT_VALIDATED`)* | *None in repo* | Version '0.28.0' meets maintenance minimums, but 'golang.org/x/crypto' is not a NIST CMVP FIPS 140-3 validated cryptographic module. Packages under golang.org/x/crypto lie outside the Go Cryptographic Module boundary (GODEBUG=fips140=on / BoringCrypto) and are not FIPS 140-3 validated. |
| **crypto-js** | `4.2.0` | `javascript` | `package.json` | `FAIL` (`NOT_VALIDATED`) | *None (`NOT_VALIDATED`)* | *None in repo* | Active development of crypto-js has been discontinued; pure JS crypto lacks constant-time side-channel resistance and has no FIPS 140-3 validation. |
| **bc-fips** | `2.0.0` | `java` | `pom.xml` | `PASS` (`CONFORMANT_INDICATOR`) | `#4743` (FIPS 140-3 · Active) | `etc/java/java.security:security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `src/CryptoService.java:3`, `src/CryptoService.java:6`, `src/KotlinCrypto.kt:3`, `src/KotlinCrypto.kt:6` | BC-FJA 2.x requires JVM provider registration and CryptoServicesRegistrar.setApprovedOnlyMode(true). |
| **cryptography** | `42.0.5` | `python` | `requirements.txt` | `PASS` (`CONFORMANT_INDICATOR`) | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `etc/crypto-policies/config:FIPS`, `etc/ssl/openssl.cnf:fips_activated`, `src/native.c:4`, `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:system-openssl-linked` | PyCA cryptography must be dynamically linked against the host's validated OpenSSL 3 FIPS provider (not default static PyPI wheels) with FIPS mode enabled. |
| **libcrypto.so.3** | `3` | `system` | `lib/libcrypto.so.3` | `PASS` (`CONFORMANT_INDICATOR`) | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `etc/default/grub:fips=1`, `etc/crypto-policies/config:FIPS`, `etc/ssl/openssl.cnf:fips_activated`, `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal` | Requires OpenSSL 3 FIPS provider activation ([fips_sect] activate = 1 / default_properties = fips=yes or OSSL_PROVIDER_load('fips')). |

---
*Catalog Integrity (`rules/cmvp_catalog.json`)*: SHA-256 `ad725921075a91abe2902d901aa8dd6947be5c3b273e8dd685e2975bb7ca2f2d` (CHECKSUM_ONLY)

