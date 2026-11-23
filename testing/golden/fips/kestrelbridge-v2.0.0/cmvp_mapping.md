# NIST CMVP Cryptographic Module Mapping & Approved-Mode Traceability

> **Target Identifier**: `3d8bc1cab975b19bca17fb616140f77cb030eea0d94afd9b3fe9b9769436d3be`  
> **Generated**: <GENERATED_AT>
> **CMVP Reference Snapshot**: `v1.1.0` (Retrieved `2026-11-21`)  
> **Primary Control**: NIST SP 800-53 Rev. 5 `SC-13` (Cryptographic Protection) & `IA-7`  

---

## 1. Module Validation & Configuration Intent Matrix

> **Assessment Framing**: FIPS 140-3 validates cryptographic modules through NIST CMVP, never whole applications or source repositories. Static mapping identifies candidate CMVP certificates and configuration intent only; runtime Operational Environment (OE) verification is mandatory. Note that all FIPS 140-2 certificates moved to **Historical** status on **2026-09-21**.

| Dependency / Module | Version | Ecosystem | Manifest | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence | Verification Condition |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- | :--- |
| **cryptography** | `42.0.5` | `python` | `gateway/requirements.txt` | `PASS` (`CONFORMANT_INDICATOR`) | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `appliance/rootfs/etc/crypto-policies/config:FIPS`, `appliance/rootfs/etc/pki/tls/openssl.cnf:fips_activated`, `gateway/Dockerfile:FROM registry.access.redhat.com/ubi9/python-312`, `gateway/Dockerfile:system-openssl-linked` | PyCA cryptography must be dynamically linked against the host's validated OpenSSL 3 FIPS provider (not default static PyPI wheels) with FIPS mode enabled. |
| **bc-fips** | `2.0.0` | `java` | `signer/pom.xml` | `PASS` (`CONFORMANT_INDICATOR`) | `#4743` (FIPS 140-3 · Active) | `signer/conf/java.security:security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:13` | BC-FJA 2.x requires JVM provider registration and CryptoServicesRegistrar.setApprovedOnlyMode(true). |

---
*Catalog Integrity (`rules/cmvp_catalog.json`)*: SHA-256 `ad725921075a91abe2902d901aa8dd6947be5c3b273e8dd685e2975bb7ca2f2d` (CHECKSUM_ONLY)

