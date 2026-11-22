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
| **bc-fips** | `1.0.2.5` | `java` | `pom.xml` | `FAIL` (`FAIL_HISTORICAL_CERT`) | `#3673` (FIPS 140-2 · Historical) | `coregistered-java/conf/java.security:security.provider.2=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `coregistered-java/conf/java.security:security.provider.3=org.bouncycastle.jce.provider.BouncyCastleProvider` | BC-FJA 1.0.2.x holds only FIPS 140-2 certificate #3673, which moved to Historical status on 2026-09-21; upgrade to BC-FJA 2.0.x (FIPS 140-3 cert #4743). |
| **pycryptodome** | `3.20.0` | `python` | `requirements.txt` | `FAIL` (`NOT_VALIDATED`) | *None (`NOT_VALIDATED`)* | *None in repo* | Version '3.20.0' meets maintenance minimums, but 'pycryptodome' is not a NIST CMVP FIPS 140-3 validated cryptographic module. PyCryptodome and PyCryptodomex are actively maintained Python packages, but neither holds a NIST CMVP FIPS 140-2/140-3 module validation certificate. |

---
*Catalog Integrity (`rules/cmvp_catalog.json`)*: SHA-256 `ad725921075a91abe2902d901aa8dd6947be5c3b273e8dd685e2975bb7ca2f2d` (CHECKSUM_ONLY)

