# NIST CMVP Cryptographic Module Mapping & Approved-Mode Traceability

> **Target Identifier**: `39acb8e3e27436455c3ffc8ed5225a66c1ea97b678be3b73fbf22de894148cc8`  
> **Generated**: <GENERATED_AT>
> **CMVP Reference Snapshot**: `v1.1.0` (Retrieved `2026-11-21`)  
> **Primary Control**: NIST SP 800-53 Rev. 5 `SC-13` (Cryptographic Protection) & `IA-7`  

---

## 1. Module Validation & Configuration Intent Matrix

> **Assessment Framing**: FIPS 140-3 validates cryptographic modules through NIST CMVP, never whole applications or source repositories. Static mapping identifies candidate CMVP certificates and configuration intent only; runtime Operational Environment (OE) verification is mandatory. Note that all FIPS 140-2 certificates moved to **Historical** status on **2026-09-21**.

| Dependency / Module | Version | Ecosystem | Manifest | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence | Verification Condition |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- | :--- |
| **pycryptodome** | `3.9.9` | `python` | `gateway/requirements.txt` | `FAIL` (`NOT_VALIDATED`) | *None (`NOT_VALIDATED`)* | *None in repo* | Detected version '3.9.9' is below baseline minimum '3.19.1'. |
| **golang.org/x/crypto** | `0.17.0` | `go` | `partner-client/go.mod` | `FAIL` (`NOT_VALIDATED`) | *None (`NOT_VALIDATED`)* | *None in repo* | Version '0.17.0' meets maintenance minimums, but 'golang.org/x/crypto' is not a NIST CMVP FIPS 140-3 validated cryptographic module. Packages under golang.org/x/crypto lie outside the Go Cryptographic Module boundary (GODEBUG=fips140=on / BoringCrypto) and are not FIPS 140-3 validated. |
| **bc-fips** | `1.0.2.5` | `java` | `signer/pom.xml` | `FAIL` (`FAIL_HISTORICAL_CERT`) | `#3673` (FIPS 140-2 · Historical) | `signer/conf/java.security:security.provider.1=sun.security.provider.Sun` | BC-FJA 1.0.2.x holds only FIPS 140-2 certificate #3673, which moved to Historical status on 2026-09-21; upgrade to BC-FJA 2.0.x (FIPS 140-3 cert #4743). |

---
*Catalog Integrity (`rules/cmvp_catalog.json`)*: SHA-256 `ad725921075a91abe2902d901aa8dd6947be5c3b273e8dd685e2975bb7ca2f2d` (CHECKSUM_ONLY)

