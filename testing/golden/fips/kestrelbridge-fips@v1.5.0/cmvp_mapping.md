# NIST CMVP Cryptographic Module Mapping & Approved-Mode Traceability

> **Target Identifier**: `f7460dea15ac162c77faa74d5d72d54ba919e494503e8e21a7773254749249ec`  
> **Generated**: <GENERATED_AT>
> **CMVP Reference Snapshot**: `v1.1.0` (Retrieved `2026-11-21`)  
> **Primary Control**: NIST SP 800-53 Rev. 5 `SC-13` (Cryptographic Protection) & `IA-7`  

---

## 1. Module Validation & Configuration Intent Matrix

> **Assessment Framing**: FIPS 140-3 validates cryptographic modules through NIST CMVP, never whole applications or source repositories. Static mapping identifies candidate CMVP certificates and configuration intent only; runtime Operational Environment (OE) verification is mandatory. Note that all FIPS 140-2 certificates moved to **Historical** status on **2026-09-21**.

| Dependency / Module | Version | Ecosystem | Manifest | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence | Verification Condition |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- | :--- |
| **cryptography** | `42.0.5` | `python` | `gateway/requirements.txt` | `CANNOT_DETERMINE_STATICALLY` (`CAPABLE_IF_CONFIGURED`) | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | *None in repo* | PyCA cryptography must be dynamically linked against the host's validated OpenSSL 3 FIPS provider (not default static PyPI wheels) with FIPS mode enabled. |
| **golang.org/x/crypto** | `0.17.0` | `go` | `partner-client/go.mod` | `FAIL` (`NOT_VALIDATED`) | *None (`NOT_VALIDATED`)* | *None in repo* | Version '0.17.0' meets maintenance minimums, but 'golang.org/x/crypto' is not a NIST CMVP FIPS 140-3 validated cryptographic module. Packages under golang.org/x/crypto lie outside the Go Cryptographic Module boundary (GODEBUG=fips140=on / BoringCrypto) and are not FIPS 140-3 validated. |
| **bc-fips** | `2.0.0` | `java` | `signer/pom.xml` | `FAIL` (`APPROVED_MODE_DISABLED`) | `#4743` (FIPS 140-3 · Active) | `signer/conf/java.security:security.provider.1=sun.security.provider.Sun` | BC-FJA 2.x requires JVM provider registration and CryptoServicesRegistrar.setApprovedOnlyMode(true). |

---
*Catalog Integrity (`rules/cmvp_catalog.json`)*: SHA-256 `ad725921075a91abe2902d901aa8dd6947be5c3b273e8dd685e2975bb7ca2f2d` (CHECKSUM_ONLY)

