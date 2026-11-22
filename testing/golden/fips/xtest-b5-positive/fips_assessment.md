# Static FIPS 140-3 Cryptographic Conformance Assessment

> **Target Identifier**: `<WS_NAME>`  
> **Generated**: <GENERATED_AT>
> **Engine**: `FIPSDiscovery <ENGINE_VERSION>` (Pure Python Stdlib)  
> **Files Inspected**: `19` (Python: `1`, Polyglot Source: `6`, Manifests: `6`, Deploy/IaC: `1`, OS Config: `5`; Workspace Total: `19`)  
> **NIST SP 800-53 Rev. 5 Controls**: `SC-13` (Primary), `SC-12`, `SC-8(1)`, `SC-28(1)`, `IA-7`, `SC-23`, `CM-6`  

---

## 1. Scope, Framing & Static Analysis Limitations

* **Module Validation Scope**: FIPS 140-3 validates **cryptographic modules** through the NIST Cryptographic Module Validation Program (CMVP). Applications and source code repositories are **not** module-validated as a whole.
* **Assessment Question**: This assessment evaluates static evidence for the question: *"Does this code perform all security-relevant cryptography through a FIPS 140-3 validated module, configured in its approved mode, using only approved algorithms and parameters?"*
* **Historical FIPS 140-2 Sunset**: All FIPS 140-2 module validation certificates transitioned to **Historical** status on **2026-09-21** and are flagged as assessment findings requiring migration to active FIPS 140-3 modules.
* **Indeterminate Static Posture**: Where static source or manifest inspection cannot confirm runtime module linkage, Operational Environment (OE), or approved-mode execution, the determination is recorded as `CANNOT_DETERMINE_STATICALLY` or `NEEDS_REVIEW`, never as a positive pass.

### Run-Specific Limitations
* Static source, manifest, and configuration inspection demonstrates configuration intent only; runtime verification on the deployed host/container is required to confirm FIPS provider self-tests and Operational Environment (OE) alignment.
* Python files are analyzed via the Python 'ast' module; Go, Java/Kotlin, JS/TS, C/C++, Rust, and C# files are analyzed with comment-stripping lexical detectors that do not resolve cross-file constants or dynamic reflection.
* Go native Cryptographic Module (fips140=only) maps to Active NIST FIPS 140-3 Certificate #5247 (v1.0.0, Geomys LLC, sunset 2031-04-26), but static inspection cannot prove compiled binary module version (GOFIPS140=v1.0.0 vs. unpinned latest) or runtime Operational Environment (OE) alignment on the deployed host.
* Upstream Node.js statically links a non-FIPS OpenSSL build unless backed by a shared-OpenSSL OS package; --force-fips and OPENSSL_CONF reflect static intent only.
* Python standard library ssl and hashlib link OpenSSL independently of pyca/cryptography, and alternative build tools (e.g., uv, poetry) may ignore pip.conf directives; verify dynamic OpenSSL FIPS linkage in the runtime environment.

---

## 2. Summary by Determination

| Determination | Count | Assessment Interpretation |
| :--- | :---: | :--- |
| **`FAIL` (Assessment Findings)** | **0** | Disallowed algorithm/mode/parameter, disabled FIPS configuration, unvalidated library, or Historical 140-2 module |
| **`WARN` (Assessment Warnings)** | **0** | Sub-baseline cryptographic configuration or library warning |
| **`NEEDS_REVIEW`** | **0** | Context-dependent primitive or unpinned dependency version requiring human disposition |
| **`CANNOT_DETERMINE_STATICALLY`** | **0** | Capable module detected, but runtime linkage/OE/approved mode cannot be proven statically |
| **`PASS` (Conformance Indicators)** | **41** | Approved algorithm/parameter or explicit approved-mode configuration indicator |

### Languages Assessed

| Language | Files Inspected | Approved-Mode Evidence | CMVP Status Note | `FAIL` | `WARN` | `NEEDS_REVIEW` | `CANNOT_DETERMINE_STATICALLY` | `PASS` |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `python` | `1` | `pip.conf:pip-conf-no-binary`, `requirements.txt:no-binary-cryptography`, `conf/openssl.cnf:fips_activated`, `etc/crypto-policies/config:FIPS`, `src/approved.c:4`, `src/approved.c:5`, `Dockerfile:FROM cgr.dev/chainguard/python:latest-fips` | cryptography 42.0.5 -> #4282 (FIPS 140-3 Active) | `0` | `0` | `0` | `0` | `8` |
| `go` | `1` | `src/approved.go:1`, `Dockerfile:3` | Go Cryptographic Module v1.0.0 -> #5247 (FIPS 140-3 Active; verify compiled GOFIPS140 version & runtime OE). | `0` | `0` | `0` | `0` | `7` |
| `java` | `1` | `conf/java.security:security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `src/Approved.java:6` | bc-fips 2.0.0 -> #4743 (FIPS 140-3 Active) | `0` | `0` | `0` | `0` | `6` |
| `node` | `1` | `Dockerfile:5`, `package.json:6` | No manifest cryptographic module mapped (source/config inspection only). | `0` | `0` | `0` | `0` | `5` |
| `native` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `0` | `0` | `0` | `0` | `4` |
| `rust` | `1` | `Cargo.toml:aws-lc-rs[fips]`, `Dockerfile:FROM cgr.dev/chainguard/python:latest-fips` | aws-lc-rs 1.9.3 -> #4759 (FIPS 140-3 Active) | `0` | `0` | `0` | `0` | `4` |
| `dotnet` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `0` | `0` | `0` | `0` | `3` |

---

## 3. CMVP Module Mapping Summary

| Dependency | Version | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence |
| :--- | :---: | :---: | :--- | :--- |
| **bc-fips** | `2.0.0` | `PASS` | `#4743` (FIPS 140-3 · Active) | `conf/java.security:security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `src/Approved.java:6` |
| **cryptography** | `42.0.5` | `PASS` | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `conf/openssl.cnf:fips_activated`, `etc/crypto-policies/config:FIPS`, `src/approved.c:4`, `src/approved.c:5`, `Dockerfile:FROM cgr.dev/chainguard/python:latest-fips`, `pip.conf:pip-conf-no-binary`, `requirements.txt:no-binary-cryptography` |
| **aws-lc-rs** | `1.9.3` | `PASS` | `#4759` (FIPS 140-3 · Active) | `Dockerfile:FROM cgr.dev/chainguard/python:latest-fips`, `Cargo.toml:aws-lc-rs[fips]` |

---

## 4. Actionable Assessment Findings (`FAIL` / `WARN`)

*No `FAIL` or `WARN` assessment findings were detected in static source or configuration files.*
---

## 5. Items Requiring Human or Runtime Verification (`NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY`)

*No indeterminate items pending human or runtime verification.*

---

## 6. Positive Conformance Indicators (`PASS`)

| Finding ID | Rule | Location | Subject | Indicator Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fipsdisc-1570c39b241b772c` | `fips-cmvp:aws-lc-fips` | `Cargo.lock` | `aws-lc-rs` | CMVP-validated module alignment & approved-mode intent: aws-lc-rs (1.9.3) |
| `fipsdisc-69a2c7cbc4adac40` | `fips-cfg:rust-fips-feature` | `Cargo.toml:1` | `cargo:fips-feature` | Cargo 'fips' feature enabled for validated Rust cryptographic provider |
| `fipsdisc-cbe0963d49adddee` | `fips-cfg:container-fips-base-image` | `Dockerfile:1` | `cgr.dev/chainguard/python:latest-fips` | Container base image ships CMVP-validated module (Chainguard (OpenSSL FIPS Provider)) |
| `fipsdisc-b4b3a0b5a60cd396` | `fips-cfg:go-fips140-build-validated` | `Dockerfile:3` | `go:gofips140` | Go build pins validated FIPS 140-3 module (GOFIPS140=v1.0.0, CMVP #5247) |
| `fipsdisc-87d4cb628bb91451` | `fips-cfg:node-openssl-conf-fips` | `Dockerfile:4` | `node:OPENSSL_CONF` | OPENSSL_CONF correlated with active OpenSSL FIPS configuration |
| `fipsdisc-116be13a2db7e061` | `fips-cfg:node-fips-enabled` | `Dockerfile:5` | `node:fips` | Node.js immutable FIPS mode flag enabled (--force-fips) |
| `fipsdisc-04dcf2b86ae0183f` | `fips-cfg:java-security-fips-provider` | `conf/java.security:1` | `java.security:security.provider.1` | Java FIPS cryptographic provider configuration indicator detected (BC-FIPS approved-only coupled) |
| `fipsdisc-1b752ce46102533a` | `fips-cfg:openssl-fips-activated` | `conf/openssl.cnf:6` | `openssl.cnf:fips_sect` | OpenSSL 3 FIPS provider activation indicator detected |
| `fipsdisc-412bc03f3be5c08c` | `fips-cfg:crypto-policy-fips` | `etc/crypto-policies/config:1` | `crypto-policies:config` | System cryptographic policy set to FIPS profile |
| `fipsdisc-0e2286e6638543e2` | `fips-cfg:kernel-fips-enabled` | `etc/default/grub:1` | `grub:fips` | Kernel FIPS boot parameter (fips=1) configured |
| `fipsdisc-f67c08439834e90f` | `fips-cfg:node-fips-enabled` | `package.json:6` | `node:fips` | Node.js immutable FIPS mode flag enabled (--force-fips) |
| `fipsdisc-b445e2859480754d` | `fips-cmvp:bc-fips-v2` | `pom.xml` | `bc-fips` | CMVP-validated module alignment & approved-mode intent: bc-fips (2.0.0) |
| `fipsdisc-85acaad7f00c5f5b` | `fips-cmvp:cryptography-pyca` | `requirements.txt` | `cryptography` | CMVP-validated module alignment & approved-mode intent: cryptography (42.0.5) |
| `fipsdisc-91a370c3fdd48b4b` | `fips-alg:sha256` | `src/Approved.cs:4` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-ed3b457103ce4b2d` | `fips-alg:aes` | `src/Approved.cs:5` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-0e1bd62ce61124c1` | `fips-alg:rsa` | `src/Approved.cs:6` | `rsa` | Approved RSA modulus size (3072 bits) |
| `fipsdisc-12e8fb11d6a76eaf` | `fips-cfg:java-security-fips-provider` | `src/Approved.java:6` | `java.security:security.provider.1` | Java BC-FIPS approved-only mode enabled |
| `fipsdisc-939a5aab95e71131` | `fips-alg:sha256` | `src/Approved.java:7` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-751864f93fcfe500` | `fips-alg:aes` | `src/Approved.java:8` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-4369a1c9ffc05a1c` | `fips-tls:tls1.3` | `src/Approved.java:9` | `tls1.3` | Approved TLS protocol version configured: TLS1.3 |
| `fipsdisc-a9b1dda9bb35c1ad` | `fips-cfg:openssl-fips-activated` | `src/approved.c:4` | `openssl.cnf:fips_sect` | OpenSSL 3 FIPS provider activation indicator detected |
| `fipsdisc-581f4148ced2e4c4` | `fips-cfg:openssl-fips-activated` | `src/approved.c:5` | `openssl.cnf:fips_sect` | OpenSSL 3 FIPS provider activation indicator detected |
| `fipsdisc-28a09e1b2e1723d8` | `fips-alg:sha256` | `src/approved.c:6` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-62189201fee8da51` | `fips-alg:aes` | `src/approved.c:7` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-15d38de1ca58b4c9` | `fips-cfg:go-fips-enabled` | `src/approved.go:1` | `go:fips140` | Go FIPS 140 cryptographic module strict mode enabled (fips140=only) |
| `fipsdisc-eb05b8db49f965dc` | `fips-alg:sha256` | `src/approved.go:12` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-939028a406254643` | `fips-alg:aes` | `src/approved.go:13` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-447aa3fa2227b598` | `fips-alg:rsa` | `src/approved.go:14` | `rsa` | Approved RSA modulus size (3072 bits) |
| `fipsdisc-12fa4e9571e36b25` | `fips-alg:ecdsa` | `src/approved.go:15` | `ecdsa` | Approved elliptic curve / EdDSA parameter: p-256 |
| `fipsdisc-167ec108d0c110b5` | `fips-tls:tls1.3` | `src/approved.go:16` | `tls1.3` | Approved TLS protocol version configured: TLS1.3 |
| `fipsdisc-c48db04ea288a871` | `fips-alg:sha256` | `src/approved.js:3` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-63cecf5c6b4962e0` | `fips-alg:hmac-sha256` | `src/approved.js:4` | `hmac-sha256` | Approved MAC algorithm: HMAC-SHA256 |
| `fipsdisc-6a010bee86512f6f` | `fips-alg:drbg` | `src/approved.py:7` | `drbg` | CSPRNG / DRBG interface invoked (secrets.token_bytes) |
| `fipsdisc-31a2b80a366e3c3a` | `fips-alg:aes` | `src/approved.py:8` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-8bd64e1e48b17517` | `fips-alg:sha256` | `src/approved.py:9` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-93089b6c6bac249f` | `fips-alg:hmac-sha256` | `src/approved.py:10` | `hmac-sha256` | Approved MAC algorithm: HMAC-SHA256 |
| `fipsdisc-5bb320dec4b78f36` | `fips-alg:rsa` | `src/approved.py:11` | `rsa` | Approved RSA modulus size (3072 bits) |
| `fipsdisc-3194f07c60d0dc53` | `fips-alg:ecdsa` | `src/approved.py:12` | `ecdsa` | Approved elliptic curve / EdDSA parameter: secp256r1 |
| `fipsdisc-ff69c6852cf46441` | `fips-alg:ed25519` | `src/approved.py:13` | `ed25519` | Approved elliptic curve / EdDSA parameter: ed25519 |
| `fipsdisc-2ec5380ef2bf3a19` | `fips-alg:sha256` | `src/approved.rs:1` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-33acb5d087f79f8f` | `fips-alg:sha256` | `src/approved.rs:2` | `sha256` | Approved hash function: SHA256 |

---

## 7. Data Catalog Versions & Integrity

| Catalog File | Version | Last Updated | SHA-256 Digest |
| :--- | :---: | :---: | :--- |
| `rules/fips_algorithm_policy.json` | `1.0.0` | `2026-11-15` | `e8ae4880af3f1f0e2f55f565fadd87788cb0096d1756fffd6a62b44498d84823` |
| `rules/cmvp_catalog.json` | `1.1.0` | `2026-11-21` | `ad725921075a91abe2902d901aa8dd6947be5c3b273e8dd685e2975bb7ca2f2d` |
| `rules/crypto_catalog.json` | `1.1.0` | `2026-11-15` | `587b6e9bbd38c7f354e374c3b161a36eeaec2a586b5f4fddc0b75816a89a7e51` |
| `rules/profiles/go.json` | `1.0.0` | `2026-11-21` | `11f281a16df6c700a0594f813a3d7d83348c45f743c37e3535cdae2792810406` |
| `rules/profiles/java.json` | `1.0.0` | `2026-11-21` | `dbc9a2b7abe59eedce76e38ac2538df9e474600d14522c4939a87a032c3d6817` |
| `rules/profiles/node.json` | `1.0.0` | `2026-11-21` | `1646fd73cfe5e35ce395a550db06de5a18c1c2cb61bf11d5232c56272c178ee6` |

