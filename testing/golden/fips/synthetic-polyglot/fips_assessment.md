# Static FIPS 140-3 Cryptographic Conformance Assessment

> **Target Identifier**: `synthetic-polyglot-parity`  
> **Generated**: <GENERATED_AT>
> **Engine**: `FIPSDiscovery <ENGINE_VERSION>` (Pure Python Stdlib)  
> **Files Inspected**: `29` (Python: `3`, Polyglot Source: `8`, Manifests: `6`, Deploy/IaC: `8`, OS Config: `4`; Workspace Total: `30`)  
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
| **`FAIL` (Assessment Findings)** | **15** | Disallowed algorithm/mode/parameter, disabled FIPS configuration, unvalidated library, or Historical 140-2 module |
| **`WARN` (Assessment Warnings)** | **0** | Sub-baseline cryptographic configuration or library warning |
| **`NEEDS_REVIEW`** | **8** | Context-dependent primitive or unpinned dependency version requiring human disposition |
| **`CANNOT_DETERMINE_STATICALLY`** | **1** | Capable module detected, but runtime linkage/OE/approved mode cannot be proven statically |
| **`PASS` (Conformance Indicators)** | **34** | Approved algorithm/parameter or explicit approved-mode configuration indicator |

### Languages Assessed

| Language | Files Inspected | Approved-Mode Evidence | CMVP Status Note | `FAIL` | `WARN` | `NEEDS_REVIEW` | `CANNOT_DETERMINE_STATICALLY` | `PASS` |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `python` | `3` | `Dockerfile:system-openssl-linked`, `etc/crypto-policies/config:FIPS`, `etc/ssl/openssl.cnf:fips_activated`, `src/native.c:4`, `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal` | cryptography 42.0.5 -> #4282 (FIPS 140-3 Active) | `2` | `0` | `1` | `0` | `7` |
| `go` | `1` | `Containerfile:2`, `Dockerfile:4`, `src/service.go:1` | golang.org/x/crypto 0.28.0 (NOT_VALIDATED) | `2` | `0` | `0` | `0` | `4` |
| `java` | `2` | *None* | bc-fips 2.0.0 -> #4743 (FIPS 140-3 Active) | `2` | `0` | `5` | `1` | `2` |
| `node` | `2` | `Dockerfile:5` | crypto-js 4.2.0 (NOT_VALIDATED) | `3` | `0` | `2` | `0` | `3` |
| `native` | `1` | `etc/default/grub:fips=1`, `etc/crypto-policies/config:FIPS`, `etc/ssl/openssl.cnf:fips_activated`, `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal` | libcrypto.so.3 3 -> #4282 (FIPS 140-3 Active) | `0` | `0` | `0` | `0` | `4` |
| `rust` | `1` | `Cargo.toml:aws-lc-rs[fips]`, `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal` | aws-lc-rs 1.7.0 -> #4759 (FIPS 140-3 Active) | `1` | `0` | `0` | `0` | `4` |
| `dotnet` | `1` | `deploy/web.config:3` | No manifest cryptographic module mapped (source/config inspection only). | `0` | `0` | `0` | `0` | `4` |

---

## 3. CMVP Module Mapping Summary

| Dependency | Version | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence |
| :--- | :---: | :---: | :--- | :--- |
| **aws-lc-rs** | `1.7.0` | `PASS` | `#4759` (FIPS 140-3 · Active) | `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Cargo.toml:aws-lc-rs[fips]` |
| **golang.org/x/crypto** | `0.28.0` | `FAIL` | None | None |
| **crypto-js** | `4.2.0` | `FAIL` | None | None |
| **bc-fips** | `2.0.0` | `CANNOT_DETERMINE_STATICALLY` | `#4743` (FIPS 140-3 · Active) | None |
| **cryptography** | `42.0.5` | `PASS` | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `etc/crypto-policies/config:FIPS`, `etc/ssl/openssl.cnf:fips_activated`, `src/native.c:4`, `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:system-openssl-linked` |
| **libcrypto.so.3** | `3` | `PASS` | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `etc/default/grub:fips=1`, `etc/crypto-policies/config:FIPS`, `etc/ssl/openssl.cnf:fips_activated`, `Containerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal`, `Dockerfile:FROM registry.access.redhat.com/ubi9/ubi-minimal` |

---

## 4. Actionable Assessment Findings (`FAIL` / `WARN`)

### 4.1 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-582f023e02832588` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`config`)
* **Location**: `deploy/k8s.yaml:12`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `minVersion: VersionTLS10`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.2 [FAIL · HIGH] Non-approved TLS cipher suite configured
* **Finding ID**: `fipsdisc-42e53f7355d12863` | **Rule**: `fips-tls:unapproved-ciphersuite` | **Confidence**: `HIGH` (`config`)
* **Location**: `deploy/nginx/nginx.conf:4`
* **Controls**: `SC-8, SC-8(1), SC-13` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.3.1
* **Detail**: TLS configuration permits weak, anonymous, export, RC4, 3DES, MD5, or non-FIPS cipher suites.
* **Evidence Snippet**: `ssl_ciphers HIGH:!aNULL:!MD5:RC4;`
* **Remediation**: Restrict TLS 1.2/1.3 cipher suites to NIST SP 800-52 Rev. 2 §3.3.1 approved ECDHE/AES-GCM or AES-CCM suites.

### 4.3 [FAIL · HIGH] System cryptographic policy set to non-FIPS profile (DEFAULT)
* **Finding ID**: `fipsdisc-3bbfe62e2b85fb03` | **Rule**: `fips-cfg:crypto-policy-non-fips` | **Confidence**: `HIGH` (`config`)
* **Location**: `infra/image.pkr.hcl:3`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-52 Rev. 2
* **Detail**: System-wide crypto-policies configuration in 'infra/image.pkr.hcl' is set to 'DEFAULT' instead of 'FIPS'.
* **Evidence Snippet**: `inline = ["update-crypto-policies --set DEFAULT"]`
* **Remediation**: Set system-wide crypto policy to 'FIPS' (or 'FIPS:OSPP') using 'update-crypto-policies --set FIPS'.

### 4.4 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-5e5eccec414fe76b` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`config`)
* **Location**: `infra/main.tf:2`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04"`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.5 [FAIL · HIGH] System cryptographic policy set to non-FIPS profile (DEFAULT)
* **Finding ID**: `fipsdisc-8fb064f385748835` | **Rule**: `fips-cfg:crypto-policy-non-fips` | **Confidence**: `HIGH` (`config`)
* **Location**: `scripts/deploy.sh:2`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-52 Rev. 2
* **Detail**: System-wide crypto-policies configuration in 'scripts/deploy.sh' is set to 'DEFAULT' instead of 'FIPS'.
* **Evidence Snippet**: `update-crypto-policies --set LEGACY`
* **Remediation**: Set system-wide crypto policy to 'FIPS' (or 'FIPS:OSPP') using 'update-crypto-policies --set FIPS'.

### 4.6 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-354ae335c85e0328` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/CryptoService.java:7`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `MessageDigest.getInstance("MD5");`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.7 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-d01fbad4c1a637f8` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/KotlinCrypto.kt:7`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `MessageDigest.getInstance("MD5")`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.8 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-65f4e8658e0c8e24` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`ast`)
* **Location**: `src/app.py:14`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `weak_md5 = hashlib.md5(payload).hexdigest()`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.9 [FAIL · HIGH] Insecure block cipher mode: AES-ECB
* **Finding ID**: `fipsdisc-22e6d235f4b07b49` | **Rule**: `fips-mode:aes-ecb` | **Confidence**: `HIGH` (`ast`)
* **Location**: `src/app.py:15`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-38A Appendix A, NIST SP 800-38D
* **Detail**: Electronic Codebook (ECB) mode leaks plaintext block patterns and lacks semantic security for multi-block data.
* **Evidence Snippet**: `weak_ecb = Cipher(algorithms.AES(key), modes.ECB())`
* **Remediation**: Replace ECB mode with authenticated AES-GCM (SP 800-38D) or AES-CBC with random IV and HMAC.

### 4.10 [FAIL · HIGH] Non-approved stream cipher: RC4 / ARCFOUR
* **Finding ID**: `fipsdisc-0195fcbea54af02a` | **Rule**: `fips-alg:rc4` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/crypto.ts:4`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3
* **Detail**: RC4 has severe statistical biases, is prohibited in TLS (RFC 7465 / SP 800-52 Rev. 2), and is not FIPS-approved.
* **Evidence Snippet**: `export const c = crypto.createCipheriv('rc4', Buffer.alloc(16), '');`
* **Remediation**: Replace RC4 with AES-GCM or AES-CTR+HMAC.

### 4.11 [FAIL · HIGH] Non-approved stream cipher: RC4 / ARCFOUR
* **Finding ID**: `fipsdisc-7248bc0c49b8969c` | **Rule**: `fips-alg:rc4` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/index.js:4`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3
* **Detail**: RC4 has severe statistical biases, is prohibited in TLS (RFC 7465 / SP 800-52 Rev. 2), and is not FIPS-approved.
* **Evidence Snippet**: `const legacy = crypto.createCipheriv('rc4', Buffer.alloc(16), '');`
* **Remediation**: Replace RC4 with AES-GCM or AES-CTR+HMAC.

### 4.12 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-2ba6daa5a020f2be` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/lib.rs:4`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `let _ = md5::Md5::new();`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.13 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-256ed272847e9596` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/service.go:11`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `_ = &tls.Config{MinVersion: tls.VersionTLS10}`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.14 [FAIL · MEDIUM] No NIST CMVP validation certificate for dependency: golang.org/x/crypto (0.28.0)
* **Finding ID**: `fipsdisc-d2950e7044731809` | **Rule**: `fips-cmvp:unvalidated:golang-x-crypto` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `go.mod`
* **Controls**: `SC-13` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Version '0.28.0' meets maintenance minimums, but 'golang.org/x/crypto' is not a NIST CMVP FIPS 140-3 validated cryptographic module. Packages under golang.org/x/crypto lie outside the Go Cryptographic Module boundary (GODEBUG=fips140=on / BoringCrypto) and are not FIPS 140-3 validated.
* **Remediation**: Ensure FIPS-regulated primitives use Go standard library 'crypto/*' with GODEBUG=fips140=only (Go 1.24+) or BoringCrypto rather than unvalidated golang.org/x/crypto packages.

### 4.15 [FAIL · MEDIUM] No NIST CMVP validation certificate for dependency: crypto-js (4.2.0)
* **Finding ID**: `fipsdisc-47783e222df08398` | **Rule**: `fips-cmvp:unvalidated:crypto-js` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `package.json`
* **Controls**: `SC-13` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Active development of crypto-js has been discontinued; pure JS crypto lacks constant-time side-channel resistance and has no FIPS 140-3 validation.
* **Remediation**: Migrate to Node.js built-in 'node:crypto' (compiled against a FIPS-validated OpenSSL provider) or Web Crypto API (SubtleCrypto).

---

## 5. Items Requiring Human or Runtime Verification (`NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY`)

| Finding ID | Determination | Location | Subject | Controls | Verification Requirement |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `fipsdisc-2ac7d94db2628cca` | `NEEDS_REVIEW` | `etc/java/java.security:1` | `java.security:security.provider.1` | `SC-13, CM-6` | Bouncy Castle FIPS provider 'org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider' is configured in 'etc/java/java.security', but no static approved-only mode enforcement (org.bouncycastle.fips.approved_only=true or CryptoServicesRegistrar.setApprovedOnlyMode(true)) was detected in scope. Under the BC-FJA v2 (NIST CMVP #4743) security policy, BouncyCastleFipsProvider operates in general non-approved mode unless approved-only mode is explicitly enabled. |
| `fipsdisc-3fc9f09d4fe119b7` | `NEEDS_REVIEW` | `src/CryptoService.java:3` | `java.security:security.provider.1` | `SC-13, CM-6` | Bouncy Castle FIPS provider 'BouncyCastleFipsProvider' is configured in 'src/CryptoService.java', but no static approved-only mode enforcement (org.bouncycastle.fips.approved_only=true or CryptoServicesRegistrar.setApprovedOnlyMode(true)) was detected in scope. Under the BC-FJA v2 (NIST CMVP #4743) security policy, BouncyCastleFipsProvider operates in general non-approved mode unless approved-only mode is explicitly enabled. |
| `fipsdisc-6ad4d6d3897b2764` | `NEEDS_REVIEW` | `src/CryptoService.java:6` | `java.security:security.provider.1` | `SC-13, CM-6` | Bouncy Castle FIPS provider 'BouncyCastleFipsProvider' is configured in 'src/CryptoService.java', but no static approved-only mode enforcement (org.bouncycastle.fips.approved_only=true or CryptoServicesRegistrar.setApprovedOnlyMode(true)) was detected in scope. Under the BC-FJA v2 (NIST CMVP #4743) security policy, BouncyCastleFipsProvider operates in general non-approved mode unless approved-only mode is explicitly enabled. |
| `fipsdisc-49cc991e0836019f` | `NEEDS_REVIEW` | `src/KotlinCrypto.kt:3` | `java.security:security.provider.1` | `SC-13, CM-6` | Bouncy Castle FIPS provider 'BouncyCastleFipsProvider' is configured in 'src/KotlinCrypto.kt', but no static approved-only mode enforcement (org.bouncycastle.fips.approved_only=true or CryptoServicesRegistrar.setApprovedOnlyMode(true)) was detected in scope. Under the BC-FJA v2 (NIST CMVP #4743) security policy, BouncyCastleFipsProvider operates in general non-approved mode unless approved-only mode is explicitly enabled. |
| `fipsdisc-0082a7f9d5218ae1` | `NEEDS_REVIEW` | `src/KotlinCrypto.kt:6` | `java.security:security.provider.1` | `SC-13, CM-6` | Bouncy Castle FIPS provider 'BouncyCastleFipsProvider' is configured in 'src/KotlinCrypto.kt', but no static approved-only mode enforcement (org.bouncycastle.fips.approved_only=true or CryptoServicesRegistrar.setApprovedOnlyMode(true)) was detected in scope. Under the BC-FJA v2 (NIST CMVP #4743) security policy, BouncyCastleFipsProvider operates in general non-approved mode unless approved-only mode is explicitly enabled. |
| `fipsdisc-cf4773928284aab4` | `NEEDS_REVIEW` | `src/app.py:13` | `md5` | `SC-13` | hashlib.md5 invokes MD5 with non-security indicators; confirm digest is never used for integrity, authentication, or signatures. |
| `fipsdisc-41e36925ec62e2db` | `NEEDS_REVIEW` | `src/crypto.ts:2` | `node:fips` | `SC-13` | Mutable Node.js FIPS activation detected in 'src/crypto.ts'. Both --enable-fips and runtime crypto.setFips(true/1) allow application or dependency code to disable FIPS mode at runtime via crypto.setFips(false), and upstream Node.js statically links a non-FIPS OpenSSL build unless backed by a shared-OpenSSL OS package. |
| `fipsdisc-823f736781937bf5` | `NEEDS_REVIEW` | `src/index.js:2` | `node:fips` | `SC-13` | Mutable Node.js FIPS activation detected in 'src/index.js'. Both --enable-fips and runtime crypto.setFips(true/1) allow application or dependency code to disable FIPS mode at runtime via crypto.setFips(false), and upstream Node.js statically links a non-FIPS OpenSSL build unless backed by a shared-OpenSSL OS package. |
| `fipsdisc-b445e2859480754d` | `CANNOT_DETERMINE_STATICALLY` | `pom.xml` | `bc-fips` | `SC-13, IA-7` | 'bc-fips' (2.0.0) can bind to BC-FJA (Bouncy Castle FIPS Java API) (cert #4743), but static source/manifests do not prove approved-mode activation. BC-FJA 2.x requires JVM provider registration and CryptoServicesRegistrar.setApprovedOnlyMode(true). |

---

## 6. Positive Conformance Indicators (`PASS`)

| Finding ID | Rule | Location | Subject | Indicator Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fipsdisc-a37dbd5d37a7c572` | `fips-cmvp:aws-lc-fips` | `Cargo.toml` | `aws-lc-rs` | CMVP-validated module alignment & approved-mode intent: aws-lc-rs (1.7.0) |
| `fipsdisc-69a2c7cbc4adac40` | `fips-cfg:rust-fips-feature` | `Cargo.toml:1` | `cargo:fips-feature` | Cargo 'fips' feature enabled for validated Rust cryptographic provider |
| `fipsdisc-bf4bf854a43d088f` | `fips-cfg:container-fips-base-image` | `Containerfile:1` | `registry.access.redhat.com/ubi9/ubi-minimal` | Container base image ships CMVP-validated module (Red Hat, Inc.) |
| `fipsdisc-726332d06f2f2232` | `fips-cfg:go-fips-enabled` | `Containerfile:2` | `go:fips140` | Go FIPS 140 cryptographic module strict mode enabled (fips140=only) |
| `fipsdisc-80a97de1c7a69822` | `fips-cfg:container-fips-base-image` | `Dockerfile:1` | `registry.access.redhat.com/ubi9/ubi-minimal` | Container base image ships CMVP-validated module (Red Hat, Inc.) |
| `fipsdisc-1235ce7f498e58ec` | `fips-cfg:go-fips-enabled` | `Dockerfile:4` | `go:fips140` | Go FIPS 140 cryptographic module strict mode enabled (fips140=only) |
| `fipsdisc-116be13a2db7e061` | `fips-cfg:node-fips-enabled` | `Dockerfile:5` | `node:fips` | Node.js immutable FIPS mode flag enabled (--force-fips) |
| `fipsdisc-1a14f2727522d5af` | `fips-tls:tls1.2` | `deploy/nginx/nginx.conf:3` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-80ba08a898f18be5` | `fips-cfg:dotnet-fips-enabled` | `deploy/web.config:3` | `dotnet:enforceFIPSPolicy` | .NET enforceFIPSPolicy enabled |
| `fipsdisc-412bc03f3be5c08c` | `fips-cfg:crypto-policy-fips` | `etc/crypto-policies/config:1` | `crypto-policies:config` | System cryptographic policy set to FIPS profile |
| `fipsdisc-0e2286e6638543e2` | `fips-cfg:kernel-fips-enabled` | `etc/default/grub:1` | `grub:fips` | Kernel FIPS boot parameter (fips=1) configured |
| `fipsdisc-438c0a41cf6be437` | `fips-cfg:openssl-fips-activated` | `etc/ssl/openssl.cnf:6` | `openssl.cnf:fips_sect` | OpenSSL 3 FIPS provider activation indicator detected |
| `fipsdisc-17c8bb51a05272c2` | `fips-cmvp:openssl-3-fips` | `lib/libcrypto.so.3` | `libcrypto.so.3` | CMVP-validated module alignment & approved-mode intent: libcrypto.so.3 (3) |
| `fipsdisc-85acaad7f00c5f5b` | `fips-cmvp:cryptography-pyca` | `requirements.txt` | `cryptography` | CMVP-validated module alignment & approved-mode intent: cryptography (42.0.5) |
| `fipsdisc-f8cf325d3574159b` | `fips-alg:sha256` | `src/Crypto.cs:4` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-fc3ae8c6820bbd62` | `fips-alg:aes` | `src/Crypto.cs:5` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-7ecfad7e63e6ef73` | `fips-alg:rsa` | `src/Crypto.cs:6` | `rsa` | Approved RSA modulus size (2048 bits) |
| `fipsdisc-44611952b430d662` | `fips-alg:aes` | `src/CryptoService.java:8` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-78dcf9f4afbb22b2` | `fips-alg:aes` | `src/KotlinCrypto.kt:8` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-c91242d8ab63bfa6` | `fips-alg:drbg` | `src/app.py:9` | `drbg` | CSPRNG / DRBG interface invoked (secrets.token_bytes) |
| `fipsdisc-7ed403a8e712efa8` | `fips-alg:aes` | `src/app.py:10` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-ab1c03b32c358089` | `fips-alg:sha256` | `src/app.py:11` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-72529a777ba00702` | `fips-alg:hmac-sha256` | `src/app.py:12` | `hmac-sha256` | Approved MAC algorithm: HMAC-SHA256 |
| `fipsdisc-9eaf40bd8cdcdd56` | `fips-alg:rsa` | `src/app.py:16` | `rsa` | Approved RSA modulus size (2048 bits) |
| `fipsdisc-a9a443188dff5890` | `fips-alg:ecdsa` | `src/app.py:17` | `ecdsa` | Approved elliptic curve / EdDSA parameter: secp256r1 |
| `fipsdisc-9b73f8db5bf908c9` | `fips-alg:sha256` | `src/crypto.ts:3` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-54613461a84ac0ad` | `fips-alg:sha256` | `src/index.js:3` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-aab03f0e88ab575b` | `fips-alg:sha256` | `src/lib.rs:1` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-f9f021ecf428a90e` | `fips-alg:sha256` | `src/lib.rs:3` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-2a97666d33775453` | `fips-cfg:openssl-fips-activated` | `src/native.c:4` | `openssl.cnf:fips_sect` | OpenSSL 3 FIPS provider activation indicator detected |
| `fipsdisc-05ca59f633c7ba45` | `fips-alg:sha256` | `src/native.c:5` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-bda79d9994534a6a` | `fips-alg:aes` | `src/native.c:6` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-81dad8047a946e1b` | `fips-cfg:go-fips-enabled` | `src/service.go:1` | `go:fips140` | Go FIPS 140 cryptographic module strict mode enabled (fips140=only) |
| `fipsdisc-fcaf1380d094487f` | `fips-alg:sha256` | `src/service.go:10` | `sha256` | Approved hash function: SHA256 |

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

