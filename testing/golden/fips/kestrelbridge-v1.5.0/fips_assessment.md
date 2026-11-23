# Static FIPS 140-3 Cryptographic Conformance Assessment

> **Target Identifier**: `89b9e13e8d1d4a23d4c8ba0bf1f0de450f2d0f82c3ca63a4361e3e7d7afa5370`  
> **Generated**: <GENERATED_AT>
> **Engine**: `FIPSDiscovery <ENGINE_VERSION>` (Pure Python Stdlib)  
> **Files Inspected**: `21` (Python: `7`, Polyglot Source: `3`, Manifests: `4`, Deploy/IaC: `5`, OS Config: `2`; Workspace Total: `22`)  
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
| **`FAIL` (Assessment Findings)** | **6** | Disallowed algorithm/mode/parameter, disabled FIPS configuration, unvalidated library, or Historical 140-2 module |
| **`WARN` (Assessment Warnings)** | **0** | Sub-baseline cryptographic configuration or library warning |
| **`NEEDS_REVIEW`** | **2** | Context-dependent primitive or unpinned dependency version requiring human disposition |
| **`CANNOT_DETERMINE_STATICALLY`** | **1** | Capable module detected, but runtime linkage/OE/approved mode cannot be proven statically |
| **`PASS` (Conformance Indicators)** | **17** | Approved algorithm/parameter or explicit approved-mode configuration indicator |

### Languages Assessed

| Language | Files Inspected | Approved-Mode Evidence | CMVP Status Note | `FAIL` | `WARN` | `NEEDS_REVIEW` | `CANNOT_DETERMINE_STATICALLY` | `PASS` |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `python` | `7` | *None* | cryptography 42.0.5 -> #4282 (FIPS 140-3 Active) | `0` | `0` | `1` | `1` | `9` |
| `go` | `1` | *None* | golang.org/x/crypto 0.17.0 (NOT_VALIDATED) | `3` | `0` | `1` | `0` | `2` |
| `java` | `1` | *None* | bc-fips 2.0.0 -> #4743 (FIPS 140-3 Active) | `2` | `0` | `0` | `0` | `3` |
| `node` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `0` | `0` | `0` | `0` | `2` |

---

## 3. CMVP Module Mapping Summary

| Dependency | Version | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence |
| :--- | :---: | :---: | :--- | :--- |
| **cryptography** | `42.0.5` | `CANNOT_DETERMINE_STATICALLY` | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | None |
| **golang.org/x/crypto** | `0.17.0` | `FAIL` | None | None |
| **bc-fips** | `2.0.0` | `FAIL` | `#4743` (FIPS 140-3 · Active) | `signer/conf/java.security:security.provider.1=sun.security.provider.Sun` |

---

## 4. Actionable Assessment Findings (`FAIL` / `WARN`)

### 4.1 [FAIL · HIGH] Kernel command line omits fips=1 boot parameter
* **Finding ID**: `fipsdisc-a6afe65dfbd7e622` | **Rule**: `fips-cfg:kernel-fips-missing` | **Confidence**: `HIGH` (`config`)
* **Location**: `appliance/rootfs/etc/default/grub:6`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13
* **Detail**: GRUB bootloader configuration in 'appliance/rootfs/etc/default/grub' does not enable kernel FIPS mode (fips=1).
* **Evidence Snippet**: `GRUB_CMDLINE_LINUX="crashkernel=auto rhgb quiet"`
* **Remediation**: Enable OS kernel FIPS mode via 'fips-mode-setup --enable' so GRUB_CMDLINE_LINUX includes fips=1.

### 4.2 [FAIL · HIGH] Java security.provider.1 configured to non-FIPS provider (sun.security.provider.Sun)
* **Finding ID**: `fipsdisc-007798a0b826b9e7` | **Rule**: `fips-cfg:java-security-non-fips-provider` | **Confidence**: `HIGH` (`config`)
* **Location**: `signer/conf/java.security:1`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3
* **Detail**: Java security configuration in 'signer/conf/java.security' registers unvalidated provider 'sun.security.provider.Sun' at highest priority without a validated FIPS provider.
* **Evidence Snippet**: `security.provider.1=sun.security.provider.Sun`
* **Remediation**: Configure a CMVP-validated JCA/JCE provider (e.g., BouncyCastleFipsProvider 2.0.x or SunPKCS11-NSS-FIPS) as security.provider.1 in approved-only mode.

### 4.3 [FAIL · HIGH] Capable module present while approved FIPS mode is disabled: bc-fips (2.0.0)
* **Finding ID**: `fipsdisc-0b4a291751ede0e8` | **Rule**: `fips-cmvp:bc-fips-v2` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `signer/pom.xml`
* **Controls**: `SC-13, IA-7` | **AOC**: `AOC-12`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: 'bc-fips' (2.0.0) can leverage BC-FJA (Bouncy Castle FIPS Java API) (cert #4743), but workspace configuration explicitly leaves FIPS mode disabled.
* **Remediation**: Confirm JVM security.provider priority and CryptoServicesRegistrar.setApprovedOnlyMode(true) enforce FIPS 140-3 approved-only mode (cert #4743); run './grc fips' to inspect provider configuration.

### 4.4 [FAIL · MEDIUM] Non-FIPS stream cipher: ChaCha20 / ChaCha20-Poly1305
* **Finding ID**: `fipsdisc-96f31e17ad80f02b` | **Rule**: `fips-alg:chacha20` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:12`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3.1
* **Detail**: ChaCha20 and ChaCha20-Poly1305 are modern ciphers, but are not NIST-approved algorithms under FIPS 140-3 / NIST SP 800-140C.
* **Evidence Snippet**: `"golang.org/x/crypto/chacha20poly1305"`
* **Remediation**: For FIPS 140-3 / SC-13 workloads, use AES-128-GCM or AES-256-GCM (FIPS 197 + SP 800-38D).

### 4.5 [FAIL · MEDIUM] Non-FIPS stream cipher: ChaCha20 / ChaCha20-Poly1305
* **Finding ID**: `fipsdisc-0209e072476bd97d` | **Rule**: `fips-alg:chacha20` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:24`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3.1
* **Detail**: ChaCha20 and ChaCha20-Poly1305 are modern ciphers, but are not NIST-approved algorithms under FIPS 140-3 / NIST SP 800-140C.
* **Evidence Snippet**: `aead, err := chacha20poly1305.New(key)`
* **Remediation**: For FIPS 140-3 / SC-13 workloads, use AES-128-GCM or AES-256-GCM (FIPS 197 + SP 800-38D).

### 4.6 [FAIL · MEDIUM] No NIST CMVP validation certificate for dependency: golang.org/x/crypto (0.17.0)
* **Finding ID**: `fipsdisc-ea3e3bc51e343257` | **Rule**: `fips-cmvp:unvalidated:golang-x-crypto` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `partner-client/go.mod`
* **Controls**: `SC-13` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Version '0.17.0' meets maintenance minimums, but 'golang.org/x/crypto' is not a NIST CMVP FIPS 140-3 validated cryptographic module. Packages under golang.org/x/crypto lie outside the Go Cryptographic Module boundary (GODEBUG=fips140=on / BoringCrypto) and are not FIPS 140-3 validated.
* **Remediation**: Ensure FIPS-regulated primitives use Go standard library 'crypto/*' with GODEBUG=fips140=only (Go 1.24+) or BoringCrypto rather than unvalidated golang.org/x/crypto packages.

---

## 5. Items Requiring Human or Runtime Verification (`NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY`)

| Finding ID | Determination | Location | Subject | Controls | Verification Requirement |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `fipsdisc-2e34bd792a13bbea` | `NEEDS_REVIEW` | `gateway/kestrelbridge/cache.py:10` | `md5` | `SC-13` | hashlib.md5 invokes MD5 with non-security indicators; confirm digest is never used for integrity, authentication, or signatures. |
| `fipsdisc-15b7d8671e0f90aa` | `NEEDS_REVIEW` | `partner-client/cmd/kbclient/main.go:33` | `ecdsa` | `SC-12, SC-13` | P-224 provides 112-bit security strength; NIST SP 800-131A transitions favor >= 128-bit curves (P-256/P-384). |
| `fipsdisc-0522921e5e976de5` | `CANNOT_DETERMINE_STATICALLY` | `gateway/requirements.txt` | `cryptography` | `SC-13, IA-7` | 'cryptography' (42.0.5) can bind to OpenSSL FIPS Provider (cert #4282), but static source/manifests do not prove approved-mode activation. PyCA cryptography must be dynamically linked against the host's validated OpenSSL 3 FIPS provider (not default static PyPI wheels) with FIPS mode enabled. |

---

## 6. Positive Conformance Indicators (`PASS`)

| Finding ID | Rule | Location | Subject | Indicator Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fipsdisc-8d63fe3d97f5b625` | `fips-tls:tls1.2` | `deploy/nginx/nginx.conf:8` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-f4ff61cb6be3b049` | `fips-alg:sha256` | `gateway/kestrelbridge/audit.py:10` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-754f6f17a962ece1` | `fips-alg:drbg` | `gateway/kestrelbridge/envelope.py:14` | `drbg` | CSPRNG / DRBG interface invoked (secrets.token_bytes) |
| `fipsdisc-71f5ded44eaf6147` | `fips-alg:rsa` | `gateway/kestrelbridge/envelope.py:19` | `rsa` | Approved RSA modulus size (3072 bits) |
| `fipsdisc-6a9e180f06b6f845` | `fips-alg:drbg` | `gateway/kestrelbridge/envelope.py:23` | `drbg` | CSPRNG / DRBG interface invoked (secrets.token_bytes) |
| `fipsdisc-201219cf94a04a12` | `fips-alg:aes` | `gateway/kestrelbridge/envelope.py:24` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-e002fd8d02268147` | `fips-alg:sha384` | `gateway/kestrelbridge/manifest.py:9` | `sha384` | Approved hash function: SHA384 |
| `fipsdisc-45b4281aaa0d953b` | `fips-alg:sha256` | `gateway/kestrelbridge/manifest.py:15` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-6d898597294bf080` | `fips-tls:tls1.2` | `gateway/kestrelbridge/transport.py:6` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-5470474e31f59f1e` | `fips-tls:tls1.2` | `gateway/kestrelbridge/transport.py:7` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-12547971c8cb66ab` | `fips-alg:sha512` | `partner-client/cmd/kbclient/main.go:19` | `sha512` | Approved hash function: SHA512 |
| `fipsdisc-ce5dcefe0f671036` | `fips-tls:tls1.2` | `partner-client/cmd/kbclient/main.go:37` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-e1ba8f317dec70c9` | `fips-alg:hmac-sha256` | `portal/server.js:9` | `hmac-sha256` | Approved MAC algorithm: HMAC-SHA256 |
| `fipsdisc-258014171c2fe3e7` | `fips-alg:aes` | `portal/server.js:13` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-539fee404da1bd7d` | `fips-alg:sha384` | `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:12` | `sha384` | Approved hash function: SHA384 |
| `fipsdisc-6c321f46092514ca` | `fips-alg:aes` | `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:23` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-d0ff46013565a742` | `fips-tls:tls1.2` | `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:27` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |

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

