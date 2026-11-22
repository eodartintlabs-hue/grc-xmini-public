# Static FIPS 140-3 Cryptographic Conformance Assessment

> **Target Identifier**: `cdb780354384c3b9a58dcf6f923b438c848e058aad9ef34bbf355a0f09d63b8c`  
> **Generated**: <GENERATED_AT>
> **Engine**: `FIPSDiscovery <ENGINE_VERSION>` (Pure Python Stdlib)  
> **Files Inspected**: `22` (Python: `6`, Polyglot Source: `3`, Manifests: `4`, Deploy/IaC: `5`, OS Config: `4`; Workspace Total: `28`)  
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
| **`FAIL` (Assessment Findings)** | **31** | Disallowed algorithm/mode/parameter, disabled FIPS configuration, unvalidated library, or Historical 140-2 module |
| **`WARN` (Assessment Warnings)** | **0** | Sub-baseline cryptographic configuration or library warning |
| **`NEEDS_REVIEW`** | **0** | Context-dependent primitive or unpinned dependency version requiring human disposition |
| **`CANNOT_DETERMINE_STATICALLY`** | **0** | Capable module detected, but runtime linkage/OE/approved mode cannot be proven statically |
| **`PASS` (Conformance Indicators)** | **1** | Approved algorithm/parameter or explicit approved-mode configuration indicator |

### Languages Assessed

| Language | Files Inspected | Approved-Mode Evidence | CMVP Status Note | `FAIL` | `WARN` | `NEEDS_REVIEW` | `CANNOT_DETERMINE_STATICALLY` | `PASS` |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `python` | `6` | *None* | pycryptodome 3.9.9 (NOT_VALIDATED) | `8` | `0` | `0` | `0` | `1` |
| `go` | `1` | *None* | golang.org/x/crypto 0.17.0 (NOT_VALIDATED) | `8` | `0` | `0` | `0` | `0` |
| `java` | `1` | *None* | bc-fips 1.0.2.5 -> #3673 (FIPS 140-2 HISTORICAL) | `5` | `0` | `0` | `0` | `0` |
| `node` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `3` | `0` | `0` | `0` | `0` |

---

## 3. CMVP Module Mapping Summary

| Dependency | Version | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence |
| :--- | :---: | :---: | :--- | :--- |
| **pycryptodome** | `3.9.9` | `FAIL` | None | None |
| **golang.org/x/crypto** | `0.17.0` | `FAIL` | None | None |
| **bc-fips** | `1.0.2.5` | `FAIL` | `#3673` (FIPS 140-2 · Historical) | `signer/conf/java.security:security.provider.1=sun.security.provider.Sun` |

---

## 4. Actionable Assessment Findings (`FAIL` / `WARN`)

### 4.1 [FAIL · CRITICAL] TLS X.509 certificate verification disabled
* **Finding ID**: `fipsdisc-589086d9af50f652` | **Rule**: `fips-tls:verification-disabled` | **Confidence**: `HIGH` (`ast`)
* **Location**: `gateway/kestrelbridge/transport.py:8`
* **Controls**: `SC-8, SC-8(1), SC-23, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.5, §4.3
* **Detail**: Disabling TLS certificate or hostname verification exposes encrypted channels to active man-in-the-middle interception. (ctx.check_hostname = False)
* **Evidence Snippet**: `ctx.check_hostname = False`
* **Remediation**: Enable strict X.509 certificate chain and hostname verification against a trusted CA bundle.

### 4.2 [FAIL · CRITICAL] TLS X.509 certificate verification disabled
* **Finding ID**: `fipsdisc-105e6f9df6a9ccca` | **Rule**: `fips-tls:verification-disabled` | **Confidence**: `HIGH` (`ast`)
* **Location**: `gateway/kestrelbridge/transport.py:9`
* **Controls**: `SC-8, SC-8(1), SC-23, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.5, §4.3
* **Detail**: Disabling TLS certificate or hostname verification exposes encrypted channels to active man-in-the-middle interception. (ctx.verify_mode = ssl.CERT_NONE)
* **Evidence Snippet**: `ctx.verify_mode = ssl.CERT_NONE`
* **Remediation**: Enable strict X.509 certificate chain and hostname verification against a trusted CA bundle.

### 4.3 [FAIL · CRITICAL] TLS X.509 certificate verification disabled
* **Finding ID**: `fipsdisc-ea69f4f79be9956c` | **Rule**: `fips-tls:verification-disabled` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:30`
* **Controls**: `SC-8, SC-8(1), SC-23, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.5, §4.3
* **Detail**: Disabling TLS certificate or hostname verification exposes encrypted channels to active man-in-the-middle interception. (tls.Config.InsecureSkipVerify)
* **Evidence Snippet**: `return &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}`
* **Remediation**: Enable strict X.509 certificate chain and hostname verification against a trusted CA bundle.

### 4.4 [FAIL · HIGH] System cryptographic policy set to non-FIPS profile (DEFAULT)
* **Finding ID**: `fipsdisc-c30ce5aa1d8cd659` | **Rule**: `fips-cfg:crypto-policy-non-fips` | **Confidence**: `HIGH` (`config`)
* **Location**: `appliance/rootfs/etc/crypto-policies/config:2`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-52 Rev. 2
* **Detail**: System-wide crypto-policies configuration in 'appliance/rootfs/etc/crypto-policies/config' is set to 'DEFAULT' instead of 'FIPS'.
* **Evidence Snippet**: `DEFAULT`
* **Remediation**: Set system-wide crypto policy to 'FIPS' (or 'FIPS:OSPP') using 'update-crypto-policies --set FIPS'.

### 4.5 [FAIL · HIGH] Kernel FIPS mode explicitly disabled (fips=0)
* **Finding ID**: `fipsdisc-0eaf573abd1dea95` | **Rule**: `fips-cfg:kernel-fips-disabled` | **Confidence**: `HIGH` (`config`)
* **Location**: `appliance/rootfs/etc/default/grub:6`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3
* **Detail**: Bootloader/kernel configuration in 'appliance/rootfs/etc/default/grub' explicitly sets fips=0.
* **Evidence Snippet**: `GRUB_CMDLINE_LINUX="crashkernel=auto rhgb quiet fips=0"`
* **Remediation**: Configure kernel command line with fips=1 (e.g., fips-mode-setup --enable) and rebuild initramfs.

### 4.6 [FAIL · HIGH] OpenSSL FIPS provider not activated in configuration
* **Finding ID**: `fipsdisc-efd7a6d5e29cf1a2` | **Rule**: `fips-cfg:openssl-fips-not-activated` | **Confidence**: `HIGH` (`config`)
* **Location**: `appliance/rootfs/etc/pki/tls/openssl.cnf:3`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3
* **Detail**: OpenSSL configuration in 'appliance/rootfs/etc/pki/tls/openssl.cnf' does not activate [fips_sect] (activate = 1) or set default_properties = fips=yes.
* **Evidence Snippet**: `[openssl_init]`
* **Remediation**: Include fipsmodule.cnf, enable 'fips = fips_sect' under [provider_sect], set '[fips_sect] activate = 1', and enforce 'default_properties = fips=yes'.

### 4.7 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-a4ff09eb7246c44e` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`config`)
* **Location**: `deploy/k8s/gateway.yaml:6`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `minVersion: VersionTLS10`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.8 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-c1128b85a09e8b96` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`config`)
* **Location**: `deploy/nginx/nginx.conf:8`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.9 [FAIL · HIGH] Non-approved TLS cipher suite configured
* **Finding ID**: `fipsdisc-029716f6923baef0` | **Rule**: `fips-tls:unapproved-ciphersuite` | **Confidence**: `HIGH` (`config`)
* **Location**: `deploy/nginx/nginx.conf:9`
* **Controls**: `SC-8, SC-8(1), SC-13` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.3.1
* **Detail**: TLS configuration permits weak, anonymous, export, RC4, 3DES, MD5, or non-FIPS cipher suites.
* **Evidence Snippet**: `ssl_ciphers HIGH:RC4:3DES:!aNULL;`
* **Remediation**: Restrict TLS 1.2/1.3 cipher suites to NIST SP 800-52 Rev. 2 §3.3.1 approved ECDHE/AES-GCM or AES-CCM suites.

### 4.10 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-7e7b42a82104837d` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`config`)
* **Location**: `deploy/terraform/main.tf:11`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.11 [FAIL · HIGH] Insufficient RSA modulus size (< 2048 bits) (1024 bits)
* **Finding ID**: `fipsdisc-d0df942b31b748d6` | **Rule**: `fips-param:rsa-short-key` | **Confidence**: `HIGH` (`ast`)
* **Location**: `gateway/kestrelbridge/envelope.py:20`
* **Controls**: `SC-12, SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: FIPS 186-5 §5.1, NIST SP 800-131A Rev. 2 §3, NIST SP 800-56B Rev. 2
* **Detail**: RSA key lengths below 2048 bits provide less than 112 bits of security strength and are disallowed.
* **Evidence Snippet**: `return rsa.generate_private_key(public_exponent=65537, key_size=1024)`
* **Remediation**: Generate RSA keys with modulus >= 2048 bits (3072 or 4096 bits recommended).

### 4.12 [FAIL · HIGH] Insecure block cipher mode: AES-ECB
* **Finding ID**: `fipsdisc-197e76b1373d5ad8` | **Rule**: `fips-mode:aes-ecb` | **Confidence**: `HIGH` (`ast`)
* **Location**: `gateway/kestrelbridge/envelope.py:26`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-38A Appendix A, NIST SP 800-38D
* **Detail**: Electronic Codebook (ECB) mode leaks plaintext block patterns and lacks semantic security for multi-block data.
* **Evidence Snippet**: `encryptor = Cipher(algorithms.AES(dek), modes.ECB()).encryptor()`
* **Remediation**: Replace ECB mode with authenticated AES-GCM (SP 800-38D) or AES-CBC with random IV and HMAC.

### 4.13 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-cdd2afa36b5e2516` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`ast`)
* **Location**: `gateway/kestrelbridge/manifest.py:9`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `"integrity_md5": hashlib.md5(ciphertext).hexdigest(),`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.14 [FAIL · HIGH] Disallowed hash algorithm for digital signatures / general security hashing: SHA-1
* **Finding ID**: `fipsdisc-d0565d9bf08a9723` | **Rule**: `fips-alg:sha1` | **Confidence**: `HIGH` (`ast`)
* **Location**: `gateway/kestrelbridge/manifest.py:15`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9-10, FIPS 186-5, NIST SP 800-140C
* **Detail**: SHA-1 is disallowed for digital signature generation and collision-resistant security functions (note: HMAC-SHA-1 remains approved with key length >= 112 bits).
* **Evidence Snippet**: `return hashlib.sha1(partner_cert_der).hexdigest()`
* **Remediation**: Migrate digital signatures and integrity hashing to SHA-256, SHA-384, SHA-512, or SHA-3-256+.

### 4.15 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.1
* **Finding ID**: `fipsdisc-bf68d27de75b1516` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`ast`)
* **Location**: `gateway/kestrelbridge/transport.py:7`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.16 [FAIL · HIGH] No NIST CMVP validation certificate for dependency: pycryptodome (3.9.9)
* **Finding ID**: `fipsdisc-5130b48f3857fccd` | **Rule**: `fips-cmvp:unvalidated:pycryptodome` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `gateway/requirements.txt`
* **Controls**: `SC-13` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Detected version '3.9.9' is below baseline minimum '3.19.1'.
* **Remediation**: For FIPS 140-3 / SC-13 regulated workloads, migrate to 'cryptography' (pyca/cryptography) dynamically linked against a CMVP-validated OpenSSL FIPS provider.

### 4.17 [FAIL · HIGH] Go FIPS 140 module explicitly disabled (fips140=off)
* **Finding ID**: `fipsdisc-f5fe9da71a165cc3` | **Rule**: `fips-cfg:go-fips-disabled` | **Confidence**: `HIGH` (`config`)
* **Location**: `partner-client/cmd/kbclient/main.go:1`
* **Controls**: `SC-13` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Configuration in 'partner-client/cmd/kbclient/main.go' disables the Go FIPS 140 module.
* **Evidence Snippet**: `//go:debug fips140=off`
* **Remediation**: Set GODEBUG=fips140=only and GOFIPS140=v1.0.0 (or certified) for Go >= 1.24.

### 4.18 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-10cc8c6752c098f4` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:5`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `"crypto/md5"`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.19 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-26129bf24b9ec20c` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:17`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `sum := md5.Sum(ciphertext)`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.20 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-d42d446879b13342` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:30`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `return &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.21 [FAIL · HIGH] Node.js FIPS mode explicitly disabled
* **Finding ID**: `fipsdisc-8df9fa9f199a5cbd` | **Rule**: `fips-cfg:node-fips-disabled` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `portal/server.js:6`
* **Controls**: `SC-13` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13
* **Detail**: crypto.setFips(false/0) disables OpenSSL FIPS mode in 'portal/server.js'.
* **Evidence Snippet**: `crypto.setFips(0);`
* **Remediation**: Start Node.js with --force-fips against a validated OpenSSL 3 FIPS provider.

### 4.22 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-0bc510215f53e717` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `portal/server.js:11`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `return crypto.createHash('md5').update(transferId + Date.now()).digest('hex');`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.23 [FAIL · HIGH] Non-approved stream cipher: RC4 / ARCFOUR
* **Finding ID**: `fipsdisc-e9abab658a8ed893` | **Rule**: `fips-alg:rc4` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `portal/server.js:15`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3
* **Detail**: RC4 has severe statistical biases, is prohibited in TLS (RFC 7465 / SP 800-52 Rev. 2), and is not FIPS-approved.
* **Evidence Snippet**: `const cipher = crypto.createCipheriv('rc4', key, '');`
* **Remediation**: Replace RC4 with AES-GCM or AES-CTR+HMAC.

### 4.24 [FAIL · HIGH] Java security.provider.1 configured to non-FIPS provider (sun.security.provider.Sun)
* **Finding ID**: `fipsdisc-007798a0b826b9e7` | **Rule**: `fips-cfg:java-security-non-fips-provider` | **Confidence**: `HIGH` (`config`)
* **Location**: `signer/conf/java.security:1`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3
* **Detail**: Java security configuration in 'signer/conf/java.security' registers unvalidated provider 'sun.security.provider.Sun' at highest priority without a validated FIPS provider.
* **Evidence Snippet**: `security.provider.1=sun.security.provider.Sun`
* **Remediation**: Configure a CMVP-validated JCA/JCE provider (e.g., BouncyCastleFipsProvider 2.0.x or SunPKCS11-NSS-FIPS) as security.provider.1 in approved-only mode.

### 4.25 [FAIL · HIGH] Historical FIPS 140-2 module certificate only: bc-fips (1.0.2.5)
* **Finding ID**: `fipsdisc-dccc198724c141cf` | **Rule**: `fips-cmvp:bc-fips-v1-historical` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `signer/pom.xml`
* **Controls**: `SC-13, IA-7` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: 'bc-fips' (1.0.2.5) maps only to FIPS 140-2 cert #3673 (BC-FJA (Bouncy Castle FIPS Java API)), which moved to Historical status on 2026-09-21. BC-FJA 1.0.2.x holds only FIPS 140-2 certificate #3673, which moved to Historical status on 2026-09-21; upgrade to BC-FJA 2.0.x (FIPS 140-3 cert #4743).
* **Remediation**: Upgrade bc-fips to >= 2.0.0 (FIPS 140-3 cert #4743) and confirm JVM/application approved-only mode enforcement.

### 4.26 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-7d0b87fbbc47adbc` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:12`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `return MessageDigest.getInstance("MD5").digest(manifest);`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.27 [FAIL · HIGH] Disallowed symmetric cipher: 3DES / Triple-DES (TDEA)
* **Finding ID**: `fipsdisc-1afc8de4d56ed3d8` | **Rule**: `fips-alg:3des` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:23`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §2, NIST SP 800-67 Rev. 2 (Withdrawn), NIST SP 800-140C
* **Detail**: Three-key TDEA (3DES) encryption is disallowed after 2023-12-31 per NIST SP 800-131A Rev. 2.
* **Evidence Snippet**: `return Cipher.getInstance("DESede/ECB/PKCS5Padding");`
* **Remediation**: Migrate all symmetric encryption to AES (128, 192, or 256-bit) in GCM, CCM, or CBC+HMAC mode.

### 4.28 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.1
* **Finding ID**: `fipsdisc-4bbd4655fd755a59` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:27`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `return SSLContext.getInstance("TLSv1.1");`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.29 [FAIL · MEDIUM] Non-FIPS stream cipher: ChaCha20 / ChaCha20-Poly1305
* **Finding ID**: `fipsdisc-903a85dfd12e1390` | **Rule**: `fips-alg:chacha20` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:10`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3.1
* **Detail**: ChaCha20 and ChaCha20-Poly1305 are modern ciphers, but are not NIST-approved algorithms under FIPS 140-3 / NIST SP 800-140C.
* **Evidence Snippet**: `"golang.org/x/crypto/chacha20poly1305"`
* **Remediation**: For FIPS 140-3 / SC-13 workloads, use AES-128-GCM or AES-256-GCM (FIPS 197 + SP 800-38D).

### 4.30 [FAIL · MEDIUM] Non-FIPS stream cipher: ChaCha20 / ChaCha20-Poly1305
* **Finding ID**: `fipsdisc-dfc9dbc8d51f66fc` | **Rule**: `fips-alg:chacha20` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `partner-client/cmd/kbclient/main.go:22`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3.1
* **Detail**: ChaCha20 and ChaCha20-Poly1305 are modern ciphers, but are not NIST-approved algorithms under FIPS 140-3 / NIST SP 800-140C.
* **Evidence Snippet**: `aead, err := chacha20poly1305.New(key)`
* **Remediation**: For FIPS 140-3 / SC-13 workloads, use AES-128-GCM or AES-256-GCM (FIPS 197 + SP 800-38D).

### 4.31 [FAIL · MEDIUM] No NIST CMVP validation certificate for dependency: golang.org/x/crypto (0.17.0)
* **Finding ID**: `fipsdisc-ea3e3bc51e343257` | **Rule**: `fips-cmvp:unvalidated:golang-x-crypto` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `partner-client/go.mod`
* **Controls**: `SC-13` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Version '0.17.0' meets maintenance minimums, but 'golang.org/x/crypto' is not a NIST CMVP FIPS 140-3 validated cryptographic module. Packages under golang.org/x/crypto lie outside the Go Cryptographic Module boundary (GODEBUG=fips140=on / BoringCrypto) and are not FIPS 140-3 validated.
* **Remediation**: Ensure FIPS-regulated primitives use Go standard library 'crypto/*' with GODEBUG=fips140=only (Go 1.24+) or BoringCrypto rather than unvalidated golang.org/x/crypto packages.

---

## 5. Items Requiring Human or Runtime Verification (`NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY`)

*No indeterminate items pending human or runtime verification.*

---

## 6. Positive Conformance Indicators (`PASS`)

| Finding ID | Rule | Location | Subject | Indicator Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fipsdisc-f4ff61cb6be3b049` | `fips-alg:sha256` | `gateway/kestrelbridge/audit.py:10` | `sha256` | Approved hash function: SHA256 |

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

