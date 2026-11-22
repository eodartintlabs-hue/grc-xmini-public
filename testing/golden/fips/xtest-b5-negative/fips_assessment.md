# Static FIPS 140-3 Cryptographic Conformance Assessment

> **Target Identifier**: `<WS_NAME>`  
> **Generated**: <GENERATED_AT>
> **Engine**: `FIPSDiscovery <ENGINE_VERSION>` (Pure Python Stdlib)  
> **Files Inspected**: `17` (Python: `1`, Polyglot Source: `6`, Manifests: `4`, Deploy/IaC: `2`, OS Config: `4`; Workspace Total: `17`)  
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
| **`FAIL` (Assessment Findings)** | **34** | Disallowed algorithm/mode/parameter, disabled FIPS configuration, unvalidated library, or Historical 140-2 module |
| **`WARN` (Assessment Warnings)** | **0** | Sub-baseline cryptographic configuration or library warning |
| **`NEEDS_REVIEW`** | **3** | Context-dependent primitive or unpinned dependency version requiring human disposition |
| **`CANNOT_DETERMINE_STATICALLY`** | **0** | Capable module detected, but runtime linkage/OE/approved mode cannot be proven statically |
| **`PASS` (Conformance Indicators)** | **0** | Approved algorithm/parameter or explicit approved-mode configuration indicator |

### Languages Assessed

| Language | Files Inspected | Approved-Mode Evidence | CMVP Status Note | `FAIL` | `WARN` | `NEEDS_REVIEW` | `CANNOT_DETERMINE_STATICALLY` | `PASS` |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `python` | `1` | *None* | pycryptodome 3.20.0 (NOT_VALIDATED) | `6` | `0` | `0` | `0` | `0` |
| `go` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `9` | `0` | `1` | `0` | `0` |
| `java` | `1` | *None* | bc-fips 1.0.2.5 -> #3673 (FIPS 140-2 HISTORICAL) | `6` | `0` | `1` | `0` | `0` |
| `node` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `3` | `0` | `1` | `0` | `0` |
| `native` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `3` | `0` | `0` | `0` | `0` |
| `rust` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `2` | `0` | `0` | `0` | `0` |
| `dotnet` | `1` | *None* | No manifest cryptographic module mapped (source/config inspection only). | `3` | `0` | `0` | `0` | `0` |

---

## 3. CMVP Module Mapping Summary

| Dependency | Version | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence |
| :--- | :---: | :---: | :--- | :--- |
| **bc-fips** | `1.0.2.5` | `FAIL` | `#3673` (FIPS 140-2 · Historical) | `coregistered-java/conf/java.security:security.provider.2=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `coregistered-java/conf/java.security:security.provider.3=org.bouncycastle.jce.provider.BouncyCastleProvider` |
| **pycryptodome** | `3.20.0` | `FAIL` | None | None |

---

## 4. Actionable Assessment Findings (`FAIL` / `WARN`)

### 4.1 [FAIL · CRITICAL] TLS X.509 certificate verification disabled
* **Finding ID**: `fipsdisc-5aa369d49310bb37` | **Rule**: `fips-tls:verification-disabled` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.go:11`
* **Controls**: `SC-8, SC-8(1), SC-23, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.5, §4.3
* **Detail**: Disabling TLS certificate or hostname verification exposes encrypted channels to active man-in-the-middle interception. (tls.Config.InsecureSkipVerify)
* **Evidence Snippet**: `_ = &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}`
* **Remediation**: Enable strict X.509 certificate chain and hostname verification against a trusted CA bundle.

### 4.2 [FAIL · HIGH] .NET enforceFIPSPolicy explicitly disabled
* **Finding ID**: `fipsdisc-7560b416bbfe415d` | **Rule**: `fips-cfg:dotnet-fips-disabled` | **Confidence**: `HIGH` (`config`)
* **Location**: `App.config:1`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Configuration in 'App.config' sets enforceFIPSPolicy enabled="false".
* **Evidence Snippet**: `<configuration><runtime><enforceFIPSPolicy enabled="false"/></runtime></configuration>`
* **Remediation**: Set <enforceFIPSPolicy enabled="true"/> and enable OS FIPS mode.

### 4.3 [FAIL · HIGH] GOEXPERIMENT=boringcrypto paired with CGO_ENABLED=0 (cgo required)
* **Finding ID**: `fipsdisc-61063ffe2863c680` | **Rule**: `fips-cfg:go-boringcrypto-cgo-disabled` | **Confidence**: `HIGH` (`config`)
* **Location**: `Dockerfile:3`
* **Controls**: `SC-13` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST CMVP FIPS 140-3 #4735
* **Detail**: Build configuration in 'Dockerfile' combines CGO_ENABLED=0 with GOEXPERIMENT=boringcrypto; Google BoringCrypto (FIPS 140-3 cert #4735) requires cgo on Linux and cannot link when CGO_ENABLED=0.
* **Evidence Snippet**: `ENV CGO_ENABLED=0 GOEXPERIMENT=boringcrypto`
* **Remediation**: Set CGO_ENABLED=1 when building with GOEXPERIMENT=boringcrypto on Linux, or migrate to Go >= 1.24 native FIPS 140-3 (GOFIPS140=v1.0.0 + GODEBUG=fips140=only, cert #5247).

### 4.4 [FAIL · HIGH] Java FIPS provider registered at priority 2 instead of security.provider.1
* **Finding ID**: `fipsdisc-9394400d23f67d3a` | **Rule**: `fips-cfg:java-fips-provider-not-first` | **Confidence**: `HIGH` (`config`)
* **Location**: `coregistered-java/conf/java.security:2`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3
* **Detail**: Java security configuration in 'coregistered-java/conf/java.security' registers FIPS provider 'org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider' at priority 2 (security.provider.2), below non-FIPS top provider 'sun.security.provider.Sun' at security.provider.1. Default JCA/JCE calls without an explicit provider argument will resolve to the unvalidated provider first.
* **Evidence Snippet**: `security.provider.2=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`
* **Remediation**: Move the CMVP-validated FIPS provider (e.g., BouncyCastleFipsProvider 2.0.x or SunPKCS11-NSS-FIPS) to security.provider.1 and enable approved-only mode.

### 4.5 [FAIL · HIGH] Standard non-FIPS Bouncy Castle provider co-registered alongside FIPS provider (org.bouncycastle.jce.provider.BouncyCastleProvider)
* **Finding ID**: `fipsdisc-a1b05b3dfca67afe` | **Rule**: `fips-cfg:java-non-fips-bc-coregistered` | **Confidence**: `HIGH` (`config`)
* **Location**: `coregistered-java/conf/java.security:3`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3, NIST CMVP #4743
* **Detail**: Java security configuration in 'coregistered-java/conf/java.security' co-registers standard non-FIPS Bouncy Castle provider 'org.bouncycastle.jce.provider.BouncyCastleProvider' at security.provider.3 alongside FIPS provider 'org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider'. Co-registering non-FIPS Bouncy Castle ('BC' / bcprov) with BCFIPS violates FIPS module boundary isolation and allows unvalidated algorithms to bypass approved-only enforcement.
* **Evidence Snippet**: `security.provider.3=org.bouncycastle.jce.provider.BouncyCastleProvider`
* **Remediation**: Remove standard non-FIPS Bouncy Castle (BouncyCastleProvider / bcprov) from java.security and application classpaths; register only the validated BouncyCastleFipsProvider (bc-fips 2.x, CMVP #4743) at security.provider.1 in approved-only mode.

### 4.6 [FAIL · HIGH] System cryptographic policy set to non-FIPS profile (LEGACY)
* **Finding ID**: `fipsdisc-dd9da790118ebcb6` | **Rule**: `fips-cfg:crypto-policy-non-fips` | **Confidence**: `HIGH` (`config`)
* **Location**: `etc/crypto-policies/config:1`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-52 Rev. 2
* **Detail**: System-wide crypto-policies configuration in 'etc/crypto-policies/config' is set to 'LEGACY' instead of 'FIPS'.
* **Evidence Snippet**: `LEGACY`
* **Remediation**: Set system-wide crypto policy to 'FIPS' (or 'FIPS:OSPP') using 'update-crypto-policies --set FIPS'.

### 4.7 [FAIL · HIGH] Kernel FIPS mode explicitly disabled (fips=0)
* **Finding ID**: `fipsdisc-6d42b0dd8619fd87` | **Rule**: `fips-cfg:kernel-fips-disabled` | **Confidence**: `HIGH` (`config`)
* **Location**: `etc/default/grub:1`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3
* **Detail**: Bootloader/kernel configuration in 'etc/default/grub' explicitly sets fips=0.
* **Evidence Snippet**: `GRUB_CMDLINE_LINUX="console=tty0 fips=0"`
* **Remediation**: Configure kernel command line with fips=1 (e.g., fips-mode-setup --enable) and rebuild initramfs.

### 4.8 [FAIL · HIGH] Go module version (1.23.0) is below Go 1.24 required for native FIPS 140-3
* **Finding ID**: `fipsdisc-64cb0bb022884d85` | **Rule**: `fips-cfg:go-mod-below-1-24` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `go.mod:3`
* **Controls**: `SC-13` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST CMVP FIPS 140-3 #5247
* **Detail**: Manifest 'go.mod' declares 'go 1.23.0', which predates Go 1.24 where the native Go Cryptographic Module (FIPS 140-3 cert #5247) was introduced; fips140/GOFIPS140 settings in this component will not activate a validated module.
* **Evidence Snippet**: `go 1.23.0`
* **Remediation**: Upgrade the Go toolchain and go.mod directive to Go >= 1.24 with GOFIPS140=v1.0.0 (or certified) and GODEBUG=fips140=only.

### 4.9 [FAIL · HIGH] Historical FIPS 140-2 module certificate only: bc-fips (1.0.2.5)
* **Finding ID**: `fipsdisc-3f674688c8013fb9` | **Rule**: `fips-cmvp:bc-fips-v1-historical` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `pom.xml`
* **Controls**: `SC-13, IA-7` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: 'bc-fips' (1.0.2.5) maps only to FIPS 140-2 cert #3673 (BC-FJA (Bouncy Castle FIPS Java API)), which moved to Historical status on 2026-09-21. BC-FJA 1.0.2.x holds only FIPS 140-2 certificate #3673, which moved to Historical status on 2026-09-21; upgrade to BC-FJA 2.0.x (FIPS 140-3 cert #4743).
* **Remediation**: Upgrade bc-fips to >= 2.0.0 (FIPS 140-3 cert #4743) and confirm JVM/application approved-only mode enforcement.

### 4.10 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-7b1ce41f5364dc68` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/Bad.cs:4`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `using var m = MD5.Create();`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.11 [FAIL · HIGH] Insufficient RSA modulus size (< 2048 bits) (1024 bits)
* **Finding ID**: `fipsdisc-4b4911233e7e5a11` | **Rule**: `fips-param:rsa-short-key` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/Bad.cs:5`
* **Controls**: `SC-12, SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: FIPS 186-5 §5.1, NIST SP 800-131A Rev. 2 §3, NIST SP 800-56B Rev. 2
* **Detail**: RSA key lengths below 2048 bits provide less than 112 bits of security strength and are disallowed.
* **Evidence Snippet**: `using var r = RSA.Create(1024);`
* **Remediation**: Generate RSA keys with modulus >= 2048 bits (3072 or 4096 bits recommended).

### 4.12 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-11dd90122e2c9d76` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/Bad.java:6`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `MessageDigest.getInstance("MD5");`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.13 [FAIL · HIGH] Insecure block cipher mode: AES-ECB
* **Finding ID**: `fipsdisc-20ae4526262df1ab` | **Rule**: `fips-mode:aes-ecb` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/Bad.java:7`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-38A Appendix A, NIST SP 800-38D
* **Detail**: Electronic Codebook (ECB) mode leaks plaintext block patterns and lacks semantic security for multi-block data.
* **Evidence Snippet**: `Cipher.getInstance("AES/ECB/PKCS5Padding");`
* **Remediation**: Replace ECB mode with authenticated AES-GCM (SP 800-38D) or AES-CBC with random IV and HMAC.

### 4.14 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.1
* **Finding ID**: `fipsdisc-e2a9c079108a8306` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/Bad.java:8`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `SSLContext.getInstance("TLSv1.1");`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.15 [FAIL · HIGH] OpenSSL FIPS provider not activated in configuration
* **Finding ID**: `fipsdisc-35884a0c939fea91` | **Rule**: `fips-cfg:openssl-fips-not-activated` | **Confidence**: `HIGH` (`config`)
* **Location**: `src/bad.c:3`
* **Controls**: `SC-13, CM-6` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13, NIST FIPS 140-3
* **Detail**: OpenSSL configuration in 'src/bad.c' does not activate [fips_sect] (activate = 1) or set default_properties = fips=yes.
* **Evidence Snippet**: `FIPS_mode_set(0);`
* **Remediation**: Include fipsmodule.cnf, enable 'fips = fips_sect' under [provider_sect], set '[fips_sect] activate = 1', and enforce 'default_properties = fips=yes'.

### 4.16 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-4e820d354a980853` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.c:4`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `const EVP_MD *m = EVP_md5();`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.17 [FAIL · HIGH] Insecure block cipher mode: AES-ECB
* **Finding ID**: `fipsdisc-b03359c3d52897fa` | **Rule**: `fips-mode:aes-ecb` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.c:5`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-38A Appendix A, NIST SP 800-38D
* **Detail**: Electronic Codebook (ECB) mode leaks plaintext block patterns and lacks semantic security for multi-block data.
* **Evidence Snippet**: `const EVP_CIPHER *c = EVP_aes_128_ecb();`
* **Remediation**: Replace ECB mode with authenticated AES-GCM (SP 800-38D) or AES-CBC with random IV and HMAC.

### 4.18 [FAIL · HIGH] Go FIPS 140 module explicitly disabled (fips140=off)
* **Finding ID**: `fipsdisc-a310ac8b9ca91ae8` | **Rule**: `fips-cfg:go-fips-disabled` | **Confidence**: `HIGH` (`config`)
* **Location**: `src/bad.go:1`
* **Controls**: `SC-13` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Configuration in 'src/bad.go' disables the Go FIPS 140 module.
* **Evidence Snippet**: `//go:debug fips140=off`
* **Remediation**: Set GODEBUG=fips140=only and GOFIPS140=v1.0.0 (or certified) for Go >= 1.24.

### 4.19 [FAIL · HIGH] Disallowed symmetric cipher: DES
* **Finding ID**: `fipsdisc-b3fa08368f2e09d0` | **Rule**: `fips-alg:des` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.go:4`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §2, FIPS 197, NIST SP 800-38D
* **Detail**: 56-bit DES is withdrawn and disallowed under NIST SP 800-131A Rev. 2.
* **Evidence Snippet**: `"crypto/des"`
* **Remediation**: Migrate to AES-128 or AES-256 in an approved authenticated mode (e.g., AES-256-GCM).

### 4.20 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-8ed6b04d3c1c7a79` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.go:5`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `"crypto/md5"`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.21 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-58bbafeaa025a746` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.go:9`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `_ = md5.Sum([]byte("x"))`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.22 [FAIL · HIGH] Disallowed symmetric cipher: DES
* **Finding ID**: `fipsdisc-c92adba0c80920cc` | **Rule**: `fips-alg:des` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.go:10`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §2, FIPS 197, NIST SP 800-38D
* **Detail**: 56-bit DES is withdrawn and disallowed under NIST SP 800-131A Rev. 2.
* **Evidence Snippet**: `_, _ = des.NewCipher(make([]byte, 8))`
* **Remediation**: Migrate to AES-128 or AES-256 in an approved authenticated mode (e.g., AES-256-GCM).

### 4.23 [FAIL · HIGH] Deprecated SSL/TLS protocol version (< TLS 1.2): TLS1.0
* **Finding ID**: `fipsdisc-2c1367c0c008c37b` | **Rule**: `fips-tls:deprecated-version` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.go:11`
* **Controls**: `SC-8, SC-8(1), SC-13, SI-17` | **AOC**: `AOC-05`
* **Normative Citation**: NIST SP 800-52 Rev. 2 §3.1, NIST SP 800-131A Rev. 2
* **Detail**: SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are disallowed for federal information systems under NIST SP 800-52 Rev. 2.
* **Evidence Snippet**: `_ = &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}`
* **Remediation**: Enforce TLS 1.2 (with FIPS-approved cipher suites) or TLS 1.3 exclusively.

### 4.24 [FAIL · HIGH] Node.js FIPS mode explicitly disabled
* **Finding ID**: `fipsdisc-a69c24ce7a759dfd` | **Rule**: `fips-cfg:node-fips-disabled` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.js:2`
* **Controls**: `SC-13` | **AOC**: `AOC-12`
* **Normative Citation**: NIST SP 800-53 Rev. 5 SC-13
* **Detail**: crypto.setFips(false/0) disables OpenSSL FIPS mode in 'src/bad.js'.
* **Evidence Snippet**: `crypto.setFips(0);`
* **Remediation**: Start Node.js with --force-fips against a validated OpenSSL 3 FIPS provider.

### 4.25 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-404a34dbbe8da08a` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.js:3`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `crypto.createHash('md5').update('x').digest('hex');`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.26 [FAIL · HIGH] Non-approved stream cipher: RC4 / ARCFOUR
* **Finding ID**: `fipsdisc-29eadcb14ba577d7` | **Rule**: `fips-alg:rc4` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.js:4`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3
* **Detail**: RC4 has severe statistical biases, is prohibited in TLS (RFC 7465 / SP 800-52 Rev. 2), and is not FIPS-approved.
* **Evidence Snippet**: `crypto.createCipheriv('rc4', Buffer.alloc(16), '');`
* **Remediation**: Replace RC4 with AES-GCM or AES-CTR+HMAC.

### 4.27 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-b676e73c1e3c7ce2` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`ast`)
* **Location**: `src/bad.py:6`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `_ = hashlib.md5(b'payload').hexdigest()`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.28 [FAIL · HIGH] Insecure block cipher mode: AES-ECB
* **Finding ID**: `fipsdisc-e5c9846ca6689ab5` | **Rule**: `fips-mode:aes-ecb` | **Confidence**: `HIGH` (`ast`)
* **Location**: `src/bad.py:7`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-38A Appendix A, NIST SP 800-38D
* **Detail**: Electronic Codebook (ECB) mode leaks plaintext block patterns and lacks semantic security for multi-block data.
* **Evidence Snippet**: `_ = Cipher(algorithms.AES(key), modes.ECB())`
* **Remediation**: Replace ECB mode with authenticated AES-GCM (SP 800-38D) or AES-CBC with random IV and HMAC.

### 4.29 [FAIL · HIGH] Insufficient RSA modulus size (< 2048 bits) (1024 bits)
* **Finding ID**: `fipsdisc-3deb91b74bdf602f` | **Rule**: `fips-param:rsa-short-key` | **Confidence**: `HIGH` (`ast`)
* **Location**: `src/bad.py:8`
* **Controls**: `SC-12, SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: FIPS 186-5 §5.1, NIST SP 800-131A Rev. 2 §3, NIST SP 800-56B Rev. 2
* **Detail**: RSA key lengths below 2048 bits provide less than 112 bits of security strength and are disallowed.
* **Evidence Snippet**: `_ = rsa.generate_private_key(public_exponent=65537, key_size=1024)`
* **Remediation**: Generate RSA keys with modulus >= 2048 bits (3072 or 4096 bits recommended).

### 4.30 [FAIL · HIGH] Non-approved elliptic curve parameter: secp256k1
* **Finding ID**: `fipsdisc-016ec3f5f03bd813` | **Rule**: `fips-param:ecc-unapproved-curve` | **Confidence**: `HIGH` (`ast`)
* **Location**: `src/bad.py:9`
* **Controls**: `SC-12, SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: FIPS 186-5, NIST SP 800-186, NIST SP 800-56A Rev. 3, NIST SP 800-140D
* **Detail**: Curve is outside the NIST-approved curves in FIPS 186-5 / SP 800-56A Rev. 3 (P-256, P-384, P-521, Ed25519, Ed448).
* **Evidence Snippet**: `_ = ec.generate_private_key(ec.SECP256K1())`
* **Remediation**: Use NIST P-256 (secp256r1), P-384 (secp384r1), P-521 (secp521r1), or Ed25519/Ed448 inside a validated module.

### 4.31 [FAIL · HIGH] Non-cryptographic PRNG used in security context
* **Finding ID**: `fipsdisc-3eece68ab826df27` | **Rule**: `fips-alg:unapproved-prng` | **Confidence**: `HIGH` (`ast`)
* **Location**: `src/bad.py:10`
* **Controls**: `SC-12, SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-90A Rev. 1, NIST SP 800-140D
* **Detail**: Predictable non-cryptographic PRNG invoked to generate keys, tokens, nonces, salts, or credentials instead of an SP 800-90A Rev. 1 DRBG. (random.randint)
* **Evidence Snippet**: `secret_token = random.randint(1000, 9999)`
* **Remediation**: Use a CSPRNG backed by an approved SP 800-90A Rev. 1 DRBG (e.g., secrets/os.urandom, crypto/rand, SecureRandom, crypto.randomBytes, RandomNumberGenerator).

### 4.32 [FAIL · HIGH] Non-approved hash algorithm: MD5
* **Finding ID**: `fipsdisc-bb7a89b9eb77b489` | **Rule**: `fips-alg:md5` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.rs:2`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-131A Rev. 2 §9, NIST SP 800-140C, FIPS 180-4
* **Detail**: MD5 is disallowed as a cryptographic hash function under FIPS 180-4 and NIST SP 800-140C.
* **Evidence Snippet**: `let _ = md5::Md5::new();`
* **Remediation**: Use SHA-256, SHA-384, SHA-512, or SHA-3 from a validated module; if strictly non-security (e.g., ETag/cache key), isolate and pass usedforsecurity=False where supported.

### 4.33 [FAIL · MEDIUM] No NIST CMVP validation certificate for dependency: pycryptodome (3.20.0)
* **Finding ID**: `fipsdisc-1920375deb35cb23` | **Rule**: `fips-cmvp:unvalidated:pycryptodome` | **Confidence**: `HIGH` (`manifest`)
* **Location**: `requirements.txt`
* **Controls**: `SC-13` | **AOC**: `AOC-09`
* **Normative Citation**: NIST FIPS 140-3, NIST SP 800-53 Rev. 5 SC-13
* **Detail**: Version '3.20.0' meets maintenance minimums, but 'pycryptodome' is not a NIST CMVP FIPS 140-3 validated cryptographic module. PyCryptodome and PyCryptodomex are actively maintained Python packages, but neither holds a NIST CMVP FIPS 140-2/140-3 module validation certificate.
* **Remediation**: For FIPS 140-3 / SC-13 regulated workloads, migrate to 'cryptography' (pyca/cryptography) dynamically linked against a CMVP-validated OpenSSL FIPS provider.

### 4.34 [FAIL · MEDIUM] Non-FIPS stream cipher: ChaCha20 / ChaCha20-Poly1305
* **Finding ID**: `fipsdisc-70c209998061223c` | **Rule**: `fips-alg:chacha20` | **Confidence**: `HIGH` (`lexical`)
* **Location**: `src/bad.rs:3`
* **Controls**: `SC-13` | **AOC**: `AOC-03`
* **Normative Citation**: NIST SP 800-140C, NIST SP 800-52 Rev. 2 §3.3.1
* **Detail**: ChaCha20 and ChaCha20-Poly1305 are modern ciphers, but are not NIST-approved algorithms under FIPS 140-3 / NIST SP 800-140C.
* **Evidence Snippet**: `let _ = chacha20poly1305::ChaCha20Poly1305::new();`
* **Remediation**: For FIPS 140-3 / SC-13 workloads, use AES-128-GCM or AES-256-GCM (FIPS 197 + SP 800-38D).

---

## 5. Items Requiring Human or Runtime Verification (`NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY`)

| Finding ID | Determination | Location | Subject | Controls | Verification Requirement |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `fipsdisc-7c3205bc95cea9c0` | `NEEDS_REVIEW` | `Dockerfile:2` | `go:fips140` | `SC-13` | Configuration in 'Dockerfile' sets fips140=on, which routes supported primitives through the Go Cryptographic Module but still permits non-approved algorithms (MD5, ChaCha20, RC4, non-approved TLS ciphers) to execute silently. |
| `fipsdisc-ee2ecf9e5983950a` | `NEEDS_REVIEW` | `package.json:6` | `node:fips` | `SC-13` | Mutable Node.js FIPS activation detected in 'package.json'. Both --enable-fips and runtime crypto.setFips(true/1) allow application or dependency code to disable FIPS mode at runtime via crypto.setFips(false), and upstream Node.js statically links a non-FIPS OpenSSL build unless backed by a shared-OpenSSL OS package. |
| `fipsdisc-d77964af2eedd604` | `NEEDS_REVIEW` | `uncoupled-java/conf/java.security:1` | `java.security:security.provider.1` | `SC-13, CM-6` | Bouncy Castle FIPS provider 'org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider' is configured in 'uncoupled-java/conf/java.security', but no static approved-only mode enforcement (org.bouncycastle.fips.approved_only=true or CryptoServicesRegistrar.setApprovedOnlyMode(true)) was detected in scope. Under the BC-FJA v2 (NIST CMVP #4743) security policy, BouncyCastleFipsProvider operates in general non-approved mode unless approved-only mode is explicitly enabled. |

---

## 6. Positive Conformance Indicators (`PASS`)

*No positive conformance indicators recorded.*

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

