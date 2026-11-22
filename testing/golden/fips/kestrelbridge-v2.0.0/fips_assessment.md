# Static FIPS 140-3 Cryptographic Conformance Assessment

> **Target Identifier**: `3d8bc1cab975b19bca17fb616140f77cb030eea0d94afd9b3fe9b9769436d3be`  
> **Generated**: <GENERATED_AT>
> **Engine**: `FIPSDiscovery <ENGINE_VERSION>` (Pure Python Stdlib)  
> **Files Inspected**: `23` (Python: `7`, Polyglot Source: `3`, Manifests: `4`, Deploy/IaC: `5`, OS Config: `4`; Workspace Total: `24`)  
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
| **`PASS` (Conformance Indicators)** | **31** | Approved algorithm/parameter or explicit approved-mode configuration indicator |

### Languages Assessed

| Language | Files Inspected | Approved-Mode Evidence | CMVP Status Note | `FAIL` | `WARN` | `NEEDS_REVIEW` | `CANNOT_DETERMINE_STATICALLY` | `PASS` |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `python` | `7` | `gateway/Dockerfile:system-openssl-linked`, `appliance/rootfs/etc/crypto-policies/config:FIPS`, `appliance/rootfs/etc/pki/tls/openssl.cnf:fips_activated`, `gateway/Dockerfile:FROM registry.access.redhat.com/ubi9/python-312` | cryptography 42.0.5 -> #4282 (FIPS 140-3 Active) | `0` | `0` | `0` | `0` | `11` |
| `go` | `1` | `partner-client/cmd/kbclient/main.go:1` | Go Cryptographic Module v1.0.0 -> #5247 (FIPS 140-3 Active; verify compiled GOFIPS140 version & runtime OE). | `0` | `0` | `0` | `0` | `5` |
| `java` | `1` | `signer/conf/java.security:security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:13` | bc-fips 2.0.0 -> #4743 (FIPS 140-3 Active) | `0` | `0` | `0` | `0` | `6` |
| `node` | `1` | `portal/Dockerfile:5`, `portal/package.json:7` | No manifest cryptographic module mapped (source/config inspection only). | `0` | `0` | `0` | `0` | `4` |

---

## 3. CMVP Module Mapping Summary

| Dependency | Version | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence |
| :--- | :---: | :---: | :--- | :--- |
| **cryptography** | `42.0.5` | `PASS` | `#4282` (FIPS 140-3 · Active), `#4985` (FIPS 140-3 · Active), `#4857` (FIPS 140-3 · Active), `#4794` (FIPS 140-3 · Active) | `appliance/rootfs/etc/crypto-policies/config:FIPS`, `appliance/rootfs/etc/pki/tls/openssl.cnf:fips_activated`, `gateway/Dockerfile:FROM registry.access.redhat.com/ubi9/python-312`, `gateway/Dockerfile:system-openssl-linked` |
| **bc-fips** | `2.0.0` | `PASS` | `#4743` (FIPS 140-3 · Active) | `signer/conf/java.security:security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`, `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:13` |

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
| `fipsdisc-3686a0d7ae0a33dc` | `fips-cfg:crypto-policy-fips` | `appliance/rootfs/etc/crypto-policies/config:2` | `crypto-policies:config` | System cryptographic policy set to FIPS profile |
| `fipsdisc-9d138054a235bcc9` | `fips-cfg:kernel-fips-enabled` | `appliance/rootfs/etc/default/grub:6` | `grub:fips` | Kernel FIPS boot parameter (fips=1) configured |
| `fipsdisc-555222ca8dce9e37` | `fips-cfg:openssl-fips-activated` | `appliance/rootfs/etc/pki/tls/openssl.cnf:11` | `openssl.cnf:fips_sect` | OpenSSL 3 FIPS provider activation indicator detected |
| `fipsdisc-8d63fe3d97f5b625` | `fips-tls:tls1.2` | `deploy/nginx/nginx.conf:8` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-6638af51b9dee043` | `fips-cfg:container-fips-base-image` | `gateway/Dockerfile:1` | `registry.access.redhat.com/ubi9/python-312` | Container base image ships CMVP-validated module (Red Hat, Inc.) |
| `fipsdisc-f4ff61cb6be3b049` | `fips-alg:sha256` | `gateway/kestrelbridge/audit.py:10` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-166312dbee502e62` | `fips-alg:sha256` | `gateway/kestrelbridge/cache.py:10` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-754f6f17a962ece1` | `fips-alg:drbg` | `gateway/kestrelbridge/envelope.py:14` | `drbg` | CSPRNG / DRBG interface invoked (secrets.token_bytes) |
| `fipsdisc-71f5ded44eaf6147` | `fips-alg:rsa` | `gateway/kestrelbridge/envelope.py:19` | `rsa` | Approved RSA modulus size (3072 bits) |
| `fipsdisc-6a9e180f06b6f845` | `fips-alg:drbg` | `gateway/kestrelbridge/envelope.py:23` | `drbg` | CSPRNG / DRBG interface invoked (secrets.token_bytes) |
| `fipsdisc-201219cf94a04a12` | `fips-alg:aes` | `gateway/kestrelbridge/envelope.py:24` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-e002fd8d02268147` | `fips-alg:sha384` | `gateway/kestrelbridge/manifest.py:9` | `sha384` | Approved hash function: SHA384 |
| `fipsdisc-45b4281aaa0d953b` | `fips-alg:sha256` | `gateway/kestrelbridge/manifest.py:15` | `sha256` | Approved hash function: SHA256 |
| `fipsdisc-6d898597294bf080` | `fips-tls:tls1.2` | `gateway/kestrelbridge/transport.py:6` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-5470474e31f59f1e` | `fips-tls:tls1.2` | `gateway/kestrelbridge/transport.py:7` | `tls1.2` | Approved TLS protocol version configured: TLS1.2 |
| `fipsdisc-0522921e5e976de5` | `fips-cmvp:cryptography-pyca` | `gateway/requirements.txt` | `cryptography` | CMVP-validated module alignment & approved-mode intent: cryptography (42.0.5) |
| `fipsdisc-817e983e3fe87047` | `fips-cfg:go-fips-enabled` | `partner-client/cmd/kbclient/main.go:1` | `go:fips140` | Go FIPS 140 cryptographic module strict mode enabled (fips140=only) |
| `fipsdisc-e8b55478142ad9c0` | `fips-alg:sha512` | `partner-client/cmd/kbclient/main.go:20` | `sha512` | Approved hash function: SHA512 |
| `fipsdisc-8930d01712ff3896` | `fips-alg:aes` | `partner-client/cmd/kbclient/main.go:29` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-d8b6a17da48e2a22` | `fips-alg:ecdsa` | `partner-client/cmd/kbclient/main.go:37` | `ecdsa` | Approved elliptic curve / EdDSA parameter: p-384 |
| `fipsdisc-ed5f6afc76ca3ff4` | `fips-tls:tls1.3` | `partner-client/cmd/kbclient/main.go:41` | `tls1.3` | Approved TLS protocol version configured: TLS1.3 |
| `fipsdisc-b941ca8935681f92` | `fips-cfg:node-fips-enabled` | `portal/Dockerfile:5` | `node:fips` | Node.js immutable FIPS mode flag enabled (--force-fips) |
| `fipsdisc-a52af4b5f50663a4` | `fips-cfg:node-fips-enabled` | `portal/package.json:7` | `node:fips` | Node.js immutable FIPS mode flag enabled (--force-fips) |
| `fipsdisc-1e7e726f0f86699b` | `fips-alg:hmac-sha256` | `portal/server.js:11` | `hmac-sha256` | Approved MAC algorithm: HMAC-SHA256 |
| `fipsdisc-aeb5ec180093bee7` | `fips-alg:aes` | `portal/server.js:15` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-a9a3187213111ba0` | `fips-cfg:java-security-fips-provider` | `signer/conf/java.security:1` | `java.security:security.provider.1` | Java FIPS cryptographic provider configuration indicator detected (BC-FIPS approved-only coupled) |
| `fipsdisc-0b4a291751ede0e8` | `fips-cmvp:bc-fips-v2` | `signer/pom.xml` | `bc-fips` | CMVP-validated module alignment & approved-mode intent: bc-fips (2.0.0) |
| `fipsdisc-5f160f73e372b9b2` | `fips-cfg:java-security-fips-provider` | `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:13` | `java.security:security.provider.1` | Java BC-FIPS approved-only mode enabled |
| `fipsdisc-a037631659d8c871` | `fips-alg:sha384` | `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:17` | `sha384` | Approved hash function: SHA384 |
| `fipsdisc-fc679c55057a66e2` | `fips-alg:aes` | `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:28` | `aes` | Approved symmetric cipher: AES-GCM |
| `fipsdisc-ba27fb93adf188c8` | `fips-tls:tls1.3` | `signer/src/main/java/com/kestrelvault/signer/ManifestSigner.java:32` | `tls1.3` | Approved TLS protocol version configured: TLS1.3 |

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

