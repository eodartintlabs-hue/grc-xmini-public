#!/usr/bin/env python3
"""
fips_profiles/go.py - Go Source Lexical Scanner Profile
=======================================================

Scans Go (`.go`) source files for standard library `crypto/*`, `golang.org/x/crypto/*`,
TLS configuration, PRNG usage, and `//go:debug fips140=...` directives.

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

import re
from pathlib import Path
from typing import Tuple

from .base import (
    _SECURITY_VAR_RE,
    CryptoAssetRecord,
    LanguageProfile,
    ScanContext,
    SignalKind,
    _strip_c_style_comments,
)


class GoProfile(LanguageProfile):
    """Language profile for Go (`.go`) source lexical analysis."""

    name: str = "go"
    extensions: Tuple[str, ...] = (".go",)
    ecosystem: str = "go"
    surface: str = "polyglot_source"

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        # Check //go:debug directives before stripping comments
        for idx, rline in enumerate(raw_lines, start=1):
            m_dbg = re.search(r"//go:debug\s+fips140=(on|only|off)", rline)
            if m_dbg:
                mode_val = m_dbg.group(1)
                ctx.config_signals.append({
                    "kind": SignalKind.GO_FIPS_ENABLED if mode_val in ("on", "only") else SignalKind.GO_FIPS_DISABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": rline.strip(),
                    "detail": f"fips140={mode_val}",
                })

        clean_lines = _strip_c_style_comments(text)
        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            # Standard & x/crypto calls / imports
            if re.search(r'\bmd5\.(New|Sum)\b|"crypto/md5"', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "md5", "go", rel, idx, "crypto/md5", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bsha1\.(New|Sum)\b|"crypto/sha1"', line):
                purpose = "hmac" if "hmac.New" in line else "hashing"
                ctx.assets.append(CryptoAssetRecord("algorithm", "hmac-sha1" if purpose == "hmac" else "sha1", "go", rel, idx, "crypto/sha1", "lexical", "HIGH", purpose=purpose, snippet=raw))
            if re.search(r'\bsha256\.(New|Sum256|Sum224)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "sha256", "go", rel, idx, "crypto/sha256", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bsha512\.(New|Sum512|Sum384)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "sha512", "go", rel, idx, "crypto/sha512", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bdes\.NewTripleDESCipher\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "3des", "go", rel, idx, "crypto/des.NewTripleDESCipher", "lexical", "HIGH", purpose="encryption", snippet=raw))
            elif re.search(r'\bdes\.NewCipher\b|"crypto/des"', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "des", "go", rel, idx, "crypto/des", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'\brc4\.NewCipher\b|"crypto/rc4"', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "rc4", "go", rel, idx, "crypto/rc4", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'"golang\.org/x/crypto/(chacha20poly1305|chacha20)"|\bchacha20poly1305\.New', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "chacha20", "go", rel, idx, "golang.org/x/crypto/chacha20poly1305", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'"golang\.org/x/crypto/blowfish"|\bblowfish\.NewCipher', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "blowfish", "go", rel, idx, "golang.org/x/crypto/blowfish", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'"golang\.org/x/crypto/salsa20"|\bsalsa20\.XORKeyStream', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "salsa20", "go", rel, idx, "golang.org/x/crypto/salsa20", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'"golang\.org/x/crypto/ripemd160"', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "ripemd160", "go", rel, idx, "golang.org/x/crypto/ripemd160", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'"golang\.org/x/crypto/md4"', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "md4", "go", rel, idx, "golang.org/x/crypto/md4", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bcipher\.NewGCM\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "aes", "go", rel, idx, "cipher.NewGCM", "lexical", "HIGH", mode="GCM", purpose="encryption", snippet=raw))
            m_rsa = re.search(r'\brsa\.GenerateKey\s*\([^,]+,\s*(\d+)\s*\)', line)
            if m_rsa:
                ctx.assets.append(CryptoAssetRecord("algorithm", "rsa", "go", rel, idx, "rsa.GenerateKey", "lexical", "HIGH", key_bits=int(m_rsa.group(1)), purpose="signature", snippet=raw))
            m_ec = re.search(r'\belliptic\.(P224|P256|P384|P521)\s*\(', line)
            if m_ec:
                c_name = f"p-{m_ec.group(1)[1:]}"
                ctx.assets.append(CryptoAssetRecord("algorithm", "ecdsa", "go", rel, idx, f"elliptic.{m_ec.group(1)}", "lexical", "HIGH", curve=c_name, purpose="signature", snippet=raw))
            if re.search(r'InsecureSkipVerify\s*:\s*true\b', line):
                ctx.assets.append(CryptoAssetRecord("protocol", "tls-cert-verification-disabled", "go", rel, idx, "tls.Config.InsecureSkipVerify", "lexical", "HIGH", snippet=raw, extra={"tls_check": "cert_verification_disabled"}))
            m_tls = re.search(r'\btls\.Version(SSL30|TLS10|TLS11|TLS12|TLS13)\b', line)
            if m_tls:
                vmap = {"SSL30": "sslv3", "TLS10": "tls1.0", "TLS11": "tls1.1", "TLS12": "tls1.2", "TLS13": "tls1.3"}
                ctx.assets.append(CryptoAssetRecord("protocol", vmap[m_tls.group(1)], "go", rel, idx, f"tls.Version{m_tls.group(1)}", "lexical", "HIGH", snippet=raw))
            if re.search(r'\brand\.(Int|Intn|Read|Uint64|Uint32)\b', line) and _SECURITY_VAR_RE.search(line) and "crypto/rand" not in text:
                ctx.assets.append(CryptoAssetRecord("algorithm", "unapproved-prng", "go", rel, idx, "math/rand", "lexical", "MEDIUM", purpose="rng", snippet=raw))
