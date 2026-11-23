#!/usr/bin/env python3
"""
fips_profiles/rust.py - Rust Source Lexical & Cargo Manifest Scanner Profile
============================================================================

Scans Rust (`.rs`) source files for RustCrypto crate usage (`md5`, `sha1`,
`sha2`, `chacha20poly1305`, `des`) and TLS certificate verification bypasses
(`danger_accept_invalid_certs`), and inspects `Cargo.toml` manifests for
FIPS-validated crate feature activation (`aws-lc-rs`, `aws-lc-fips-sys`,
`rustls`, `boring` with the `fips` feature).

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, Set, Tuple

try:
    import tomllib  # Python 3.11+ stdlib
except ImportError:
    tomllib = None  # type: ignore[assignment]

from .base import (
    CryptoAssetRecord,
    EvaluationAPI,
    LanguageProfile,
    ScanContext,
    SignalKind,
    _redact_snippet,
    _strip_c_style_comments,
)

_CARGO_FIPS_CRATES: FrozenSet[str] = frozenset({
    "aws-lc-rs",
    "aws-lc-fips-sys",
    "rustls",
    "boring",
})


def _extract_cargo_manifest_features(content: str) -> Dict[str, Set[str]]:
    """
    Extracts `{crate_name_lower: {feature1, ...}}` from a single `Cargo.toml` document.

    Uses Python 3.11+ `tomllib` when available, falling back to regex extraction for
    Python 3.9/3.10 or non-strict TOML snippets, matching `DependencyExtractor.extract_cargo_features`.
    """
    features_map: Dict[str, Set[str]] = {}
    if tomllib is not None:
        try:
            data = tomllib.loads(content)
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps = data.get(sec, {})
                if isinstance(deps, dict):
                    for crate, spec in deps.items():
                        if isinstance(spec, dict):
                            feats = spec.get("features", [])
                            if isinstance(feats, list):
                                features_map.setdefault(crate.lower(), set()).update(
                                    str(x).lower() for x in feats
                                )
            pkg_feats = data.get("features", {})
            if isinstance(pkg_feats, dict):
                for feat_list in pkg_feats.values():
                    if isinstance(feat_list, list):
                        for item in feat_list:
                            s = str(item)
                            if "/" in s:
                                cr, ft = s.split("/", 1)
                                features_map.setdefault(cr.strip("?").lower(), set()).add(ft.lower())
            return features_map
        except Exception:
            features_map.clear()

    # Regex fallback for Python 3.9/3.10 or unparseable TOML
    for m in re.finditer(r"^([a-zA-Z0-9_\-]+)\s*=\s*\{([^}]+)\}", content, re.MULTILINE):
        crate = m.group(1).lower()
        body = m.group(2)
        fm = re.search(r"features\s*=\s*\[([^\]]*)\]", body)
        if fm:
            feats = re.findall(r'["\']([^"\']+)["\']', fm.group(1))
            features_map.setdefault(crate, set()).update(f.lower() for f in feats)
    return features_map


class RustProfile(LanguageProfile):
    """Language profile for Rust (`.rs`) source lexical analysis and `Cargo.toml` FIPS features."""

    name: str = "rust"
    extensions: Tuple[str, ...] = (".rs",)
    ecosystem: str = "cargo"
    surface: str = "polyglot_source"
    signal_kinds: FrozenSet[str] = frozenset({SignalKind.RUST_FIPS_FEATURE})
    manifest_names: Tuple[str, ...] = ("Cargo.toml",)

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        clean_lines = _strip_c_style_comments(text)
        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            if re.search(r'\bmd5::(Md5|compute)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "md5", "rust", rel, idx, "md5::Md5", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bsha1::Sha1\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "sha1", "rust", rel, idx, "sha1::Sha1", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bsha2::Sha(256|384|512)\b', line):
                m = re.search(r'Sha(256|384|512)', line)
                if m:
                    ctx.assets.append(CryptoAssetRecord("algorithm", f"sha{m.group(1)}", "rust", rel, idx, f"sha2::Sha{m.group(1)}", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bchacha20poly1305::ChaCha20Poly1305\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "chacha20", "rust", rel, idx, "chacha20poly1305", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'\bdes::(Des|TdesEde3)\b', line):
                is_3 = "Tdes" in line
                ctx.assets.append(CryptoAssetRecord("algorithm", "3des" if is_3 else "des", "rust", rel, idx, "des crate", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if "danger_accept_invalid_certs" in line:
                ctx.assets.append(CryptoAssetRecord("protocol", "tls-cert-verification-disabled", "rust", rel, idx, "danger_accept_invalid_certs", "lexical", "HIGH", snippet=raw, extra={"tls_check": "cert_verification_disabled"}))

    def scan_manifest_file(
        self,
        ctx: ScanContext,
        fpath: Path,
        rel: str,
        fname: str,
    ) -> None:
        if fname.lower() != "cargo.toml":
            return
        text = ctx.read_text(fpath)
        if text is None:
            return
        features_map = _extract_cargo_manifest_features(text)
        for crate, feats in features_map.items():
            if crate in _CARGO_FIPS_CRATES and "fips" in feats:
                ctx.config_signals.append({
                    "kind": SignalKind.RUST_FIPS_FEATURE,
                    "path": rel,
                    "line": 1,
                    "snippet": f"{crate} features = {sorted(feats)}",
                    "evidence_tag": f"{rel}:{crate}[fips]",
                })

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        kind = sig["kind"]
        path = sig["path"]
        line = sig.get("line", 1)
        snippet = _redact_snippet(sig.get("snippet", ""))
        tag = sig.get("evidence_tag", f"{path}:{line}")

        if kind == SignalKind.RUST_FIPS_FEATURE:
            api.record_mode_flag("rust_fips_feature", tag, path=path)
            api.add_finding(
                rule_id="fips-cfg:rust-fips-feature",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="PASS",
                determination_detail="CONFORMANT_INDICATOR",
                subject={"kind": "config_setting", "name": "cargo:fips-feature"},
                location={"kind": "manifest", "path": path, "line_start": line},
                detection={"method": "manifest", "confidence": "HIGH"},
                title="Cargo 'fips' feature enabled for validated Rust cryptographic provider",
                message=f"Cargo manifest '{path}' enables the 'fips' feature.",
                snippet=snippet,
                fips_ext={"approved_mode_evidence": [tag]},
            )
        else:
            raise ValueError(f"RustProfile does not own signal kind: {kind!r}")
