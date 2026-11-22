#!/usr/bin/env python3
"""
fips_profiles/base.py - Core Language Profile Contract & Shared Lexical Helpers
================================================================================

Defines the stable, zero-dependency (Python 3.9+ stdlib) contract shared across
all FIPSDiscovery language profiles (`python`, `go`, `java`, `node`, `native`,
`rust`, `dotnet`) and the core assessment engine (`fips_discovery.py`).

Design Invariants:
  - 100% Python 3.9+ Standard Library only; zero third-party dependencies.
  - Zero disk I/O at import time.
  - Acyclic imports: never imports `fips_discovery` or sibling profile modules.
  - Profiles receive bounded views (`ScanContext`, `EvaluationAPI`) rather than
    holding references to `WorkspaceCryptoScanner` or `FIPSAssessmentEngine`.
"""

import re
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

MAX_TEXT_READ_BYTES = 4 * 1024 * 1024

# ==============================================================================
# SHARED LEXICAL & REDACTION HELPERS
# ==============================================================================

_SECURITY_VAR_RE = re.compile(
    r"(token|secret|key|apikey|api_key|nonce|iv|salt|otp|passwd|password|session|csrf|auth|seed)",
    re.IGNORECASE,
)
_NONSEC_HINT_RE = re.compile(
    r"(etag|cache_key|cachekey|checksum_nonsec|shard_key|bucket_hash|avatar_hash|color_hash)",
    re.IGNORECASE,
)
_SECRET_ASSIGN_REDACT_RE = re.compile(
    r"""((?:key|secret|password|passwd|token|api_key)\s*[:=]\s*)(['"][^'"]{6,}['"])""",
    re.IGNORECASE,
)


def _redact_snippet(line: str) -> str:
    """Redacts potential literal secret values while preserving cryptographic API syntax."""
    s = line.strip()
    s = _SECRET_ASSIGN_REDACT_RE.sub(r'\1"<REDACTED>"', s)
    return s[:500]


def _strip_c_style_comments(source: str) -> List[str]:
    """
    Strips `//` and `/* ... */` comments while preserving exact 1-based line numbers
    for Go, Java, Kotlin, JS/TS, C/C++, Rust, and C#.
    """
    out_chars: List[str] = []
    i = 0
    n = len(source)
    in_block = False
    in_str: Optional[str] = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out_chars.append("  ")
                i += 2
            else:
                out_chars.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_str:
            out_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                out_chars.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            out_chars.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            out_chars.append("  ")
            i += 2
            continue
        out_chars.append(ch)
        i += 1
    return "".join(out_chars).splitlines()


# ==============================================================================
# INTERNAL DISCOVERY HIT & CBOM ASSET MODEL
# ==============================================================================

class CryptoAssetRecord:
    """Represents a discovered cryptographic asset for CycloneDX 1.6 CBOM & policy evaluation."""

    def __init__(
        self,
        asset_type: str,  # "algorithm" | "protocol" | "related-crypto-material" | "certificate"
        name: str,
        language: str,
        file_path: str,
        line_start: Optional[int],
        api: str,
        detection_method: str,
        confidence: str,
        mode: Optional[str] = None,
        key_bits: Optional[int] = None,
        curve: Optional[str] = None,
        purpose: str = "unknown",
        snippet: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ):
        self.asset_type = asset_type
        self.name = name.lower().strip()
        self.language = language
        self.file_path = file_path.replace("\\", "/").lstrip("./")
        self.line_start = line_start
        self.api = api
        self.detection_method = detection_method
        self.confidence = confidence
        self.mode = mode.upper() if mode else None
        self.key_bits = key_bits
        self.curve = curve
        self.purpose = purpose
        self.snippet = _redact_snippet(snippet) if snippet else ""
        self.extra = extra or {}


# ==============================================================================
# CANONICAL SIGNAL KIND CONSTANTS & DECLARATIVE CONFLICT MAP
# ==============================================================================

class SignalKind:
    """
    Canonical `config_signals[i]["kind"]` string constants emitted across
    `fips_discovery.py` (core/platform scanners) and `fips_profiles/*.py`.
    """

    # Core / platform signals (evaluated in core engine, never moved to profiles)
    KERNEL_FIPS_ENABLED: str = "kernel_fips_enabled"
    KERNEL_FIPS_DISABLED: str = "kernel_fips_disabled"
    KERNEL_FIPS_MISSING: str = "kernel_fips_missing"
    CRYPTO_POLICY_FIPS: str = "crypto_policy_fips"
    CRYPTO_POLICY_NON_FIPS: str = "crypto_policy_non_fips"
    OPENSSL_FIPS_ENABLED: str = "openssl_fips_enabled"
    OPENSSL_FIPS_DISABLED: str = "openssl_fips_disabled"
    OPENSSL_1X_FIPS_API: str = "openssl_1x_fips_api"
    DOCKERFILE_BASE_IMAGE: str = "dockerfile_base_image"

    # Java signals
    JAVA_FIPS_ENABLED: str = "java_fips_enabled"
    JAVA_FIPS_DISABLED: str = "java_fips_disabled"

    # Python signals
    PYTHON_FIPS_MODE_UNENFORCED: str = "python_fips_mode_unenforced"
    DOCKERFILE_PYTHON_SYSTEM_OPENSSL: str = "dockerfile_python_system_openssl"
    DOCKERFILE_PYTHON_PYPI_WHEEL: str = "dockerfile_python_pypi_wheel"

    # Go signals
    GO_FIPS_ENABLED: str = "go_fips_enabled"
    GO_FIPS_DISABLED: str = "go_fips_disabled"
    GO_BORINGCRYPTO_ENABLED: str = "go_boringcrypto_enabled"

    # Node.js / JS / TS signals
    NODE_FIPS_ENABLED: str = "node_fips_enabled"
    NODE_FIPS_DISABLED: str = "node_fips_disabled"

    # Rust signals
    RUST_FIPS_FEATURE: str = "rust_fips_feature"

    # .NET / C# signals
    DOTNET_FIPS_ENABLED: str = "dotnet_fips_enabled"
    DOTNET_FIPS_DISABLED: str = "dotnet_fips_disabled"

    @classmethod
    def all_kinds(cls) -> FrozenSet[str]:
        """Returns the complete set of declared signal kind string constants."""
        return frozenset(
            v
            for k, v in cls.__dict__.items()
            if k.isupper() and isinstance(v, str)
        )


CORE_SIGNAL_KINDS: FrozenSet[str] = frozenset({
    SignalKind.KERNEL_FIPS_ENABLED,
    SignalKind.KERNEL_FIPS_DISABLED,
    SignalKind.KERNEL_FIPS_MISSING,
    SignalKind.CRYPTO_POLICY_FIPS,
    SignalKind.CRYPTO_POLICY_NON_FIPS,
    SignalKind.OPENSSL_FIPS_ENABLED,
    SignalKind.OPENSSL_FIPS_DISABLED,
    SignalKind.OPENSSL_1X_FIPS_API,
    SignalKind.DOCKERFILE_BASE_IMAGE,
})

CONFLICTING_MODE_FLAGS: Mapping[str, str] = MappingProxyType({
    SignalKind.OPENSSL_FIPS_ENABLED: SignalKind.OPENSSL_FIPS_DISABLED,
    SignalKind.JAVA_FIPS_ENABLED: SignalKind.JAVA_FIPS_DISABLED,
})


# ==============================================================================
# PROFILE INTERFACES: SCAN CONTEXT, EVALUATION API & LANGUAGE PROFILE
# ==============================================================================

class ScanContext:
    """Bounded read/write surface passed from WorkspaceCryptoScanner to profiles."""

    def __init__(
        self,
        workspace_root: Path,
        assets: Optional[List[CryptoAssetRecord]] = None,
        config_signals: Optional[List[Dict[str, Any]]] = None,
        read_text_fn: Optional[Callable[[Path], Optional[str]]] = None,
        max_bytes: int = MAX_TEXT_READ_BYTES,
    ) -> None:
        self.workspace_root: Path = Path(workspace_root).resolve()
        self.assets: List[CryptoAssetRecord] = assets if assets is not None else []
        self.config_signals: List[Dict[str, Any]] = config_signals if config_signals is not None else []
        self._read_text_fn: Optional[Callable[[Path], Optional[str]]] = read_text_fn
        self._max_bytes: int = max_bytes

    def read_text(self, fpath: Path) -> Optional[str]:
        """Reads UTF-8 text from `fpath` while enforcing the 4 MB cap and ignoring decode errors."""
        if self._read_text_fn is not None:
            return self._read_text_fn(fpath)
        try:
            if fpath.stat().st_size > self._max_bytes:
                return None
            return fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None


class EvaluationAPI:
    """
    Razor-thin engine bridge for per-language signal evaluation (wired in Phase B3b).

    Profiles never hold a reference to `FIPSAssessmentEngine`; instead, they read
    immutable views of loaded catalogs and emit mode flags and normalized findings
    through these bounded callbacks.
    """

    def __init__(
        self,
        policy: Optional[Mapping[str, Any]] = None,
        cmvp_catalog: Optional[Mapping[str, Any]] = None,
        record_mode_flag_fn: Optional[Callable[[str, str, str], None]] = None,
        add_finding_fn: Optional[Callable[..., None]] = None,
        has_mode_flag_fn: Optional[Callable[[str, str], bool]] = None,
    ) -> None:
        self._policy: Mapping[str, Any] = (
            policy if isinstance(policy, MappingProxyType) else MappingProxyType(policy or {})
        )
        self._cmvp_catalog: Mapping[str, Any] = (
            cmvp_catalog if isinstance(cmvp_catalog, MappingProxyType) else MappingProxyType(cmvp_catalog or {})
        )
        self._record_mode_flag_fn = record_mode_flag_fn
        self._add_finding_fn = add_finding_fn
        self._has_mode_flag_fn = has_mode_flag_fn

    @property
    def policy(self) -> Mapping[str, Any]:
        """Read-only view of the loaded FIPS algorithm policy catalog."""
        return self._policy

    @property
    def cmvp_catalog(self) -> Mapping[str, Any]:
        """Read-only view of the loaded CMVP reference catalog."""
        return self._cmvp_catalog

    def record_mode_flag(self, flag: str, tag: str, path: str = "") -> None:
        """Records an approved-mode configuration flag and its evidence tag."""
        if self._record_mode_flag_fn is None:
            raise NotImplementedError("EvaluationAPI.record_mode_flag is not bound")
        self._record_mode_flag_fn(flag, tag, path)

    def add_finding(self, **kwargs: Any) -> None:
        """Emits a normalized finding through the owning assessment engine."""
        if self._add_finding_fn is None:
            raise NotImplementedError("EvaluationAPI.add_finding is not bound")
        self._add_finding_fn(**kwargs)

    def has_mode_flag(self, flag: str, path: str = "") -> bool:
        """Checks whether a mode flag has been recorded (optionally scoped by path)."""
        if self._has_mode_flag_fn is None:
            raise NotImplementedError("EvaluationAPI.has_mode_flag is not bound")
        return bool(self._has_mode_flag_fn(flag, path))


class LanguageProfile:
    """
    Base interface for FIPSDiscovery language profiles.

    Subclasses represent a single language family (`python`, `go`, `java`, `node`,
    `native`, `rust`, `dotnet`) while keeping FIPSDiscovery as a single engine.
    """

    name: str = ""
    extensions: Tuple[str, ...] = ()
    ecosystem: str = ""
    surface: str = "polyglot_source"
    signal_kinds: FrozenSet[str] = frozenset()
    manifest_names: Tuple[str, ...] = ()

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        """Scans a single source file matching `self.extensions`."""
        raise NotImplementedError

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,  # "dockerfile" | "yaml"
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        """File-level deploy hook (invoked on Dockerfiles and YAML configs in Phase B3+)."""
        return None

    def scan_manifest_file(
        self,
        ctx: ScanContext,
        fpath: Path,
        rel: str,
        fname: str,
    ) -> None:
        """Explicit manifest inspection hook (invoked without re-counting manifests in Phase B3+)."""
        return None

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        """Evaluates a single config signal whose `kind` is in `self.signal_kinds` (Phase B3b+)."""
        raise NotImplementedError
