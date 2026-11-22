#!/usr/bin/env python3
"""
fips_profiles/python.py - Python AST Scanner Profile (Zero Regex on .py Source)
===============================================================================

Inspects Python (`.py`) source files via the standard library `ast` module for
cryptographic API calls (`hashlib`, `hmac`, `ssl`, `requests`/`httpx`,
`cryptography.hazmat`, `Crypto`/`Cryptodome`, `random`, `secrets`, `os.urandom`),
modes, key sizes, TLS flags, and `ssl.FIPS_mode` probes.

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

import ast
import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from .base import (
    _NONSEC_HINT_RE,
    _SECURITY_VAR_RE,
    CryptoAssetRecord,
    EvaluationAPI,
    LanguageProfile,
    ScanContext,
    SignalKind,
    _redact_snippet,
)


class _PythonCryptoVisitor(ast.NodeVisitor):
    """AST visitor inspecting Python cryptographic API calls, modes, key sizes, and TLS flags."""

    def __init__(self, rel_path: str, source_lines: List[str]):
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.imports: Dict[str, str] = {}
        self.assets: List[CryptoAssetRecord] = []
        self.config_signals: List[Dict[str, Any]] = []
        self._scope_names: List[str] = []
        self._handled_call_ids: Set[int] = set()

    def _line_text(self, lineno: Optional[int]) -> str:
        if lineno and 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1]
        return ""

    def _resolve_attr(self, node: ast.AST) -> str:
        parts: List[str] = []
        cur: Optional[ast.AST] = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            root = self.imports.get(cur.id, cur.id)
            parts.append(root)
            return ".".join(reversed(parts))
        if isinstance(cur, ast.Call):
            inner = self._resolve_attr(cur.func)
            if inner:
                parts.append(inner)
                return ".".join(reversed(parts))
        return ""

    @staticmethod
    def _const_str(node: Optional[ast.AST]) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    @staticmethod
    def _const_int(node: Optional[ast.AST]) -> Optional[int]:
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return int(node.value)
        return None

    @staticmethod
    def _const_bool(node: Optional[ast.AST]) -> Optional[bool]:
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            return node.value
        return None

    @staticmethod
    def _is_constant_bytes(node: Optional[ast.AST]) -> bool:
        if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, str)):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            return _PythonCryptoVisitor._is_constant_bytes(node.left) or _PythonCryptoVisitor._is_constant_bytes(node.right)
        return False

    def _kwarg(self, call: ast.Call, name: str) -> Optional[ast.AST]:
        for kw in call.keywords:
            if kw.arg == name:
                return kw.value
        return None

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            if alias.asname:
                self.imports[bound] = alias.name
            else:
                self.imports[bound] = bound
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self.imports[bound] = full
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scope_names.append(node.name)
        self.generic_visit(node)
        self._scope_names.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scope_names.append(node.name)
        self.generic_visit(node)
        self._scope_names.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        target_names: List[str] = []
        for t in node.targets:
            if isinstance(t, ast.Name):
                target_names.append(t.id)
            elif isinstance(t, ast.Attribute):
                target_names.append(t.attr)
                resolved_lhs = self._resolve_attr(t)
                # Detect ctx.verify_mode = ssl.CERT_NONE or ctx.check_hostname = False
                if t.attr == "verify_mode":
                    rhs_name = self._resolve_attr(node.value)
                    if rhs_name.endswith("CERT_NONE"):
                        self.assets.append(CryptoAssetRecord(
                            asset_type="protocol",
                            name="tls-cert-verification-disabled",
                            language="python",
                            file_path=self.rel_path,
                            line_start=node.lineno,
                            api=f"{resolved_lhs} = ssl.CERT_NONE",
                            detection_method="ast",
                            confidence="HIGH",
                            snippet=self._line_text(node.lineno),
                            extra={"tls_check": "cert_verification_disabled"},
                        ))
                elif t.attr == "check_hostname" and self._const_bool(node.value) is False:
                    self.assets.append(CryptoAssetRecord(
                        asset_type="protocol",
                        name="tls-hostname-verification-disabled",
                        language="python",
                        file_path=self.rel_path,
                        line_start=node.lineno,
                        api=f"{resolved_lhs} = False",
                        detection_method="ast",
                        confidence="HIGH",
                        snippet=self._line_text(node.lineno),
                        extra={"tls_check": "cert_verification_disabled"},
                    ))
                elif t.attr == "minimum_version":
                    rhs_name = self._resolve_attr(node.value)
                    self._record_python_tls_version(rhs_name, node.lineno)

        scope_pushed = "|".join(target_names)
        if scope_pushed:
            self._scope_names.append(scope_pushed)
        self.generic_visit(node)
        if scope_pushed:
            self._scope_names.pop()

    def _record_python_tls_version(self, proto_symbol: str, lineno: int) -> None:
        sym_u = proto_symbol.upper()
        ver = None
        if any(x in sym_u for x in ("SSLv2", "SSLV2")):
            ver = "sslv2"
        elif any(x in sym_u for x in ("SSLv3", "SSLV3")):
            ver = "sslv3"
        elif any(x in sym_u for x in ("TLSV1_1", "PROTOCOL_TLSV1_1")):
            ver = "tls1.1"
        elif any(x in sym_u for x in ("TLSV1_2", "PROTOCOL_TLSV1_2")):
            ver = "tls1.2"
        elif any(x in sym_u for x in ("TLSV1_3", "PROTOCOL_TLSV1_3")):
            ver = "tls1.3"
        elif sym_u.endswith("TLSV1") or sym_u.endswith("PROTOCOL_TLSV1"):
            ver = "tls1.0"
        if ver:
            self.assets.append(CryptoAssetRecord(
                asset_type="protocol",
                name=ver,
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=proto_symbol,
                detection_method="ast",
                confidence="HIGH",
                snippet=self._line_text(lineno),
            ))

    def visit_Call(self, node: ast.Call) -> None:
        if id(node) in self._handled_call_ids:
            self.generic_visit(node)
            return
        fq = self._resolve_attr(node.func)
        lineno = node.lineno
        snippet = self._line_text(lineno)
        context_str = " ".join(self._scope_names)

        # 1. Detect getattr(ssl, "FIPS_mode", lambda: 0)() or ssl.FIPS_mode()
        if isinstance(node.func, ast.Call) and self._resolve_attr(node.func.func) == "getattr":
            g_args = node.func.args
            if (
                len(g_args) >= 2
                and self._resolve_attr(g_args[0]) == "ssl"
                and self._const_str(g_args[1]) == "FIPS_mode"
            ):
                self.config_signals.append({
                    "kind": SignalKind.PYTHON_FIPS_MODE_UNENFORCED,
                    "path": self.rel_path,
                    "line": lineno,
                    "snippet": snippet,
                })
        elif fq == "getattr" and len(node.args) >= 2:
            if self._resolve_attr(node.args[0]) == "ssl" and self._const_str(node.args[1]) == "FIPS_mode":
                # Handled on outer call if invoked directly; skip duplicate
                pass

        # 2. hashlib.*
        if fq.startswith("hashlib."):
            fn = fq.split(".", 1)[1]
            alg = None
            if fn == "new" and node.args:
                raw_alg = self._const_str(node.args[0])
                if raw_alg:
                    alg = raw_alg.lower().replace("_", "-").replace("sha-", "sha")
            elif fn in (
                "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                "sha3_224", "sha3_256", "sha3_384", "sha3_512",
                "shake_128", "shake_256", "blake2b", "blake2s",
            ):
                alg = fn.replace("sha3_", "sha3-").replace("shake_", "shake")
            elif fn == "pbkdf2_hmac" and len(node.args) >= 4:
                iters = self._const_int(node.args[3])
                salt_const = self._is_constant_bytes(node.args[2])
                self.assets.append(CryptoAssetRecord(
                    asset_type="algorithm",
                    name="pbkdf2",
                    language="python",
                    file_path=self.rel_path,
                    line_start=lineno,
                    api=fq,
                    detection_method="ast",
                    confidence="HIGH",
                    purpose="kdf",
                    snippet=snippet,
                    extra={"iterations": iters, "static_salt": salt_const},
                ))

            if alg:
                ufs_node = self._kwarg(node, "usedforsecurity")
                ufs = self._const_bool(ufs_node)
                purpose = "hashing"
                if ufs is False or _NONSEC_HINT_RE.search(context_str):
                    purpose = "non_security"
                elif ufs is None:
                    purpose = "unknown"
                self.assets.append(CryptoAssetRecord(
                    asset_type="algorithm",
                    name=alg,
                    language="python",
                    file_path=self.rel_path,
                    line_start=lineno,
                    api=fq,
                    detection_method="ast",
                    confidence="HIGH",
                    purpose=purpose,
                    snippet=snippet,
                    extra={"usedforsecurity": ufs},
                ))

        # 3. hmac.new / hmac.digest
        elif fq in ("hmac.new", "hmac.HMAC", "hmac.digest"):
            digest_node = self._kwarg(node, "digestmod") or self._kwarg(node, "digest")
            if digest_node is None:
                if fq == "hmac.digest" and len(node.args) >= 3:
                    digest_node = node.args[2]
                elif len(node.args) >= 3:
                    digest_node = node.args[2]
            d_str = self._const_str(digest_node)
            if not d_str and digest_node is not None:
                attr = self._resolve_attr(digest_node)
                if attr.startswith("hashlib."):
                    d_str = attr.split(".", 1)[1]
            norm_d = (d_str or "md5").lower().replace("_", "").replace("-", "")
            mac_name = f"hmac-{norm_d}"
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name=mac_name,
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                purpose="hmac",
                snippet=snippet,
            ))

        # 4. ssl contexts & requests(..., verify=False)
        elif fq in ("ssl.SSLContext", "ssl.wrap_socket"):
            if node.args:
                proto = self._resolve_attr(node.args[0])
                self._record_python_tls_version(proto, lineno)
        elif fq == "ssl._create_unverified_context":
            self.assets.append(CryptoAssetRecord(
                asset_type="protocol",
                name="tls-cert-verification-disabled",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                snippet=snippet,
                extra={"tls_check": "cert_verification_disabled"},
            ))
        elif fq == "ssl.create_default_context":
            self.assets.append(CryptoAssetRecord(
                asset_type="protocol",
                name="tls1.2",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                snippet=snippet,
            ))
        elif fq.startswith(("requests.", "httpx.")) and fq.split(".", 1)[1] in (
            "get", "post", "put", "delete", "patch", "head", "request", "Client", "AsyncClient"
        ):
            v_node = self._kwarg(node, "verify")
            if self._const_bool(v_node) is False:
                self.assets.append(CryptoAssetRecord(
                    asset_type="protocol",
                    name="tls-cert-verification-disabled",
                    language="python",
                    file_path=self.rel_path,
                    line_start=lineno,
                    api=f"{fq}(verify=False)",
                    detection_method="ast",
                    confidence="HIGH",
                    snippet=snippet,
                    extra={"tls_check": "cert_verification_disabled"},
                ))

        # 5. cryptography.hazmat.* & Crypto / Cryptodome
        elif "Cipher" in fq or "algorithms." in fq or fq.endswith((
            "AESGCM", "AESCCM", "ChaCha20Poly1305", "TripleDES", "ARC4", "Blowfish", "CAST5", "IDEA", "ChaCha20"
        )):
            tail = fq.split(".")[-1]
            cmap = {
                "TripleDES": ("3des", None),
                "DES3": ("3des", None),
                "DES": ("des", None),
                "ARC4": ("rc4", None),
                "ARC2": ("rc2", None),
                "Blowfish": ("blowfish", None),
                "CAST5": ("cast5", None),
                "CAST": ("cast5", None),
                "IDEA": ("idea", None),
                "ChaCha20": ("chacha20", None),
                "ChaCha20Poly1305": ("chacha20", "POLY1305"),
                "Salsa20": ("salsa20", None),
                "AESGCM": ("aes", "GCM"),
                "AESCCM": ("aes", "CCM"),
                "AES": ("aes", None),
            }
            # PyCrypto/PyCryptodome `DES.new(...)`, `AES.new(..., AES.MODE_ECB)`
            if tail == "new" and len(fq.split(".")) >= 2:
                mod_cls = fq.split(".")[-2]
                if mod_cls in cmap:
                    alg_name, def_mode = cmap[mod_cls]
                    mode = def_mode
                    if len(node.args) >= 2:
                        m_attr = self._resolve_attr(node.args[1])
                        if "MODE_ECB" in m_attr:
                            mode = "ECB"
                        elif "MODE_GCM" in m_attr:
                            mode = "GCM"
                        elif "MODE_CBC" in m_attr:
                            mode = "CBC"
                    static_iv = False
                    iv_kw = self._kwarg(node, "iv") or self._kwarg(node, "nonce")
                    if iv_kw is not None and self._is_constant_bytes(iv_kw):
                        static_iv = True
                    elif len(node.args) >= 3 and self._is_constant_bytes(node.args[2]):
                        static_iv = True
                    self.assets.append(CryptoAssetRecord(
                        asset_type="algorithm",
                        name=alg_name,
                        language="python",
                        file_path=self.rel_path,
                        line_start=lineno,
                        api=fq,
                        detection_method="ast",
                        confidence="HIGH",
                        mode=mode,
                        purpose="encryption",
                        snippet=snippet,
                        extra={"static_iv": static_iv},
                    ))
                elif mod_cls in ("MD2", "MD4", "MD5", "SHA", "SHA1", "RIPEMD160", "SHA256", "SHA384", "SHA512"):
                    h_name = "sha1" if mod_cls == "SHA" else mod_cls.lower()
                    self.assets.append(CryptoAssetRecord(
                        asset_type="algorithm",
                        name=h_name,
                        language="python",
                        file_path=self.rel_path,
                        line_start=lineno,
                        api=fq,
                        detection_method="ast",
                        confidence="HIGH",
                        purpose="hashing",
                        snippet=snippet,
                    ))
            elif tail == "Cipher" and node.args:
                alg_arg = node.args[0]
                mode_arg = node.args[1] if len(node.args) >= 2 else None
                alg_tail = (
                    self._resolve_attr(alg_arg.func).split(".")[-1]
                    if isinstance(alg_arg, ast.Call)
                    else self._resolve_attr(alg_arg).split(".")[-1]
                )
                if isinstance(alg_arg, ast.Call):
                    self._handled_call_ids.add(id(alg_arg))
                mode_name: Optional[str] = None
                static_iv = False
                if isinstance(mode_arg, ast.Call):
                    self._handled_call_ids.add(id(mode_arg))
                    m_tail = self._resolve_attr(mode_arg.func).split(".")[-1].upper()
                    if m_tail in ("ECB", "GCM", "CBC", "CTR", "CFB", "OFB", "XTS"):
                        mode_name = m_tail
                    if mode_arg.args and self._is_constant_bytes(mode_arg.args[0]):
                        static_iv = True
                if alg_tail in cmap:
                    alg_name, def_mode = cmap[alg_tail]
                    self.assets.append(CryptoAssetRecord(
                        asset_type="algorithm",
                        name=alg_name,
                        language="python",
                        file_path=self.rel_path,
                        line_start=lineno,
                        api=fq,
                        detection_method="ast",
                        confidence="HIGH",
                        mode=mode_name or def_mode,
                        purpose="encryption",
                        snippet=snippet,
                        extra={"static_iv": static_iv},
                    ))
            elif tail in cmap:
                alg_name, mode = cmap[tail]
                self.assets.append(CryptoAssetRecord(
                    asset_type="algorithm",
                    name=alg_name,
                    language="python",
                    file_path=self.rel_path,
                    line_start=lineno,
                    api=fq,
                    detection_method="ast",
                    confidence="HIGH",
                    mode=mode,
                    purpose="encryption",
                    snippet=snippet,
                ))

        elif fq.endswith(("modes.ECB", ".ECB")):
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name="aes",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                mode="ECB",
                purpose="encryption",
                snippet=snippet,
            ))
        elif fq.endswith(("modes.GCM", "modes.CBC", "modes.CTR", ".GCM", ".CBC", ".CTR")):
            mode_name = fq.split(".")[-1].upper()
            static_iv = bool(node.args and self._is_constant_bytes(node.args[0]))
            if static_iv:
                self.assets.append(CryptoAssetRecord(
                    asset_type="algorithm",
                    name="aes",
                    language="python",
                    file_path=self.rel_path,
                    line_start=lineno,
                    api=fq,
                    detection_method="ast",
                    confidence="HIGH",
                    mode=mode_name,
                    purpose="encryption",
                    snippet=snippet,
                    extra={"static_iv": True},
                ))

        # 6. Asymmetric key generation (RSA / DSA / DH / EC)
        elif fq.endswith("rsa.generate_private_key") or fq.endswith("RSA.generate"):
            bits = self._const_int(self._kwarg(node, "key_size"))
            if bits is None and node.args:
                bits = self._const_int(node.args[0])
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name="rsa",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                key_bits=bits,
                purpose="signature",
                snippet=snippet,
            ))
        elif fq.endswith("dsa.generate_private_key") or fq.endswith("DSA.generate"):
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name="dsa",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                purpose="signature",
                snippet=snippet,
            ))
        elif fq.endswith("dh.generate_parameters"):
            bits = self._const_int(self._kwarg(node, "key_size"))
            if bits is None and len(node.args) >= 2:
                bits = self._const_int(node.args[1])
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name="dh",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                key_bits=bits,
                purpose="key_agreement",
                snippet=snippet,
            ))
        elif fq.endswith("ec.generate_private_key") and node.args:
            curve_attr = self._resolve_attr(node.args[0])
            curve_tail = curve_attr.split(".")[-1].lower()
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name="ecdsa",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                curve=curve_tail,
                purpose="signature",
                snippet=snippet,
            ))
        elif fq.endswith((
            "Ed25519PrivateKey.generate",
            "Ed448PrivateKey.generate",
            "X25519PrivateKey.generate",
            "X448PrivateKey.generate",
        )):
            cls_name = fq.split(".")[-2]
            alg_map = {
                "Ed25519PrivateKey": ("ed25519", "ed25519", "signature"),
                "Ed448PrivateKey": ("ed448", "ed448", "signature"),
                "X25519PrivateKey": ("ecdh", "x25519", "key_agreement"),
                "X448PrivateKey": ("ecdh", "x448", "key_agreement"),
            }
            a_name, c_name, purp = alg_map[cls_name]
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name=a_name,
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                curve=c_name,
                purpose=purp,
                snippet=snippet,
            ))
        elif fq.endswith("PBKDF2HMAC"):
            iters = self._const_int(self._kwarg(node, "iterations"))
            salt_const = self._is_constant_bytes(self._kwarg(node, "salt"))
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name="pbkdf2",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                purpose="kdf",
                snippet=snippet,
                extra={"iterations": iters, "static_salt": salt_const},
            ))

        # 7. PRNG vs CSPRNG
        elif fq.startswith("random.") and fq.split(".", 1)[1] in (
            "random", "randint", "randrange", "choice", "choices", "getrandbits", "randbytes"
        ):
            if _SECURITY_VAR_RE.search(context_str) or _SECURITY_VAR_RE.search(snippet):
                self.assets.append(CryptoAssetRecord(
                    asset_type="algorithm",
                    name="unapproved-prng",
                    language="python",
                    file_path=self.rel_path,
                    line_start=lineno,
                    api=fq,
                    detection_method="ast",
                    confidence="HIGH",
                    purpose="rng",
                    snippet=snippet,
                ))
        elif fq in ("os.urandom", "secrets.token_bytes", "secrets.token_hex", "secrets.token_urlsafe", "secrets.randbits"):
            self.assets.append(CryptoAssetRecord(
                asset_type="algorithm",
                name="drbg",
                language="python",
                file_path=self.rel_path,
                line_start=lineno,
                api=fq,
                detection_method="ast",
                confidence="HIGH",
                purpose="rng",
                snippet=snippet,
            ))

        self.generic_visit(node)


def _no_binary_covers_cryptography(val: str) -> bool:
    """Returns True if a pip --no-binary / no-binary value covers ':all:' or 'cryptography'."""
    cleaned = val.strip().strip("\"'")
    if not cleaned:
        return False
    for tok in re.split(r'[\s,]+', cleaned):
        t = tok.strip().strip("\"'").lower()
        if t in (":all:", "cryptography"):
            return True
    return False


class PythonProfile(LanguageProfile):
    """Language profile for Python (`.py`) AST cryptographic analysis."""

    name: str = "python"
    extensions: Tuple[str, ...] = (".py",)
    ecosystem: str = "pypi"
    surface: str = "python"
    manifest_names: Tuple[str, ...] = ("requirements*.txt", "pip.conf")
    signal_kinds: FrozenSet[str] = frozenset({
        SignalKind.PYTHON_FIPS_MODE_UNENFORCED,
        SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
        SignalKind.DOCKERFILE_PYTHON_PYPI_WHEEL,
    })

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            return
        visitor = _PythonCryptoVisitor(rel, lines)
        visitor.visit(tree)
        ctx.assets.extend(visitor.assets)
        ctx.config_signals.extend(visitor.config_signals)

    def scan_manifest_file(
        self,
        ctx: ScanContext,
        fpath: Path,
        rel: str,
        fname: str,
    ) -> None:
        flc = fname.lower()
        text = ctx.read_text(fpath)
        if text is None:
            return

        if flc.startswith("requirements") and flc.endswith(".txt"):
            for idx, raw_line in enumerate(text.splitlines(), start=1):
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                matched = False
                for m_nb in re.finditer(r'--no-binary(?:\s*=\s*|\s+)([^\s]+)', line, re.IGNORECASE):
                    if _no_binary_covers_cryptography(m_nb.group(1)):
                        matched = True
                        break
                if not matched:
                    for m_env in re.finditer(
                        r'\bPIP_NO_BINARY\s*=\s*["\']?([^\s"\']+)["\']?',
                        line,
                        re.IGNORECASE,
                    ):
                        if _no_binary_covers_cryptography(m_env.group(1)):
                            matched = True
                            break
                if matched:
                    ctx.config_signals.append({
                        "kind": SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
                        "path": rel,
                        "line": idx,
                        "snippet": raw_line.strip(),
                        "evidence_tag": f"{rel}:no-binary-cryptography",
                    })
                    return
        elif flc == "pip.conf":
            in_no_binary_continuation = False
            for idx, raw_line in enumerate(text.splitlines(), start=1):
                line = re.split(r'[#;]', raw_line, maxsplit=1)[0].strip()
                if not line:
                    continue
                if line.startswith("[") and line.endswith("]"):
                    in_no_binary_continuation = False
                    continue
                is_indented = raw_line[0] in (" ", "\t")
                if in_no_binary_continuation and is_indented:
                    if _no_binary_covers_cryptography(line):
                        ctx.config_signals.append({
                            "kind": SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                            "evidence_tag": f"{rel}:pip-conf-no-binary",
                        })
                        return
                    continue
                in_no_binary_continuation = False
                m_ini = re.match(
                    r'^(?:no[-_]binary|pip_no_binary)\s*[:=]\s*(.*)$',
                    line,
                    re.IGNORECASE,
                )
                if m_ini:
                    val = m_ini.group(1).strip()
                    if _no_binary_covers_cryptography(val):
                        ctx.config_signals.append({
                            "kind": SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                            "evidence_tag": f"{rel}:pip-conf-no-binary",
                        })
                        return
                    in_no_binary_continuation = True

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        if file_kind != "dockerfile":
            return
        has_sys_openssl_py = False
        sys_py_line = 1
        has_pypi_wheel_py = False
        pypi_wheel_line = 1

        for idx, line in logical_lines:
            if (
                re.search(
                    r'\b(dnf|yum|microdnf|apt-get|apt|apk|zypper)\b.*\b(python3?-cryptography|py3-cryptography)\b',
                    line,
                    re.IGNORECASE,
                )
                or re.search(r'--no-binary(?:\s+|=)(?::all:|.*\bcryptography\b)', line, re.IGNORECASE)
                or re.search(
                    r'\bPIP_NO_BINARY\s*=\s*["\']?(?::all:|[^"\']*\bcryptography\b)',
                    line,
                    re.IGNORECASE,
                )
            ):
                has_sys_openssl_py = True
                sys_py_line = idx
            elif re.search(r'\bpip3?\s+install\b', line, re.IGNORECASE):
                has_pypi_wheel_py = True
                pypi_wheel_line = idx

        if has_sys_openssl_py:
            ctx.config_signals.append({
                "kind": SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
                "path": rel,
                "line": sys_py_line,
                "evidence_tag": f"{rel}:system-openssl-linked",
            })
        elif has_pypi_wheel_py:
            ctx.config_signals.append({
                "kind": SignalKind.DOCKERFILE_PYTHON_PYPI_WHEEL,
                "path": rel,
                "line": pypi_wheel_line,
                "evidence_tag": f"{rel}:pypi-wheel-install",
            })

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        kind = sig["kind"]
        path = sig["path"]
        line = sig.get("line", 1)
        snippet = _redact_snippet(sig.get("snippet", ""))
        tag = sig.get("evidence_tag", f"{path}:{line}")

        if kind == SignalKind.PYTHON_FIPS_MODE_UNENFORCED:
            api.add_finding(
                rule_id="fips-cfg:python-fips-mode-unenforced",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="MEDIUM",
                subject={"kind": "code_pattern", "name": "ssl.fips_mode"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "ast", "confidence": "HIGH"},
                title="Python ssl.FIPS_mode fallback defaults to disabled (0) without enforcement",
                message="Code probes ssl.FIPS_mode with a default fallback of 0 (disabled) and uses an OpenSSL 1.x attribute removed in OpenSSL 3 / modern Python.",
                remediation="Link Python against a CMVP-validated OpenSSL 3 FIPS provider (openssl.cnf [fips_sect] activate = 1) and fail closed when FIPS provider self-checks are absent.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13"],
                fips_ext={"approved_mode_evidence": [f"{path}:FIPS_mode_fallback_0"]},
            )
        elif kind in (
            SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
            SignalKind.DOCKERFILE_PYTHON_PYPI_WHEEL,
        ):
            api.record_mode_flag(kind, tag, path=path)
        else:
            raise ValueError(f"PythonProfile does not own signal kind: {kind!r}")
