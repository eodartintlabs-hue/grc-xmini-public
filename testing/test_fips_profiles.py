#!/usr/bin/env python3
"""
Unit Test Suite for FIPS 140-3 Language Profiles (Phase A Step A8).

Validates:
  1. Registry invariants (TestProfileRegistry):
     - PROFILES registry has exact expected order:
       ("python", "go", "java", "node", "native", "rust", "dotnet").
     - Extension mapping uniqueness: every extension across all 7 profiles maps
       via profile_for_file(f"sample{ext}") and profile_for_file(f"SAMPLE{ext.upper()}")
       to exactly one unique profile with zero duplicate/overlapping extensions.
     - Profile surfaces and ecosystems: surface is in {"python", "polyglot_source"}
       ("python" ONLY for Python, "polyglot_source" for all others), and ecosystems
       match expected values ("pypi", "go", "maven", "npm", "system", "cargo", "nuget").
     - Acyclic import invariant: importing fips_profiles in a fresh Python subprocess
       does NOT import fips_discovery into sys.modules.
     - Backward-compatible re-exports on fips_discovery:
       CryptoAssetRecord, _strip_c_style_comments, _redact_snippet, _SECURITY_VAR_RE,
       _NONSEC_HINT_RE, _PythonCryptoVisitor, FIPSAssessmentEngine, load_cmvp_catalog,
       check_cmvp_staleness, _next_available_evidence_dir.
     - Shared lexical helpers: _strip_c_style_comments, _redact_snippet, ScanContext.
  2. Dedicated per-profile test cases (TestPythonProfile, TestGoProfile, TestJavaProfile,
     TestNodeProfile, TestNativeProfile, TestRustProfile, TestDotNetProfile):
     - At least one should-match and one should-not-match test per detector family
       supported by each profile:
       * Hashes (weak vs approved / commented / non-sec)
       * Ciphers and modes (ECB/DES/3DES/RC4 vs GCM / commented)
       * Key sizes and curves (weak vs approved / commented)
       * TLS protocols & cert verification (disabled vs enabled / modern TLS)
       * PRNG misuse (security variable vs non-security variable / CSPRNG)
       * Approved-mode signals & error resilience (enabled vs disabled / syntax error skip)

Zero External Dependencies: 100% Python 3.9+ Standard Library.
"""

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TESTING_DIR = REPO_ROOT / "testing"
for _p in (str(SCRIPTS_DIR), str(TESTING_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import crypto_lib_scan  # noqa: E402
import fips_discovery  # noqa: E402
import fips_profiles  # noqa: E402
import grc_common  # noqa: E402
import grc_reporter  # noqa: E402
from fips_profiles import (  # noqa: E402
    CONFLICTING_MODE_FLAGS,
    CORE_SIGNAL_KINDS,
    DEFAULT_PROFILES_DIR,
    MAX_TEXT_READ_BYTES,
    PROFILES,
    CompiledPatternRule,
    CryptoAssetRecord,
    DotNetProfile,
    EvaluationAPI,
    GoProfile,
    JavaProfile,
    LanguageProfile,
    LoadedProfilePack,
    NativeProfile,
    NodeProfile,
    ProfilePackError,
    PythonProfile,
    RustProfile,
    SIGNAL_OWNER,
    ScanContext,
    SignalKind,
    _NONSEC_HINT_RE,
    _PythonCryptoVisitor,
    _SECRET_ASSIGN_REDACT_RE,
    _SECURITY_VAR_RE,
    _redact_snippet,
    _strip_c_style_comments,
    dispatch_deploy_file,
    dispatch_manifest_file,
    get_loaded_profile_packs,
    get_profile_pack,
    load_profile_pack,
    load_profile_packs,
    profile_for_file,
    profile_for_signal,
    reset_profile_packs_cache,
    run_asset_patterns,
    set_profile_packs,
)


class BaseProfileTestCase(unittest.TestCase):
    """Shared helper methods for scanning snippets across language profiles."""

    def scan_content(
        self,
        profile: LanguageProfile,
        rel_path: str,
        content: str,
    ) -> Tuple[List[CryptoAssetRecord], List[Dict[str, Any]]]:
        """Scans in-memory content through profile.scan_file with an ephemeral ScanContext."""
        ctx = ScanContext(
            workspace_root=Path("/virtual/workspace"),
            read_text_fn=lambda _p: content,
        )
        profile.scan_file(ctx, Path(rel_path), rel_path)
        return ctx.assets, ctx.config_signals

    def scan_file_on_disk(
        self,
        profile: LanguageProfile,
        rel_path: str,
        content: str,
    ) -> Tuple[List[CryptoAssetRecord], List[Dict[str, Any]]]:
        """Scans real on-disk file through profile.scan_file testing stat and read_text."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws_root = Path(tmp_dir)
            target = ws_root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

            ctx = ScanContext(workspace_root=ws_root)
            profile.scan_file(ctx, target, rel_path)
            return ctx.assets, ctx.config_signals


# ==============================================================================
# 1. REGISTRY & INTERFACE INVARIANTS
# ==============================================================================

class TestProfileRegistry(unittest.TestCase):
    """Validates PROFILES registry ordering, extension mapping, surfaces, acyclic import, and re-exports."""

    def test_profiles_exact_order_and_count(self) -> None:
        """Asserts PROFILES has exact expected order: python, go, java, node, native, rust, dotnet."""
        expected = ("python", "go", "java", "node", "native", "rust", "dotnet")
        actual = tuple(p.name for p in PROFILES)
        self.assertEqual(actual, expected)
        self.assertEqual(len(PROFILES), 7)
        # Verify instance types
        self.assertIsInstance(PROFILES[0], PythonProfile)
        self.assertIsInstance(PROFILES[1], GoProfile)
        self.assertIsInstance(PROFILES[2], JavaProfile)
        self.assertIsInstance(PROFILES[3], NodeProfile)
        self.assertIsInstance(PROFILES[4], NativeProfile)
        self.assertIsInstance(PROFILES[5], RustProfile)
        self.assertIsInstance(PROFILES[6], DotNetProfile)

    def test_extensions_disjoint_and_mapping(self) -> None:
        """Asserts every extension maps uniquely to exactly one profile, case-insensitively, with 0 overlaps."""
        seen_extensions: Dict[str, str] = {}
        for profile in PROFILES:
            self.assertTrue(len(profile.extensions) > 0, f"Profile {profile.name} has no extensions")
            for ext in profile.extensions:
                # Must start with a period
                self.assertTrue(ext.startswith("."), f"Extension {ext} must start with '.'")
                # Zero duplicate / overlapping extensions across profiles
                self.assertNotIn(
                    ext,
                    seen_extensions,
                    f"Duplicate extension '{ext}' claimed by both '{seen_extensions.get(ext)}' and '{profile.name}'",
                )
                seen_extensions[ext] = profile.name

                # Lowercase lookup
                sample_lower = f"src/sub/sample{ext}"
                matched_lower = profile_for_file(sample_lower)
                self.assertIsNotNone(matched_lower, f"Failed lookup for {sample_lower}")
                self.assertIs(matched_lower, profile)

                # Uppercase lookup
                sample_upper = f"SRC/SUB/SAMPLE{ext.upper()}"
                matched_upper = profile_for_file(sample_upper)
                self.assertIsNotNone(matched_upper, f"Failed lookup for uppercase {sample_upper}")
                self.assertIs(matched_upper, profile)

        # Total expected extensions: 1 + 1 + 2 + 5 + 6 + 1 + 1 = 17
        self.assertEqual(len(seen_extensions), 17)

        # Unmatched files return None
        self.assertIsNone(profile_for_file("sample.unknown"))
        self.assertIsNone(profile_for_file("sample"))
        self.assertIsNone(profile_for_file("sample.py.bak"))
        self.assertIsNone(profile_for_file("sample.go.tmp"))

    def test_surfaces_and_ecosystems(self) -> None:
        """Asserts surface is 'python' ONLY for Python, 'polyglot_source' for all others, and ecosystems match."""
        expected_ecosystems = {
            "python": "pypi",
            "go": "go",
            "java": "maven",
            "node": "npm",
            "native": "system",
            "rust": "cargo",
            "dotnet": "nuget",
        }
        for profile in PROFILES:
            # Surface invariant
            self.assertIn(profile.surface, {"python", "polyglot_source"})
            if profile.name == "python":
                self.assertEqual(profile.surface, "python")
            else:
                self.assertEqual(profile.surface, "polyglot_source")

            # Ecosystem invariant
            self.assertEqual(
                profile.ecosystem,
                expected_ecosystems[profile.name],
                f"Mismatch in ecosystem for {profile.name}",
            )

    def test_acyclic_import(self) -> None:
        """Asserts importing fips_profiles in a clean Python subprocess does NOT import fips_discovery."""
        cmd = [
            sys.executable,
            "-c",
            "import sys; "
            "from pathlib import Path; "
            f"sys.path.insert(0, '{SCRIPTS_DIR}'); "
            "import fips_profiles; "
            "assert 'fips_discovery' not in sys.modules, "
            "f'fips_discovery leaked into sys.modules: {list(sys.modules.keys())}'; "
            "print('ACYCLIC_IMPORT_OK')",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(
            res.returncode,
            0,
            f"Acyclic import assertion failed. Stderr:\n{res.stderr}\nStdout:\n{res.stdout}",
        )
        self.assertIn("ACYCLIC_IMPORT_OK", res.stdout)

    def test_backward_compatible_reexports(self) -> None:
        """Asserts all 10 backward-compatible re-exports exist on fips_discovery and are non-None."""
        required_symbols = [
            "CryptoAssetRecord",
            "_strip_c_style_comments",
            "_redact_snippet",
            "_SECURITY_VAR_RE",
            "_NONSEC_HINT_RE",
            "_PythonCryptoVisitor",
            "FIPSAssessmentEngine",
            "load_cmvp_catalog",
            "check_cmvp_staleness",
            "_next_available_evidence_dir",
        ]
        for sym in required_symbols:
            self.assertTrue(
                hasattr(fips_discovery, sym),
                f"fips_discovery missing required re-export: {sym}",
            )
            val = getattr(fips_discovery, sym)
            self.assertIsNotNone(val, f"fips_discovery.{sym} is None")

        # Identity checks with fips_profiles
        self.assertIs(fips_discovery.CryptoAssetRecord, CryptoAssetRecord)
        self.assertIs(fips_discovery._strip_c_style_comments, _strip_c_style_comments)
        self.assertIs(fips_discovery._redact_snippet, _redact_snippet)
        self.assertIs(fips_discovery._SECURITY_VAR_RE, _SECURITY_VAR_RE)
        self.assertIs(fips_discovery._NONSEC_HINT_RE, _NONSEC_HINT_RE)
        self.assertIs(fips_discovery._PythonCryptoVisitor, _PythonCryptoVisitor)

    def test_c_style_comment_stripper(self) -> None:
        """Asserts _strip_c_style_comments removes single-line & block comments while preserving lines & strings."""
        source = (
            '// Line 1 single-line comment\n'
            'val a = "hello // not a comment";\n'
            '/* Line 3\n'
            '   Line 4\n'
            '   Line 5 */\n'
            'val b = "/* not a comment */";\n'
            'val c = 42; // trailing comment\n'
        )
        lines = _strip_c_style_comments(source)
        self.assertEqual(len(lines), 7)
        self.assertEqual(lines[0].strip(), "")
        self.assertIn('"hello // not a comment"', lines[1])
        self.assertEqual(lines[2].strip(), "")
        self.assertEqual(lines[3].strip(), "")
        self.assertEqual(lines[4].strip(), "")
        self.assertIn('"/* not a comment */"', lines[5])
        self.assertIn("val c = 42;", lines[6])
        self.assertNotIn("trailing comment", lines[6])

    def test_redact_snippet(self) -> None:
        """Asserts _redact_snippet redacts hardcoded secrets while preserving cryptographic code."""
        secret_line = 'apiKey = "abcdef1234567890"'
        redacted = _redact_snippet(secret_line)
        self.assertIn('<REDACTED>', redacted)
        self.assertNotIn('abcdef1234567890', redacted)

        safe_line = 'cipher = AES.new(key, AES.MODE_GCM)'
        self.assertEqual(_redact_snippet(safe_line), safe_line)

    def test_scan_context_read_text_and_max_bytes(self) -> None:
        """Asserts ScanContext read_text respects MAX_TEXT_READ_BYTES cap and returns None on missing files."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws_root = Path(tmp_dir)
            ctx = ScanContext(workspace_root=ws_root, max_bytes=100)

            # File under cap
            small_file = ws_root / "small.txt"
            small_file.write_text("Hello World", encoding="utf-8")
            self.assertEqual(ctx.read_text(small_file), "Hello World")

            # File exceeding cap
            big_file = ws_root / "big.txt"
            big_file.write_text("A" * 200, encoding="utf-8")
            self.assertIsNone(ctx.read_text(big_file))

            # Missing file
            missing_file = ws_root / "missing.txt"
            self.assertIsNone(ctx.read_text(missing_file))

    def test_language_profile_base_interface_stubs(self) -> None:
        """Asserts LanguageProfile base methods provide expected default behaviors."""
        base = LanguageProfile()
        self.assertEqual(base.name, "")
        self.assertEqual(base.extensions, ())
        self.assertEqual(base.surface, "polyglot_source")

        ctx = ScanContext(workspace_root=Path("/virtual"))
        with self.assertRaises(NotImplementedError):
            base.scan_file(ctx, Path("dummy.txt"), "dummy.txt")

        # Stubs return None without raising
        self.assertIsNone(base.scan_deploy_file(ctx, "dockerfile", "Dockerfile", []))
        self.assertIsNone(base.scan_manifest_file(ctx, Path("pom.xml"), "pom.xml", "pom.xml"))

        # evaluate_signal raises NotImplementedError
        api = EvaluationAPI()
        with self.assertRaises(NotImplementedError):
            base.evaluate_signal(api, {"kind": "test"})


# ==============================================================================
# 2. PYTHON PROFILE TESTS
# ==============================================================================

class TestPythonProfile(BaseProfileTestCase):
    """Validates PythonProfile AST-based cryptographic analysis across all detector families."""

    def setUp(self) -> None:
        self.profile = PythonProfile()

    def test_hashes_should_match(self) -> None:
        """Should-match: hashlib.md5, hashlib.sha1, hashlib.new('md5'), and PyCrypto MD5."""
        code = (
            "import hashlib\n"
            "from Crypto.Hash import MD5\n"
            "h1 = hashlib.md5(b'data')\n"
            "h2 = hashlib.sha1(b'data')\n"
            "h3 = hashlib.new('md5')\n"
            "h4 = MD5.new()\n"
        )
        assets, _ = self.scan_content(self.profile, "crypto_hash.py", code)
        names = [a.name for a in assets]
        self.assertIn("md5", names)
        self.assertIn("sha1", names)
        self.assertTrue(all(a.language == "python" for a in assets))
        self.assertTrue(all(a.detection_method == "ast" for a in assets))

    def test_hashes_should_not_match(self) -> None:
        """Should-not-match: usedforsecurity=False, non-security hint variable, approved SHA-256, and plain text."""
        code = (
            "import hashlib\n"
            "# 1. usedforsecurity=False explicitly indicates non-cryptographic usage\n"
            "h_nonsec = hashlib.md5(b'cache', usedforsecurity=False)\n"
            "# 2. etag / cache_key hint context indicates non-security\n"
            "etag = hashlib.md5(b'resource_payload').hexdigest()\n"
            "# 3. SHA-256 is an approved hash\n"
            "h_approved = hashlib.sha256(b'secure')\n"
            "# 4. Plain string mentioning md5 without hashlib invocation\n"
            "log_msg = 'md5 checksum verified'\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_hash.py", code)
        # Verify h_nonsec and etag are tagged purpose="non_security"
        nonsec_assets = [a for a in assets if a.purpose == "non_security"]
        self.assertEqual(len(nonsec_assets), 2)
        # Approved sha256 should have purpose="unknown" or "hashing"
        sha256_assets = [a for a in assets if a.name == "sha256"]
        self.assertEqual(len(sha256_assets), 1)

    def test_ciphers_modes_should_match(self) -> None:
        """Should-match: AES in ECB mode, TripleDES, and ARC4."""
        code = (
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "c_ecb = Cipher(algorithms.AES(key), modes.ECB())\n"
            "c_3des = Cipher(algorithms.TripleDES(key), modes.CBC(iv))\n"
            "c_rc4 = Cipher(algorithms.ARC4(key), None)\n"
        )
        assets, _ = self.scan_content(self.profile, "weak_ciphers.py", code)
        ecb_assets = [a for a in assets if a.mode == "ECB"]
        self.assertTrue(len(ecb_assets) >= 1)
        names = [a.name for a in assets]
        self.assertIn("3des", names)
        self.assertIn("rc4", names)

    def test_ciphers_modes_should_not_match(self) -> None:
        """Should-not-match: AES in GCM mode (approved), commented-out ECB."""
        code = (
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "c_gcm = Cipher(algorithms.AES(key), modes.GCM(iv))\n"
            "# c_ecb = Cipher(algorithms.AES(key), modes.ECB())\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_cipher.py", code)
        self.assertFalse(any(a.mode == "ECB" for a in assets))
        gcm_assets = [a for a in assets if a.name == "aes" and a.mode == "GCM"]
        self.assertEqual(len(gcm_assets), 1)

    def test_key_sizes_curves_should_match(self) -> None:
        """Should-match: RSA with 1024-bit key (weak) and SECP256K1 curve."""
        code = (
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
            "priv_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
            "priv_ec = ec.generate_private_key(ec.SECP256K1())\n"
        )
        assets, _ = self.scan_content(self.profile, "weak_keys.py", code)
        rsa_1024 = [a for a in assets if a.name == "rsa" and a.key_bits == 1024]
        self.assertEqual(len(rsa_1024), 1)
        ec_k1 = [a for a in assets if a.name == "ecdsa" and a.curve == "secp256k1"]
        self.assertEqual(len(ec_k1), 1)

    def test_key_sizes_curves_should_not_match(self) -> None:
        """Should-not-match: RSA with 2048-bit key and SECP256R1 (P-256) curve."""
        code = (
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
            "priv_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "priv_ec = ec.generate_private_key(ec.SECP256R1())\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_keys.py", code)
        self.assertFalse(any(a.name == "rsa" and a.key_bits == 1024 for a in assets))
        self.assertTrue(any(a.name == "rsa" and a.key_bits == 2048 for a in assets))
        self.assertTrue(any(a.name == "ecdsa" and a.curve == "secp256r1" for a in assets))

    def test_tls_protocols_cert_verification_should_match(self) -> None:
        """Should-match: requests verify=False, SSLContext verify_mode=CERT_NONE, PROTOCOL_TLSv1."""
        code = (
            "import ssl\n"
            "import requests\n"
            "resp = requests.get('https://insecure.internal', verify=False)\n"
            "ctx = ssl.create_default_context()\n"
            "ctx.verify_mode = ssl.CERT_NONE\n"
            "ctx.check_hostname = False\n"
            "ctx_old = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
        )
        assets, _ = self.scan_content(self.profile, "weak_tls.py", code)
        cert_disabled = [a for a in assets if a.name == "tls-cert-verification-disabled"]
        self.assertTrue(len(cert_disabled) >= 2)
        hostname_disabled = [a for a in assets if a.name == "tls-hostname-verification-disabled"]
        self.assertEqual(len(hostname_disabled), 1)
        tls10 = [a for a in assets if a.name == "tls1.0"]
        self.assertEqual(len(tls10), 1)

    def test_tls_protocols_cert_verification_should_not_match(self) -> None:
        """Should-not-match: requests verify=True, create_default_context (TLS 1.2 default)."""
        code = (
            "import ssl\n"
            "import requests\n"
            "resp = requests.get('https://secure.example.com', verify=True)\n"
            "ctx = ssl.create_default_context()\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_tls.py", code)
        self.assertFalse(any(a.name == "tls-cert-verification-disabled" for a in assets))
        self.assertTrue(any(a.name == "tls1.2" for a in assets))

    def test_prng_misuse_should_match(self) -> None:
        """Should-match: random.randint assigned to security variable token/api_key."""
        code = (
            "import random\n"
            "auth_token = random.randint(100000, 999999)\n"
            "api_key = random.choice('abcdef0123456789')\n"
        )
        assets, _ = self.scan_content(self.profile, "weak_prng.py", code)
        prng_assets = [a for a in assets if a.name == "unapproved-prng"]
        self.assertEqual(len(prng_assets), 2)

    def test_prng_misuse_should_not_match(self) -> None:
        """Should-not-match: random used for non-security variable; secrets and os.urandom used for security."""
        code = (
            "import random\n"
            "import secrets\n"
            "import os\n"
            "retry_delay_seconds = random.randint(1, 10)\n"
            "auth_token = secrets.token_hex(32)\n"
            "session_key = os.urandom(32)\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_prng.py", code)
        self.assertFalse(any(a.name == "unapproved-prng" for a in assets))
        drbg_assets = [a for a in assets if a.name == "drbg"]
        self.assertEqual(len(drbg_assets), 2)

    def test_approved_mode_signals_and_syntax_resilience(self) -> None:
        """Should-match: getattr(ssl, 'FIPS_mode', ...) emits PYTHON_FIPS_MODE_UNENFORCED. SyntaxError skips cleanly."""
        fips_probe = "import ssl\nfips_status = getattr(ssl, 'FIPS_mode', lambda: 0)()\n"
        assets, signals = self.scan_content(self.profile, "fips_probe.py", fips_probe)
        self.assertEqual(len(signals), 1)
        self.assertEqual(signals[0]["kind"], SignalKind.PYTHON_FIPS_MODE_UNENFORCED)

        # Syntax error in broken .py must be gracefully skipped with 0 assets and 0 signals
        broken_code = "def syntax_error_func(:\n    pass\n"
        b_assets, b_signals = self.scan_content(self.profile, "broken.py", broken_code)
        self.assertEqual(len(b_assets), 0)
        self.assertEqual(len(b_signals), 0)


# ==============================================================================
# 3. GO PROFILE TESTS
# ==============================================================================

class TestGoProfile(BaseProfileTestCase):
    """Validates GoProfile lexical scanner across all detector families."""

    def setUp(self) -> None:
        self.profile = GoProfile()

    def test_hashes_should_match(self) -> None:
        """Should-match: md5.New(), md5.Sum(), crypto/md5 import, sha1.New(), hmac.New with sha1."""
        code = (
            'package main\n'
            'import (\n'
            '\t"crypto/md5"\n'
            '\t"crypto/sha1"\n'
            '\t"crypto/hmac"\n'
            ')\n'
            'func test() {\n'
            '\th1 := md5.New()\n'
            '\th2 := sha1.New()\n'
            '\th3 := hmac.New(sha1.New, key)\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "main.go", code)
        names = [a.name for a in assets]
        self.assertIn("md5", names)
        self.assertIn("sha1", names)
        self.assertIn("hmac-sha1", names)

    def test_hashes_should_not_match(self) -> None:
        """Should-not-match: sha256.New(), commented-out md5, plain variable names."""
        code = (
            'package main\n'
            'import "crypto/sha256"\n'
            'func test() {\n'
            '\t// h := md5.New()\n'
            '\t/* h2 := sha1.New() */\n'
            '\th3 := sha256.New()\n'
            '\tnot_crypto_str := "not_md5_hash"\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "safe.go", code)
        names = [a.name for a in assets]
        self.assertNotIn("md5", names)
        self.assertNotIn("sha1", names)
        self.assertIn("sha256", names)

    def test_ciphers_modes_should_match(self) -> None:
        """Should-match: des.NewTripleDESCipher, des.NewCipher, rc4.NewCipher, cipher.NewGCM."""
        code = (
            'package main\n'
            'func test() {\n'
            '\tc1, _ := des.NewTripleDESCipher(key)\n'
            '\tc2, _ := des.NewCipher(key)\n'
            '\tc3, _ := rc4.NewCipher(key)\n'
            '\tgcm, _ := cipher.NewGCM(c)\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "ciphers.go", code)
        names = [a.name for a in assets]
        self.assertIn("3des", names)
        self.assertIn("des", names)
        self.assertIn("rc4", names)
        gcm = [a for a in assets if a.name == "aes" and a.mode == "GCM"]
        self.assertEqual(len(gcm), 1)

    def test_ciphers_modes_should_not_match(self) -> None:
        """Should-not-match: commented-out DES / 3DES / RC4."""
        code = (
            'package main\n'
            'func test() {\n'
            '\t// c1, _ := des.NewTripleDESCipher(key)\n'
            '\t/* c2, _ := des.NewCipher(key) */\n'
            '\t// c3, _ := rc4.NewCipher(key)\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "safe_ciphers.go", code)
        self.assertEqual(len(assets), 0)

    def test_key_sizes_curves_should_match(self) -> None:
        """Should-match: rsa.GenerateKey with 1024 bits and elliptic.P224()."""
        code = (
            'package main\n'
            'func test() {\n'
            '\tk, _ := rsa.GenerateKey(rand.Reader, 1024)\n'
            '\tc := elliptic.P224()\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "keys.go", code)
        rsa_1024 = [a for a in assets if a.name == "rsa" and a.key_bits == 1024]
        self.assertEqual(len(rsa_1024), 1)
        ec_p224 = [a for a in assets if a.name == "ecdsa" and a.curve == "p-224"]
        self.assertEqual(len(ec_p224), 1)

    def test_key_sizes_curves_should_not_match(self) -> None:
        """Should-not-match: rsa.GenerateKey with 2048 bits and elliptic.P256()."""
        code = (
            'package main\n'
            'func test() {\n'
            '\tk, _ := rsa.GenerateKey(rand.Reader, 2048)\n'
            '\tc := elliptic.P256()\n'
            '\t// k2, _ := rsa.GenerateKey(rand.Reader, 1024)\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "safe_keys.go", code)
        self.assertFalse(any(a.name == "rsa" and a.key_bits == 1024 for a in assets))
        self.assertTrue(any(a.name == "rsa" and a.key_bits == 2048 for a in assets))
        self.assertTrue(any(a.name == "ecdsa" and a.curve == "p-256" for a in assets))

    def test_tls_protocols_cert_verification_should_match(self) -> None:
        """Should-match: InsecureSkipVerify: true, tls.VersionTLS10, tls.VersionTLS11."""
        code = (
            'package main\n'
            'func test() {\n'
            '\tcfg1 := &tls.Config{InsecureSkipVerify: true}\n'
            '\tcfg2 := &tls.Config{MinVersion: tls.VersionTLS10}\n'
            '\tcfg3 := &tls.Config{MinVersion: tls.VersionTLS11}\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "weak_tls.go", code)
        cert_disabled = [a for a in assets if a.name == "tls-cert-verification-disabled"]
        self.assertEqual(len(cert_disabled), 1)
        names = [a.name for a in assets]
        self.assertIn("tls1.0", names)
        self.assertIn("tls1.1", names)

    def test_tls_protocols_cert_verification_should_not_match(self) -> None:
        """Should-not-match: InsecureSkipVerify: false, tls.VersionTLS12, tls.VersionTLS13."""
        code = (
            'package main\n'
            'func test() {\n'
            '\tcfg1 := &tls.Config{InsecureSkipVerify: false}\n'
            '\tcfg2 := &tls.Config{MinVersion: tls.VersionTLS12}\n'
            '\tcfg3 := &tls.Config{MinVersion: tls.VersionTLS13}\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "safe_tls.go", code)
        self.assertFalse(any(a.name == "tls-cert-verification-disabled" for a in assets))
        names = [a.name for a in assets]
        self.assertIn("tls1.2", names)
        self.assertIn("tls1.3", names)

    def test_prng_misuse_should_match(self) -> None:
        """Should-match: math/rand used with security variable (token/secret) in file without crypto/rand."""
        code = (
            'package main\n'
            'import "math/rand"\n'
            'func test() {\n'
            '\ttoken := rand.Intn(1000)\n'
            '\tsecretKey := rand.Uint64()\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "weak_rand.go", code)
        prng_assets = [a for a in assets if a.name == "unapproved-prng"]
        self.assertEqual(len(prng_assets), 2)

    def test_prng_misuse_should_not_match(self) -> None:
        """Should-not-match: math/rand used for non-security variable, or file importing crypto/rand."""
        code1 = (
            'package main\n'
            'import "math/rand"\n'
            'func test() {\n'
            '\tretryOffset := rand.Intn(100)\n'
            '}\n'
        )
        assets1, _ = self.scan_content(self.profile, "safe_rand1.go", code1)
        self.assertEqual(len(assets1), 0)

        # File importing crypto/rand guards math/rand false positives
        code2 = (
            'package main\n'
            'import (\n'
            '\t"crypto/rand"\n'
            '\tmathrand "math/rand"\n'
            ')\n'
            'func test() {\n'
            '\ttoken := mathrand.Intn(1000)\n'
            '}\n'
        )
        assets2, _ = self.scan_content(self.profile, "safe_rand2.go", code2)
        self.assertFalse(any(a.name == "unapproved-prng" for a in assets2))

    def test_approved_mode_signals(self) -> None:
        """Should-match: //go:debug fips140=only/on (enabled) vs fips140=off (disabled). Non-go:debug ignored."""
        code_enabled = (
            '//go:debug fips140=only\n'
            'package main\n'
        )
        _, signals_on = self.scan_content(self.profile, "fips_on.go", code_enabled)
        self.assertEqual(len(signals_on), 1)
        self.assertEqual(signals_on[0]["kind"], SignalKind.GO_FIPS_ENABLED)
        self.assertTrue(signals_on[0]["detail"].startswith("fips140="))

        code_disabled = (
            '//go:debug fips140=off\n'
            'package main\n'
        )
        _, signals_off = self.scan_content(self.profile, "fips_off.go", code_disabled)
        self.assertEqual(len(signals_off), 1)
        self.assertEqual(signals_off[0]["kind"], SignalKind.GO_FIPS_DISABLED)

        code_plain = '// regular comment\npackage main\n'
        _, signals_plain = self.scan_content(self.profile, "plain.go", code_plain)
        self.assertEqual(len(signals_plain), 0)


# ==============================================================================
# 4. JAVA PROFILE TESTS
# ==============================================================================

class TestJavaProfile(BaseProfileTestCase):
    """Validates JavaProfile lexical scanner across all detector families for Java and Kotlin."""

    def setUp(self) -> None:
        self.profile = JavaProfile()

    def test_hashes_should_match(self) -> None:
        """Should-match: MessageDigest MD5, DigestUtils md5Hex/sha1Hex, MessageDigest SHA3-256."""
        code = (
            'public class CryptoTest {\n'
            '    public void test() throws Exception {\n'
            '        MessageDigest md1 = MessageDigest.getInstance("MD5");\n'
            '        String md5 = DigestUtils.md5Hex("data");\n'
            '        String sha1 = DigestUtils.sha1Hex("data");\n'
            '        MessageDigest md2 = MessageDigest.getInstance("SHA3-256");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "CryptoTest.java", code)
        names = [a.name for a in assets]
        self.assertIn("md5", names)
        self.assertIn("sha1", names)
        self.assertIn("sha3-256", names)

    def test_hashes_should_not_match(self) -> None:
        """Should-not-match: MessageDigest SHA-256, commented-out MD5."""
        code = (
            'public class SafeTest {\n'
            '    public void test() throws Exception {\n'
            '        // MessageDigest md1 = MessageDigest.getInstance("MD5");\n'
            '        /* String md5 = DigestUtils.md5Hex("data"); */\n'
            '        MessageDigest md2 = MessageDigest.getInstance("SHA-256");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "SafeTest.java", code)
        names = [a.name for a in assets]
        self.assertNotIn("md5", names)
        self.assertIn("sha256", names)

    def test_ciphers_modes_should_match(self) -> None:
        """Should-match: AES/ECB, DES/CBC, DESede (3DES), ARCFOUR (RC4), and default ECB for 'AES'."""
        code = (
            'public class Ciphers {\n'
            '    public void test() throws Exception {\n'
            '        Cipher c1 = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
            '        Cipher c2 = Cipher.getInstance("DES/CBC/PKCS5Padding");\n'
            '        Cipher c3 = Cipher.getInstance("DESede/CBC/PKCS5Padding");\n'
            '        Cipher c4 = Cipher.getInstance("ARCFOUR");\n'
            '        Cipher c5 = Cipher.getInstance("AES");\n'
            '        Mac m = Mac.getInstance("HmacSHA1");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "Ciphers.java", code)
        ecb_assets = [a for a in assets if a.mode == "ECB"]
        self.assertTrue(len(ecb_assets) >= 2)
        names = [a.name for a in assets]
        self.assertIn("des", names)
        self.assertIn("3des", names)
        self.assertIn("rc4", names)
        self.assertIn("hmac-sha1", names)

    def test_ciphers_modes_should_not_match(self) -> None:
        """Should-not-match: AES/GCM/NoPadding, commented-out AES/ECB."""
        code = (
            'public class SafeCipher {\n'
            '    public void test() throws Exception {\n'
            '        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n'
            '        // Cipher c_ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "SafeCipher.java", code)
        self.assertFalse(any(a.mode == "ECB" for a in assets))
        gcm_assets = [a for a in assets if a.name == "aes" and a.mode == "GCM"]
        self.assertEqual(len(gcm_assets), 1)

    def test_key_sizes_curves_should_match(self) -> None:
        """Should-match: KeyPairGenerator initialize(1024) and ECGenParameterSpec('secp256k1')."""
        code = (
            'public class Keys {\n'
            '    public void test() throws Exception {\n'
            '        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
            '        kpg.initialize(1024);\n'
            '        ECGenParameterSpec ec = new ECGenParameterSpec("secp256k1");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "Keys.java", code)
        rsa_1024 = [a for a in assets if a.name == "rsa" and a.key_bits == 1024]
        self.assertEqual(len(rsa_1024), 1)
        ec_k1 = [a for a in assets if a.name == "ecdsa" and a.curve == "secp256k1"]
        self.assertEqual(len(ec_k1), 1)

    def test_key_sizes_curves_should_not_match(self) -> None:
        """Should-not-match: KeyPairGenerator initialize(2048), ECGenParameterSpec('secp256r1'), non-RSA initialize."""
        code = (
            'public class SafeKeys {\n'
            '    public void test() throws Exception {\n'
            '        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
            '        kpg.initialize(2048);\n'
            '        ECGenParameterSpec ec = new ECGenParameterSpec("secp256r1");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "SafeKeys.java", code)
        self.assertFalse(any(a.name == "rsa" and a.key_bits == 1024 for a in assets))
        self.assertTrue(any(a.name == "rsa" and a.key_bits == 2048 for a in assets))
        self.assertTrue(any(a.name == "ecdsa" and a.curve == "secp256r1" for a in assets))

    def test_tls_protocols_cert_verification_should_match(self) -> None:
        """Should-match: SSLContext getInstance TLSv1, TLSv1.1, SSLv3."""
        code = (
            'public class TlsTest {\n'
            '    public void test() throws Exception {\n'
            '        SSLContext sc1 = SSLContext.getInstance("TLSv1");\n'
            '        SSLContext sc2 = SSLContext.getInstance("TLSv1.1");\n'
            '        SSLContext sc3 = SSLContext.getInstance("SSLv3");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "TlsTest.java", code)
        names = [a.name for a in assets]
        self.assertIn("tls1.0", names)
        self.assertIn("tls1.1", names)
        self.assertIn("sslv3", names)

    def test_tls_protocols_cert_verification_should_not_match(self) -> None:
        """Should-not-match: SSLContext getInstance TLSv1.2, TLSv1.3, commented-out TLSv1."""
        code = (
            'public class SafeTls {\n'
            '    public void test() throws Exception {\n'
            '        // SSLContext sc = SSLContext.getInstance("TLSv1");\n'
            '        SSLContext sc2 = SSLContext.getInstance("TLSv1.2");\n'
            '        SSLContext sc3 = SSLContext.getInstance("TLSv1.3");\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "SafeTls.java", code)
        names = [a.name for a in assets]
        self.assertNotIn("tls1.0", names)
        self.assertIn("tls1.2", names)
        self.assertIn("tls1.3", names)

    def test_prng_misuse_should_match(self) -> None:
        """Should-match: java.util.Random initialized with security variable (token/password)."""
        code = (
            'public class RandTest {\n'
            '    public void test() {\n'
            '        Random sessionToken = new Random();\n'
            '        Random passwordRand = new Random();\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "RandTest.java", code)
        prng_assets = [a for a in assets if a.name == "unapproved-prng"]
        self.assertEqual(len(prng_assets), 2)

    def test_prng_misuse_should_not_match(self) -> None:
        """Should-not-match: Random used with non-security variable, SecureRandom used for security."""
        code = (
            'public class SafeRand {\n'
            '    public void test() {\n'
            '        Random chartColor = new Random();\n'
            '        SecureRandom tokenGen = new SecureRandom();\n'
            '    }\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "SafeRand.java", code)
        self.assertEqual(len(assets), 0)

    def test_approved_mode_signals(self) -> None:
        """Should-match: BouncyCastleFipsProvider emits JAVA_FIPS_ENABLED; approved-only emits JAVA_APPROVED_ONLY_ENABLED."""
        code = (
            'public class FipsSetup {\n'
            '    public void setup() {\n'
            '        Security.addProvider(new BouncyCastleFipsProvider());\n'
            '        CryptoServicesRegistrar.setApprovedOnlyMode(true);\n'
            '        System.setProperty("org.bouncycastle.fips.approved_only", "true");\n'
            '    }\n'
            '}\n'
        )
        _, signals = self.scan_content(self.profile, "FipsSetup.java", code)
        self.assertEqual(
            [s["kind"] for s in signals],
            [
                SignalKind.JAVA_FIPS_ENABLED,
                SignalKind.JAVA_APPROVED_ONLY_ENABLED,
                SignalKind.JAVA_APPROVED_ONLY_ENABLED,
            ],
        )

        # Commented-out or false approved-only signals should not fire
        code_negative = (
            '// CryptoServicesRegistrar.setApprovedOnlyMode(true);\n'
            'CryptoServicesRegistrar.setApprovedOnlyMode(false);\n'
            'System.setProperty("org.bouncycastle.fips.approved_only", "false");\n'
        )
        _, signals_negative = self.scan_content(self.profile, "Negative.java", code_negative)
        self.assertEqual(len(signals_negative), 0)


# ==============================================================================
# 5. NODE / JS / TS PROFILE TESTS
# ==============================================================================

class TestNodeProfile(BaseProfileTestCase):
    """Validates NodeProfile lexical scanner across JavaScript and TypeScript detector families."""

    def setUp(self) -> None:
        self.profile = NodeProfile()

    def test_hashes_should_match(self) -> None:
        """Should-match: crypto.createHash('md5'/'sha1'), CryptoJS.MD5, crypto.createHmac('sha1')."""
        code = (
            "const crypto = require('crypto');\n"
            "const h1 = crypto.createHash('md5');\n"
            "const h2 = crypto.createHash('sha1');\n"
            "const h3 = CryptoJS.MD5(data);\n"
            "const h4 = crypto.createHmac('sha1', secret);\n"
        )
        assets, _ = self.scan_content(self.profile, "app.js", code)
        names = [a.name for a in assets]
        self.assertIn("md5", names)
        self.assertIn("sha1", names)
        self.assertIn("hmac-sha1", names)

    def test_hashes_should_not_match(self) -> None:
        """Should-not-match: crypto.createHash('sha256'), CryptoJS.SHA256, commented-out md5."""
        code = (
            "const crypto = require('crypto');\n"
            "// const h1 = crypto.createHash('md5');\n"
            "/* const h2 = CryptoJS.MD5(data); */\n"
            "const h3 = crypto.createHash('sha256');\n"
            "const h4 = CryptoJS.SHA256(data);\n"
        )
        assets, _ = self.scan_content(self.profile, "safe.ts", code)
        names = [a.name for a in assets]
        self.assertNotIn("md5", names)
        self.assertIn("sha256", names)

    def test_ciphers_modes_should_match(self) -> None:
        """Should-match: createCipheriv with aes-128-ecb, des-ede3, des-cbc, rc4, and legacy createCipher."""
        code = (
            "const crypto = require('crypto');\n"
            "const c1 = crypto.createCipheriv('aes-128-ecb', key, '');\n"
            "const c2 = crypto.createCipheriv('des-ede3', key, iv);\n"
            "const c3 = crypto.createCipheriv('des-cbc', key, iv);\n"
            "const c4 = crypto.createCipheriv('rc4', key, '');\n"
            "const c5 = crypto.createCipher('aes192', password);\n"
        )
        assets, _ = self.scan_content(self.profile, "ciphers.js", code)
        ecb = [a for a in assets if a.mode == "ECB"]
        self.assertEqual(len(ecb), 1)
        names = [a.name for a in assets]
        self.assertIn("3des", names)
        self.assertIn("des", names)
        self.assertIn("rc4", names)
        # Legacy createCipher flags MD5 KDF
        self.assertIn("md5", names)

    def test_ciphers_modes_should_not_match(self) -> None:
        """Should-not-match: aes-256-gcm (approved), commented-out aes-128-ecb."""
        code = (
            "const crypto = require('crypto');\n"
            "const c_gcm = crypto.createCipheriv('aes-256-gcm', key, iv);\n"
            "// const c_ecb = crypto.createCipheriv('aes-128-ecb', key, '');\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_ciphers.ts", code)
        self.assertFalse(any(a.mode == "ECB" for a in assets))
        gcm = [a for a in assets if a.name == "aes" and a.mode == "GCM"]
        self.assertEqual(len(gcm), 1)

    def test_tls_cert_verification_should_match(self) -> None:
        """Should-match: rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED='0'."""
        code = (
            "const agent = new https.Agent({ rejectUnauthorized: false });\n"
            "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n"
        )
        assets, _ = self.scan_content(self.profile, "weak_tls.js", code)
        disabled = [a for a in assets if a.name == "tls-cert-verification-disabled"]
        self.assertEqual(len(disabled), 2)

    def test_tls_cert_verification_should_not_match(self) -> None:
        """Should-not-match: rejectUnauthorized: true, NODE_TLS_REJECT_UNAUTHORIZED='1'."""
        code = (
            "const agent = new https.Agent({ rejectUnauthorized: true });\n"
            "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';\n"
            "// rejectUnauthorized: false\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_tls.ts", code)
        self.assertFalse(any(a.name == "tls-cert-verification-disabled" for a in assets))

    def test_prng_misuse_should_match(self) -> None:
        """Should-match: Math.random() assigned to security variables (authToken, sessionKey)."""
        code = (
            "const authToken = Math.random().toString(36).substring(2);\n"
            "let sessionKey = Math.random();\n"
        )
        assets, _ = self.scan_content(self.profile, "weak_rand.js", code)
        prng_assets = [a for a in assets if a.name == "unapproved-prng"]
        self.assertEqual(len(prng_assets), 2)

    def test_prng_misuse_should_not_match(self) -> None:
        """Should-not-match: Math.random() used for UI/layout, crypto.randomBytes used for security."""
        code = (
            "const canvasWidth = Math.random() * 500;\n"
            "const secureToken = crypto.randomBytes(32);\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_rand.js", code)
        self.assertEqual(len(assets), 0)

    def test_approved_mode_signals(self) -> None:
        """Should-match: crypto.setFips(true/1) emits NODE_FIPS_MUTABLE_ENABLED; setFips(false/0) emits NODE_FIPS_DISABLED."""
        code_on = "crypto.setFips(true);\ncrypto.setFips(1);\n"
        _, sigs_on = self.scan_content(self.profile, "fips_on.js", code_on)
        self.assertEqual(len(sigs_on), 2)
        self.assertTrue(all(s["kind"] == SignalKind.NODE_FIPS_MUTABLE_ENABLED for s in sigs_on))

        code_off = "crypto.setFips(false);\ncrypto.setFips(0);\n"
        _, sigs_off = self.scan_content(self.profile, "fips_off.js", code_off)
        self.assertEqual(len(sigs_off), 2)
        self.assertTrue(all(s["kind"] == SignalKind.NODE_FIPS_DISABLED for s in sigs_off))

        code_commented = "// crypto.setFips(true);\nconst active = crypto.getFips();\n"
        _, sigs_commented = self.scan_content(self.profile, "commented.js", code_commented)
        self.assertEqual(len(sigs_commented), 0)


# ==============================================================================
# 6. NATIVE / C / C++ PROFILE TESTS
# ==============================================================================

class TestNativeProfile(BaseProfileTestCase):
    """Validates NativeProfile lexical scanner across C / C++ detector families."""

    def setUp(self) -> None:
        self.profile = NativeProfile()

    def test_hashes_should_match(self) -> None:
        """Should-match: EVP_md5(), MD5_Init(), MD5(), EVP_sha1(), SHA1_Init()."""
        code = (
            '#include <openssl/evp.h>\n'
            '#include <openssl/md5.h>\n'
            'void test() {\n'
            '    const EVP_MD *m1 = EVP_md5();\n'
            '    MD5_Init(&ctx);\n'
            '    MD5(data, len, md);\n'
            '    const EVP_MD *m2 = EVP_sha1();\n'
            '    SHA1_Init(&ctx2);\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "crypto.c", code)
        names = [a.name for a in assets]
        self.assertIn("md5", names)
        self.assertIn("sha1", names)

    def test_hashes_should_not_match(self) -> None:
        """Should-not-match: EVP_sha256(), EVP_sha384(), EVP_sha512(), commented-out EVP_md5."""
        code = (
            '#include <openssl/evp.h>\n'
            'void test() {\n'
            '    // const EVP_MD *m1 = EVP_md5();\n'
            '    /* MD5_Init(&ctx); */\n'
            '    const EVP_MD *m2 = EVP_sha256();\n'
            '    const EVP_MD *m3 = EVP_sha384();\n'
            '    const EVP_MD *m4 = EVP_sha512();\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "safe_hash.cpp", code)
        names = [a.name for a in assets]
        self.assertNotIn("md5", names)
        self.assertNotIn("sha1", names)
        self.assertIn("sha256", names)
        self.assertIn("sha384", names)
        self.assertIn("sha512", names)

    def test_ciphers_modes_should_match(self) -> None:
        """Should-match: EVP_des_ede3, EVP_des_cbc, DES_set_key, EVP_rc4, EVP_aes_128_ecb."""
        code = (
            'void test() {\n'
            '    const EVP_CIPHER *c1 = EVP_des_ede3();\n'
            '    const EVP_CIPHER *c2 = EVP_des_cbc();\n'
            '    DES_set_key(&k, &ks);\n'
            '    const EVP_CIPHER *c3 = EVP_rc4();\n'
            '    const EVP_CIPHER *c4 = EVP_aes_128_ecb();\n'
            '    const EVP_CIPHER *c5 = EVP_aes_256_ecb();\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "ciphers.c", code)
        ecb = [a for a in assets if a.mode == "ECB"]
        self.assertEqual(len(ecb), 2)
        names = [a.name for a in assets]
        self.assertIn("3des", names)
        self.assertIn("des", names)
        self.assertIn("rc4", names)

    def test_ciphers_modes_should_not_match(self) -> None:
        """Should-not-match: EVP_aes_128_gcm, EVP_aes_256_gcm, commented-out ECB."""
        code = (
            'void test() {\n'
            '    const EVP_CIPHER *c1 = EVP_aes_128_gcm();\n'
            '    const EVP_CIPHER *c2 = EVP_aes_256_gcm();\n'
            '    // const EVP_CIPHER *c3 = EVP_aes_128_ecb();\n'
            '}\n'
        )
        assets, _ = self.scan_content(self.profile, "safe_ciphers.cpp", code)
        self.assertFalse(any(a.mode == "ECB" for a in assets))
        gcm = [a for a in assets if a.name == "aes" and a.mode == "GCM"]
        self.assertEqual(len(gcm), 2)

    def test_approved_mode_signals(self) -> None:
        """Should-match: OSSL_PROVIDER_load fips, EVP enable_fips 1/0, FIPS_mode_set 1/0."""
        code = (
            'void setup() {\n'
            '    OSSL_PROVIDER_load(NULL, "fips");\n'
            '    EVP_default_properties_enable_fips(NULL, 1);\n'
            '    EVP_default_properties_enable_fips(NULL, 0);\n'
            '    FIPS_mode_set(1);\n'
            '    FIPS_mode_set(0);\n'
            '}\n'
        )
        _, signals = self.scan_content(self.profile, "fips.c", code)
        kinds = [s["kind"] for s in signals]
        self.assertIn(SignalKind.OPENSSL_FIPS_ENABLED, kinds)
        self.assertIn(SignalKind.OPENSSL_FIPS_DISABLED, kinds)
        self.assertIn(SignalKind.OPENSSL_1X_FIPS_API, kinds)

        # Commented signals should not fire
        code_commented = '// FIPS_mode_set(1);\n/* OSSL_PROVIDER_load(NULL, "fips"); */\n'
        _, sigs_commented = self.scan_content(self.profile, "commented.c", code_commented)
        self.assertEqual(len(sigs_commented), 0)


# ==============================================================================
# 7. RUST PROFILE TESTS
# ==============================================================================

class TestRustProfile(BaseProfileTestCase):
    """Validates RustProfile lexical scanner across Rust detector families."""

    def setUp(self) -> None:
        self.profile = RustProfile()

    def test_hashes_should_match(self) -> None:
        """Should-match: md5::Md5, md5::compute, sha1::Sha1."""
        code = (
            "use md5::{Md5, Digest};\n"
            "use sha1::Sha1;\n"
            "fn test() {\n"
            "    let mut h1 = md5::Md5::new();\n"
            "    let digest = md5::compute(b\"payload\");\n"
            "    let mut h2 = sha1::Sha1::new();\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "lib.rs", code)
        names = [a.name for a in assets]
        self.assertIn("md5", names)
        self.assertIn("sha1", names)

    def test_hashes_should_not_match(self) -> None:
        """Should-not-match: sha2::Sha256, sha2::Sha384, sha2::Sha512, commented-out md5."""
        code = (
            "use sha2::{Sha256, Sha384, Sha512};\n"
            "fn test() {\n"
            "    // let mut h = md5::Md5::new();\n"
            "    /* let digest = md5::compute(b\"test\"); */\n"
            "    let mut h1 = sha2::Sha256::new();\n"
            "    let mut h2 = sha2::Sha384::new();\n"
            "    let mut h3 = sha2::Sha512::new();\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "safe.rs", code)
        names = [a.name for a in assets]
        self.assertNotIn("md5", names)
        self.assertNotIn("sha1", names)
        self.assertIn("sha256", names)
        self.assertIn("sha384", names)
        self.assertIn("sha512", names)

    def test_ciphers_modes_should_match(self) -> None:
        """Should-match: des::Des, des::TdesEde3, chacha20poly1305::ChaCha20Poly1305."""
        code = (
            "fn test() {\n"
            "    let c1 = des::Des::new(&key);\n"
            "    let c2 = des::TdesEde3::new(&key);\n"
            "    let c3 = chacha20poly1305::ChaCha20Poly1305::new(&key);\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "ciphers.rs", code)
        names = [a.name for a in assets]
        self.assertIn("des", names)
        self.assertIn("3des", names)
        self.assertIn("chacha20", names)

    def test_ciphers_modes_should_not_match(self) -> None:
        """Should-not-match: commented-out DES / 3DES / ChaCha20."""
        code = (
            "fn test() {\n"
            "    // let c1 = des::Des::new(&key);\n"
            "    /* let c2 = des::TdesEde3::new(&key); */\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "safe_ciphers.rs", code)
        self.assertEqual(len(assets), 0)

    def test_tls_cert_verification_should_match_and_not_match(self) -> None:
        """Should-match: danger_accept_invalid_certs. Should-not-match: commented out."""
        code_match = "builder.danger_accept_invalid_certs(true);\n"
        assets_match, _ = self.scan_content(self.profile, "weak_tls.rs", code_match)
        self.assertEqual(len(assets_match), 1)
        self.assertEqual(assets_match[0].name, "tls-cert-verification-disabled")

        code_not_match = "// builder.danger_accept_invalid_certs(true);\nbuilder.use_webpki();\n"
        assets_not_match, _ = self.scan_content(self.profile, "safe_tls.rs", code_not_match)
        self.assertEqual(len(assets_not_match), 0)


# ==============================================================================
# 8. DOTNET / C# PROFILE TESTS
# ==============================================================================

class TestDotNetProfile(BaseProfileTestCase):
    """Validates DotNetProfile lexical scanner across C# detector families."""

    def setUp(self) -> None:
        self.profile = DotNetProfile()

    def test_hashes_should_match(self) -> None:
        """Should-match: MD5.Create(), MD5CryptoServiceProvider, SHA1.Create(), SHA1Managed."""
        code = (
            "using System.Security.Cryptography;\n"
            "class Program {\n"
            "    void Test() {\n"
            "        using var h1 = MD5.Create();\n"
            "        using var h2 = new MD5CryptoServiceProvider();\n"
            "        using var h3 = SHA1.Create();\n"
            "        using var h4 = new SHA1Managed();\n"
            "        using var h5 = new SHA1CryptoServiceProvider();\n"
            "    }\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "Program.cs", code)
        names = [a.name for a in assets]
        self.assertIn("md5", names)
        self.assertIn("sha1", names)

    def test_hashes_should_not_match(self) -> None:
        """Should-not-match: SHA256.Create(), SHA384.Create(), SHA512.Create(), commented MD5."""
        code = (
            "using System.Security.Cryptography;\n"
            "class Program {\n"
            "    void Test() {\n"
            "        // using var h1 = MD5.Create();\n"
            "        /* using var h2 = new MD5CryptoServiceProvider(); */\n"
            "        using var h3 = SHA256.Create();\n"
            "        using var h4 = SHA384.Create();\n"
            "        using var h5 = SHA512.Create();\n"
            "    }\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "Safe.cs", code)
        names = [a.name for a in assets]
        self.assertNotIn("md5", names)
        self.assertNotIn("sha1", names)
        self.assertIn("sha256", names)
        self.assertIn("sha384", names)
        self.assertIn("sha512", names)

    def test_ciphers_modes_should_match(self) -> None:
        """Should-match: TripleDES, DES, RC2, CipherMode.ECB, AesGcm."""
        code = (
            "using System.Security.Cryptography;\n"
            "class Program {\n"
            "    void Test() {\n"
            "        using var c1 = TripleDES.Create();\n"
            "        using var c2 = new TripleDESCryptoServiceProvider();\n"
            "        using var c3 = DES.Create();\n"
            "        using var c4 = new DESCryptoServiceProvider();\n"
            "        using var c5 = RC2.Create();\n"
            "        aes.Mode = CipherMode.ECB;\n"
            "        using var c6 = new AesGcm(key);\n"
            "    }\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "Ciphers.cs", code)
        ecb = [a for a in assets if a.mode == "ECB"]
        self.assertEqual(len(ecb), 1)
        gcm = [a for a in assets if a.mode == "GCM"]
        self.assertEqual(len(gcm), 1)
        names = [a.name for a in assets]
        self.assertIn("3des", names)
        self.assertIn("des", names)
        self.assertIn("rc2", names)

    def test_ciphers_modes_should_not_match(self) -> None:
        """Should-not-match: CipherMode.CBC, commented-out CipherMode.ECB."""
        code = (
            "using System.Security.Cryptography;\n"
            "class Program {\n"
            "    void Test() {\n"
            "        aes.Mode = CipherMode.CBC;\n"
            "        // aes.Mode = CipherMode.ECB;\n"
            "        /* using var c = DES.Create(); */\n"
            "    }\n"
            "}\n"
        )
        assets, _ = self.scan_content(self.profile, "SafeCiphers.cs", code)
        self.assertEqual(len(assets), 0)

    def test_key_sizes_curves_should_match_and_not_match(self) -> None:
        """Should-match: RSA.Create(1024). Should-not-match: RSA.Create(2048)."""
        code_weak = "using var rsa = RSA.Create(1024);\n"
        assets_weak, _ = self.scan_content(self.profile, "WeakKey.cs", code_weak)
        self.assertEqual(len(assets_weak), 1)
        self.assertEqual(assets_weak[0].name, "rsa")
        self.assertEqual(assets_weak[0].key_bits, 1024)

        code_safe = "using var rsa = RSA.Create(2048);\n// using var rsa2 = RSA.Create(1024);\n"
        assets_safe, _ = self.scan_content(self.profile, "SafeKey.cs", code_safe)
        self.assertEqual(len(assets_safe), 1)
        self.assertEqual(assets_safe[0].key_bits, 2048)

    def test_tls_cert_verification_should_match_and_not_match(self) -> None:
        """Should-match: ServerCertificateCustomValidationCallback returning true. Should-not-match: false/commented."""
        code_weak = "handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, sslPolicyErrors) => true;\n"
        assets_weak, _ = self.scan_content(self.profile, "WeakTls.cs", code_weak)
        self.assertEqual(len(assets_weak), 1)
        self.assertEqual(assets_weak[0].name, "tls-cert-verification-disabled")

        code_safe = (
            "handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, sslPolicyErrors) => false;\n"
            "// handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, sslPolicyErrors) => true;\n"
        )
        assets_safe, _ = self.scan_content(self.profile, "SafeTls.cs", code_safe)
        self.assertEqual(len(assets_safe), 0)


# ==============================================================================
# 9. DECLARATIVE PROFILE RULE PACKS, VALIDATOR, RUNNER & ZERO-I/O TESTS (Phase B1b)
# ==============================================================================

class TestDeclarativeProfilePacks(BaseProfileTestCase):
    """
    Validates Phase B Step B1b declarative rule packs (`rules/profiles/{go,java,node}.json`),
    `grc_common.validate_profile_pack`, `fips_profiles.base` loader/runner, fail-fast error
    handling, and zero import-time disk I/O across core modules.
    """

    def tearDown(self) -> None:
        reset_profile_packs_cache()

    def test_pack_inventory_and_no_hollow_python_pack(self) -> None:
        """Asserts only go.json, java.json, node.json exist (no hollow python.json) and manifests match PARSERS."""
        self.assertTrue(DEFAULT_PROFILES_DIR.is_dir())
        pack_files = sorted(p.name for p in DEFAULT_PROFILES_DIR.glob("*.json"))
        self.assertEqual(pack_files, ["go.json", "java.json", "node.json"])
        self.assertFalse((DEFAULT_PROFILES_DIR / "python.json").exists())

        self.assertEqual(
            grc_common.KNOWN_MANIFEST_NAMES,
            frozenset(crypto_lib_scan.DependencyExtractor.PARSERS.keys()),
        )

        packs = load_profile_packs()
        self.assertEqual(set(packs.keys()), {"go", "java", "node"})
        expected_ecos = {"go": "go", "java": "maven", "node": "npm"}
        for lang, pack in packs.items():
            self.assertIsInstance(pack, LoadedProfilePack)
            self.assertEqual(pack.language, lang)
            self.assertEqual(pack.version, "1.0.0")
            self.assertEqual(pack.last_updated, "2026-11-21")
            self.assertEqual(pack.ecosystem, expected_ecos[lang])
            self.assertIn(pack.ecosystem, grc_common.ECOSYSTEM_ALIASES)
            self.assertTrue(len(pack.manifests) > 0)
            for m in pack.manifests:
                self.assertIn(m, crypto_lib_scan.DependencyExtractor.PARSERS)
            self.assertTrue(len(pack.patterns) > 0)
            for rule in pack.patterns:
                self.assertIsInstance(rule, CompiledPatternRule)

    def test_every_declarative_pattern_should_match_and_should_not_match(self) -> None:
        """
        Verifies every single pattern ID across rules/profiles/{go,java,node}.json
        has explicit should-match and should-not-match coverage and emits exact expected fields.
        """
        packs = load_profile_packs()
        rules_by_id: Dict[str, Tuple[str, CompiledPatternRule]] = {}
        for lang, pack in packs.items():
            for rule in pack.patterns:
                self.assertNotIn(rule.id, rules_by_id, f"Duplicate pattern id across packs: {rule.id}")
                rules_by_id[rule.id] = (lang, rule)

        # (pattern_id, should_match_samples[(line, expected_name, expected_api, expected_mode, expected_bits, expected_curve)], should_not_match_lines)
        cases: List[
            Tuple[
                str,
                List[Tuple[str, str, str, Optional[str], Optional[int], Optional[str]]],
                List[str],
            ]
        ] = [
            # Go patterns (14)
            (
                "go-md5",
                [
                    ('h := md5.New()', "md5", "crypto/md5", None, None, None),
                    ('sum := md5.Sum(data)', "md5", "crypto/md5", None, None, None),
                    ('import "crypto/md5"', "md5", "crypto/md5", None, None, None),
                ],
                ['h := sha256.New()', 'md5_var := "checksum"'],
            ),
            (
                "go-sha256",
                [
                    ('h := sha256.New()', "sha256", "crypto/sha256", None, None, None),
                    ('s := sha256.Sum256(buf)', "sha256", "crypto/sha256", None, None, None),
                    ('s2 := sha256.Sum224(buf)', "sha256", "crypto/sha256", None, None, None),
                ],
                ['h := sha512.New()', 'sha256_label := "digest"'],
            ),
            (
                "go-sha512",
                [
                    ('h := sha512.New()', "sha512", "crypto/sha512", None, None, None),
                    ('s := sha512.Sum512(buf)', "sha512", "crypto/sha512", None, None, None),
                    ('s2 := sha512.Sum384(buf)', "sha512", "crypto/sha512", None, None, None),
                ],
                ['h := sha256.New()', 'sha512_label := "digest"'],
            ),
            (
                "go-rc4",
                [
                    ('c, _ := rc4.NewCipher(key)', "rc4", "crypto/rc4", None, None, None),
                    ('import "crypto/rc4"', "rc4", "crypto/rc4", None, None, None),
                ],
                ['c, _ := aes.NewCipher(key)', 'rc4_name := "legacy"'],
            ),
            (
                "go-chacha20",
                [
                    ('import "golang.org/x/crypto/chacha20poly1305"', "chacha20", "golang.org/x/crypto/chacha20poly1305", None, None, None),
                    ('import "golang.org/x/crypto/chacha20"', "chacha20", "golang.org/x/crypto/chacha20poly1305", None, None, None),
                    ('aead, _ := chacha20poly1305.New(key)', "chacha20", "golang.org/x/crypto/chacha20poly1305", None, None, None),
                ],
                ['import "crypto/cipher"', 'chacha_custom := 1'],
            ),
            (
                "go-blowfish",
                [
                    ('import "golang.org/x/crypto/blowfish"', "blowfish", "golang.org/x/crypto/blowfish", None, None, None),
                    ('c, _ := blowfish.NewCipher(key)', "blowfish", "golang.org/x/crypto/blowfish", None, None, None),
                ],
                ['import "crypto/aes"', 'blowfish_count := 0'],
            ),
            (
                "go-salsa20",
                [
                    ('import "golang.org/x/crypto/salsa20"', "salsa20", "golang.org/x/crypto/salsa20", None, None, None),
                    ('salsa20.XORKeyStream(out, in, &nonce, &key)', "salsa20", "golang.org/x/crypto/salsa20", None, None, None),
                ],
                ['import "crypto/aes"', 'salsa20_stream := nil'],
            ),
            (
                "go-ripemd160",
                [
                    ('import "golang.org/x/crypto/ripemd160"', "ripemd160", "golang.org/x/crypto/ripemd160", None, None, None),
                ],
                ['import "crypto/sha256"', 'ripemd160_str := "unused"'],
            ),
            (
                "go-md4",
                [
                    ('import "golang.org/x/crypto/md4"', "md4", "golang.org/x/crypto/md4", None, None, None),
                ],
                ['import "crypto/sha256"', 'md4_str := "unused"'],
            ),
            (
                "go-aes-gcm",
                [
                    ('gcm, err := cipher.NewGCM(block)', "aes", "cipher.NewGCM", "GCM", None, None),
                ],
                ['cbc := cipher.NewCBCEncrypter(block, iv)', 'gcm_tag := "ok"'],
            ),
            (
                "go-rsa-keygen",
                [
                    ('priv, err := rsa.GenerateKey(rand.Reader, 1024)', "rsa", "rsa.GenerateKey", None, 1024, None),
                    ('priv, err := rsa.GenerateKey(rand.Reader, 2048)', "rsa", "rsa.GenerateKey", None, 2048, None),
                ],
                ['rsa.VerifyPKCS1v15(pub, crypto.SHA256, hashed, sig)', 'keygen := 2048'],
            ),
            (
                "go-ecdsa-curve",
                [
                    ('c := elliptic.P224()', "ecdsa", "elliptic.P224", None, None, "p-224"),
                    ('c := elliptic.P256()', "ecdsa", "elliptic.P256", None, None, "p-256"),
                    ('c := elliptic.P384()', "ecdsa", "elliptic.P384", None, None, "p-384"),
                    ('c := elliptic.P521()', "ecdsa", "elliptic.P521", None, None, "p-521"),
                ],
                ['elliptic.GenerateKey(curve, rand.Reader)', 'curve := "P256"'],
            ),
            (
                "go-tls-insecure-skip-verify",
                [
                    ('cfg := &tls.Config{InsecureSkipVerify: true}', "tls-cert-verification-disabled", "tls.Config.InsecureSkipVerify", None, None, None),
                ],
                ['cfg := &tls.Config{InsecureSkipVerify: false}', 'skipVerify := true'],
            ),
            (
                "go-tls-version",
                [
                    ('v := tls.VersionSSL30', "sslv3", "tls.VersionSSL30", None, None, None),
                    ('v := tls.VersionTLS10', "tls1.0", "tls.VersionTLS10", None, None, None),
                    ('v := tls.VersionTLS11', "tls1.1", "tls.VersionTLS11", None, None, None),
                    ('v := tls.VersionTLS12', "tls1.2", "tls.VersionTLS12", None, None, None),
                    ('v := tls.VersionTLS13', "tls1.3", "tls.VersionTLS13", None, None, None),
                ],
                ['cfg := &tls.Config{}', 'version := "TLS12"'],
            ),
            # Java patterns (4)
            (
                "java-digestutils-md5",
                [
                    ('byte[] d = DigestUtils.md5(data);', "md5", "DigestUtils.md5", None, None, None),
                    ('String h = DigestUtils.md5Hex(data);', "md5", "DigestUtils.md5", None, None, None),
                ],
                ['String h = DigestUtils.sha256Hex(data);', 'String md5Hex = "abc";'],
            ),
            (
                "java-digestutils-sha1",
                [
                    ('byte[] d = DigestUtils.sha1(data);', "sha1", "DigestUtils.sha1", None, None, None),
                    ('String h = DigestUtils.sha1Hex(data);', "sha1", "DigestUtils.sha1", None, None, None),
                ],
                ['String h = DigestUtils.sha256Hex(data);', 'String sha1Hex = "abc";'],
            ),
            (
                "java-ecgenparameterspec",
                [
                    ('ECGenParameterSpec spec = new ECGenParameterSpec("secp256k1");', "ecdsa", "ECGenParameterSpec", None, None, "secp256k1"),
                    ('ECGenParameterSpec spec = new ECGenParameterSpec("secp384r1");', "ecdsa", "ECGenParameterSpec", None, None, "secp384r1"),
                ],
                ['RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4);'],
            ),
            (
                "java-sslcontext-protocol",
                [
                    ('SSLContext.getInstance("SSL")', "sslv3", 'SSLContext.getInstance("SSL")', None, None, None),
                    ('SSLContext.getInstance("SSLv3")', "sslv3", 'SSLContext.getInstance("SSLv3")', None, None, None),
                    ('SSLContext.getInstance("TLSv1")', "tls1.0", 'SSLContext.getInstance("TLSv1")', None, None, None),
                    ('SSLContext.getInstance("TLSv1.0")', "tls1.0", 'SSLContext.getInstance("TLSv1.0")', None, None, None),
                    ('SSLContext.getInstance("TLSv1.1")', "tls1.1", 'SSLContext.getInstance("TLSv1.1")', None, None, None),
                    ('SSLContext.getInstance("TLSv1.2")', "tls1.2", 'SSLContext.getInstance("TLSv1.2")', None, None, None),
                    ('SSLContext.getInstance("TLSv1.3")', "tls1.3", 'SSLContext.getInstance("TLSv1.3")', None, None, None),
                ],
                ['SSLContext.getInstance("Default")', 'SSLContext.getDefault()'],
            ),
            # Node patterns (3)
            (
                "node-crypto-createcipher",
                [
                    ("const c = crypto.createCipher('aes192', password);", "md5", "crypto.createCipher", None, None, None),
                ],
                ["const c = crypto.createCipheriv('aes-256-gcm', key, iv);"],
            ),
            (
                "node-cryptojs-primitive",
                [
                    ("CryptoJS.MD5(msg)", "md5", "CryptoJS.MD5", None, None, None),
                    ("CryptoJS.SHA1(msg)", "sha1", "CryptoJS.SHA1", None, None, None),
                    ("CryptoJS.DES.encrypt(msg, key)", "des", "CryptoJS.DES", None, None, None),
                    ("CryptoJS.TripleDES.encrypt(msg, key)", "3des", "CryptoJS.TripleDES", None, None, None),
                    ("CryptoJS.RC4.encrypt(msg, key)", "rc4", "CryptoJS.RC4", None, None, None),
                    ("CryptoJS.SHA256(msg)", "sha256", "CryptoJS.SHA256", None, None, None),
                    ("CryptoJS.AES.encrypt(msg, key)", "aes", "CryptoJS.AES", None, None, None),
                ],
                ["CryptoJS.enc.Utf8.parse(msg)", "const CryptoJS_MD5 = 1;"],
            ),
            (
                "node-tls-reject-unauthorized-disabled",
                [
                    ("const a = new https.Agent({ rejectUnauthorized: false });", "tls-cert-verification-disabled", "rejectUnauthorized: false", None, None, None),
                    ("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';", "tls-cert-verification-disabled", "rejectUnauthorized: false", None, None, None),
                    ('process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";', "tls-cert-verification-disabled", "rejectUnauthorized: false", None, None, None),
                ],
                [
                    "const a = new https.Agent({ rejectUnauthorized: true });",
                    "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';",
                ],
            ),
        ]

        tested_ids: Set[str] = set()
        for pat_id, match_samples, non_match_lines in cases:
            self.assertIn(pat_id, rules_by_id, f"Test case references unknown pattern id: {pat_id}")
            tested_ids.add(pat_id)
            lang, rule = rules_by_id[pat_id]
            asset_lang = "javascript" if lang == "node" else lang

            for sample_line, exp_name, exp_api, exp_mode, exp_bits, exp_curve in match_samples:
                rec = rule.match_line(
                    language=asset_lang,
                    file_path=f"sample.{lang}",
                    line_no=1,
                    clean_line=sample_line,
                    raw_line=sample_line,
                )
                self.assertIsNotNone(rec, f"Pattern '{pat_id}' failed to match: {sample_line!r}")
                assert rec is not None
                self.assertEqual(rec.name, exp_name, f"Pattern '{pat_id}' name mismatch on {sample_line!r}")
                self.assertEqual(rec.api, exp_api, f"Pattern '{pat_id}' api mismatch on {sample_line!r}")
                self.assertEqual(rec.mode, exp_mode, f"Pattern '{pat_id}' mode mismatch on {sample_line!r}")
                self.assertEqual(rec.key_bits, exp_bits, f"Pattern '{pat_id}' key_bits mismatch on {sample_line!r}")
                self.assertEqual(rec.curve, exp_curve, f"Pattern '{pat_id}' curve mismatch on {sample_line!r}")
                self.assertEqual(rec.language, asset_lang)
                self.assertEqual(rec.detection_method, "lexical")

            for non_match_line in non_match_lines:
                rec_none = rule.match_line(
                    language=asset_lang,
                    file_path=f"sample.{lang}",
                    line_no=1,
                    clean_line=non_match_line,
                    raw_line=non_match_line,
                )
                self.assertIsNone(
                    rec_none,
                    f"Pattern '{pat_id}' unexpectedly matched: {non_match_line!r}",
                )

        # Every single pattern in every loaded pack MUST be covered above
        self.assertEqual(tested_ids, set(rules_by_id.keys()))

    def test_same_line_and_interleaved_detector_ordering(self) -> None:
        """Asserts pack and Python conditional detectors preserve exact order even on the same line."""
        go_prof = GoProfile()
        go_code = (
            'package main\n'
            'func f() {\n'
            '\t_ = md5.New(); _ = sha1.New(); _ = sha256.New(); _ = des.NewCipher(k); _ = rc4.NewCipher(k)\n'
            '}\n'
        )
        go_assets, _ = self.scan_content(go_prof, "order.go", go_code)
        self.assertEqual([a.name for a in go_assets], ["md5", "sha1", "sha256", "des", "rc4"])

        java_prof = JavaProfile()
        java_code = (
            'class Order {\n'
            '  void f() throws Exception {\n'
            '    MessageDigest.getInstance("MD5"); DigestUtils.md5Hex("a"); Cipher.getInstance("AES/ECB/PKCS5Padding"); SSLContext.getInstance("TLSv1");\n'
            '  }\n'
            '}\n'
        )
        java_assets, _ = self.scan_content(java_prof, "Order.java", java_code)
        self.assertEqual([a.api for a in java_assets], [
            "MessageDigest.getInstance",
            "DigestUtils.md5",
            'Cipher.getInstance("AES/ECB/PKCS5Padding")',
            'SSLContext.getInstance("TLSv1")',
        ])

        node_prof = NodeProfile()
        node_code = (
            "crypto.createHash('md5'); crypto.createCipher('aes192', pw); crypto.createCipheriv('rc4', k, ''); CryptoJS.SHA1(m);\n"
        )
        node_assets, _ = self.scan_content(node_prof, "order.js", node_code)
        self.assertEqual([a.api for a in node_assets], [
            "crypto.createHash",
            "crypto.createCipher",
            "crypto.createCipheriv",
            "CryptoJS.SHA1",
        ])

    def test_validator_and_loader_fail_fast_errors(self) -> None:
        """
        Tests fail-fast validation and loader errors:
          - malformed JSON
          - invalid regex
          - unknown top-level / metadata / pattern key
          - missing metadata
          - unknown ecosystem name
          - unknown manifest name
          - out-of-range capture group & duplicate pattern ID
        """
        valid_base: Dict[str, Any] = {
            "catalog_metadata": {
                "title": "Test Go Pack",
                "version": "1.0.0",
                "last_updated": "2026-11-21",
                "language": "go",
                "ecosystem": "go",
                "manifests": ["go.mod"],
            },
            "asset_patterns": [
                {
                    "id": "test-md5",
                    "regex": "\\bmd5\\.New\\b",
                    "asset_kind": "algorithm",
                    "name": "md5",
                    "api": "crypto/md5",
                    "detection_method": "lexical",
                    "confidence": "HIGH",
                    "purpose": "hashing",
                }
            ],
        }
        self.assertEqual(grc_common.validate_profile_pack(valid_base), [])

        # 1. Malformed JSON on disk
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_json = Path(tmp_dir) / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ProfilePackError) as ctx_err:
                load_profile_pack(bad_json)
            self.assertIsInstance(ctx_err.exception, ValueError)
            self.assertIn("Malformed JSON", str(ctx_err.exception))

        # 2. Invalid regex
        bad_regex_pack = json.loads(json.dumps(valid_base))
        bad_regex_pack["asset_patterns"][0]["regex"] = "[unclosed_group"
        errs = grc_common.validate_profile_pack(bad_regex_pack)
        self.assertTrue(any("invalid regular expression" in e for e in errs), f"Got: {errs}")
        with tempfile.TemporaryDirectory() as tmp_dir:
            p = Path(tmp_dir) / "go.json"
            p.write_text(json.dumps(bad_regex_pack), encoding="utf-8")
            with self.assertRaises(ProfilePackError):
                load_profile_pack(p)

        # 3. Unknown top-level key
        unknown_top = json.loads(json.dumps(valid_base))
        unknown_top["unexpected_root_key"] = True
        errs = grc_common.validate_profile_pack(unknown_top)
        self.assertTrue(any("Unexpected root field: 'unexpected_root_key'" in e for e in errs), f"Got: {errs}")

        # 4. Unknown metadata key
        unknown_meta = json.loads(json.dumps(valid_base))
        unknown_meta["catalog_metadata"]["unknown_meta_key"] = "val"
        errs = grc_common.validate_profile_pack(unknown_meta)
        self.assertTrue(any("Unexpected catalog_metadata field: 'unknown_meta_key'" in e for e in errs), f"Got: {errs}")

        # 5. Unknown pattern key
        unknown_pat = json.loads(json.dumps(valid_base))
        unknown_pat["asset_patterns"][0]["mini_dsl_when"] = "line.contains('x')"
        errs = grc_common.validate_profile_pack(unknown_pat)
        self.assertTrue(any("unexpected field 'mini_dsl_when'" in e for e in errs), f"Got: {errs}")

        # 6. Missing metadata (root and sub-field)
        missing_meta_root = {"asset_patterns": []}
        errs = grc_common.validate_profile_pack(missing_meta_root)
        self.assertTrue(any("Missing required root field: 'catalog_metadata'" in e for e in errs), f"Got: {errs}")

        missing_meta_field = json.loads(json.dumps(valid_base))
        del missing_meta_field["catalog_metadata"]["title"]
        errs = grc_common.validate_profile_pack(missing_meta_field)
        self.assertTrue(any("catalog_metadata missing required field: 'title'" in e for e in errs), f"Got: {errs}")

        # 7. Unknown ecosystem name
        bad_eco = json.loads(json.dumps(valid_base))
        bad_eco["catalog_metadata"]["ecosystem"] = "fortran_cpan"
        errs = grc_common.validate_profile_pack(bad_eco)
        self.assertTrue(any("Unknown catalog_metadata.ecosystem" in e for e in errs), f"Got: {errs}")
        with tempfile.TemporaryDirectory() as tmp_dir:
            p = Path(tmp_dir) / "go.json"
            p.write_text(json.dumps(bad_eco), encoding="utf-8")
            with self.assertRaises(ProfilePackError):
                load_profile_pack(p)

        # 8. Unknown manifest name (in catalog_metadata and root)
        bad_manifest = json.loads(json.dumps(valid_base))
        bad_manifest["catalog_metadata"]["manifests"] = ["go.mod", "BogusManifest.lock"]
        errs = grc_common.validate_profile_pack(bad_manifest)
        self.assertTrue(any("Unknown manifest name" in e for e in errs), f"Got: {errs}")
        with tempfile.TemporaryDirectory() as tmp_dir:
            p = Path(tmp_dir) / "go.json"
            p.write_text(json.dumps(bad_manifest), encoding="utf-8")
            with self.assertRaises(ProfilePackError):
                load_profile_pack(p)

        # 9. Out-of-range group placeholder & duplicate pattern ID
        bad_group = json.loads(json.dumps(valid_base))
        bad_group["asset_patterns"][0]["api"] = "crypto/{group2}"
        errs = grc_common.validate_profile_pack(bad_group)
        self.assertTrue(any("exceeds regex group count" in e for e in errs), f"Got: {errs}")

        dup_id = json.loads(json.dumps(valid_base))
        dup_id["asset_patterns"].append(dict(dup_id["asset_patterns"][0]))
        errs = grc_common.validate_profile_pack(dup_id)
        self.assertTrue(any("duplicate pattern id" in e for e in errs), f"Got: {errs}")

    def test_zero_import_time_disk_io(self) -> None:
        """
        Asserts importing grc_common, crypto_lib_scan, fips_profiles, and fips_discovery
        in a clean Python interpreter opens 0 files on disk.
        """
        script = (
            "import sys, builtins, io\n"
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r})\n"
            "opened = []\n"
            "orig_open = builtins.open\n"
            "def tracking_open(file, *args, **kwargs):\n"
            "    s = str(file)\n"
            "    if not s.endswith('.pyc') and '__pycache__' not in s:\n"
            "        opened.append(s)\n"
            "    return orig_open(file, *args, **kwargs)\n"
            "builtins.open = tracking_open\n"
            "io.open = tracking_open\n"
            "import grc_common, crypto_lib_scan, fips_profiles, fips_discovery\n"
            "import fips_profiles.base as fb\n"
            "assert fb._LOADED_PROFILE_PACKS is None, 'Packs should not load at import time'\n"
            "assert len(opened) == 0, f'Unexpected import-time disk I/O: {opened}'\n"
            "print('ZERO_IMPORT_IO_OK')\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Zero import-time disk I/O check failed:\nStderr: {res.stderr}\nStdout: {res.stdout}",
        )
        self.assertIn("ZERO_IMPORT_IO_OK", res.stdout)


# ==============================================================================
# 10. PROVENANCE HARDENING, --PROFILES-DIR & K3 STRICT CATALOG LOADING (Phase B2)
# ==============================================================================

class TestCatalogProvenanceAndStrictLoading(unittest.TestCase):
    """
    Validates Phase B Step B2 provenance integrity & strict catalog loading:
      - K3 strict `crypto_catalog.json` loading (`FIPSAssessmentEngine` + CLI exit 1, 0 deliverables).
      - Standalone `CryptoScan` (`strict=False`) fallback stderr warning & honest provenance.
      - `--profiles-dir` fail-fast validation (missing dir, missing required pack, corrupt/bad regex).
      - Custom external `--policy`, `--cmvp-catalog`, `--crypto-catalog`, and `--profiles-dir`
        provenance path accuracy (`engine.catalogs[*]["path"]` & `sha256`) and engine isolation.
    """

    def tearDown(self) -> None:
        reset_profile_packs_cache()

    def test_k3_strict_crypto_catalog_loading_engine_and_cli(self) -> None:
        """Asserts missing, corrupt, or wrong-shape crypto catalogs fail fast (exit 1, 0 files written)."""
        fips_script = SCRIPTS_DIR / "fips_discovery.py"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ws = tmp_path / "ws"
            ws.mkdir()
            (ws / "main.go").write_text('package main\nimport "crypto/md5"\n', encoding="utf-8")

            bad_cases: List[Tuple[str, Optional[str]]] = [
                ("missing.json", None),
                ("corrupt.json", "{not valid json"),
                ("empty_obj.json", "{}"),
                ("rules_list.json", json.dumps({"rules": []})),
                ("rules_empty.json", json.dumps({"rules": {}})),
                ("meta_only.json", json.dumps({"catalog_metadata": {"version": "1.0.0"}})),
                (
                    "bad_rule_regex.json",
                    json.dumps({"rules": {"openssl": {"patterns": ["[unclosed"]}}}),
                ),
            ]

            for idx, (fname, content) in enumerate(bad_cases):
                cat_path = tmp_path / fname
                if content is not None:
                    cat_path.write_text(content, encoding="utf-8")

                with self.assertRaises(ValueError, msg=f"Expected strict ValueError for {fname}"):
                    crypto_lib_scan.load_crypto_catalog(cat_path, strict=True)

                with self.assertRaises(ValueError, msg=f"Expected FIPSAssessmentEngine failure for {fname}"):
                    fips_discovery.FIPSAssessmentEngine(
                        workspace_root=ws,
                        crypto_catalog_path=cat_path,
                    )

                ev_dir = tmp_path / f"ev_k3_{idx}"
                res = subprocess.run(
                    [
                        sys.executable,
                        str(fips_script),
                        "-w",
                        str(ws),
                        "-e",
                        str(ev_dir),
                        "--crypto-catalog",
                        str(cat_path),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    res.returncode,
                    1,
                    f"CLI expected exit 1 for {fname}, got {res.returncode}: {res.stderr}",
                )
                self.assertIn("[FATAL]", res.stderr)
                written_files = list(ev_dir.iterdir()) if ev_dir.exists() else []
                self.assertEqual(
                    written_files,
                    [],
                    f"Expected 0 deliverables written on strict failure ({fname}), got {written_files}",
                )

    def test_k3_standalone_cryptoscan_fallback_warning_and_honest_provenance(self) -> None:
        """Asserts standalone CryptoScan warns on stderr and marks embedded fallback in JSON envelope."""
        crypto_script = SCRIPTS_DIR / "crypto_lib_scan.py"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ws = tmp_path / "ws"
            ws.mkdir()
            (ws / "requirements.txt").write_text("pycrypto==2.6.1\n", encoding="utf-8")
            corrupt_cat = tmp_path / "corrupt_crypto.json"
            corrupt_cat.write_text("{corrupt", encoding="utf-8")

            res = subprocess.run(
                [
                    sys.executable,
                    str(crypto_script),
                    "-w",
                    str(ws),
                    "-c",
                    str(corrupt_cat),
                    "-f",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"Standalone CryptoScan failed: {res.stderr}")
            self.assertIn("[WARN]", res.stderr)
            self.assertIn("Using embedded fallback catalog", res.stderr)
            envelope = json.loads(res.stdout)
            self.assertEqual(grc_common.validate_finding_envelope(envelope), [])
            cats = envelope["engine"]["catalogs"]
            self.assertEqual(len(cats), 1)
            self.assertEqual(cats[0]["path"], "<embedded:EMBEDDED_CRYPTO_CATALOG>")
            self.assertNotIn("sha256", cats[0])
            self.assertTrue(
                any("embedded fallback catalog" in lim for lim in envelope["scope"]["limitations"])
            )

    def test_profiles_dir_fail_fast_and_zero_deliverables_written(self) -> None:
        """Asserts invalid --profiles-dir (missing dir, empty dir, corrupt pack) exits 1 with 0 deliverables."""
        fips_script = SCRIPTS_DIR / "fips_discovery.py"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ws = tmp_path / "ws"
            ws.mkdir()
            (ws / "app.py").write_text("import hashlib\nhashlib.sha256(b'ok')\n", encoding="utf-8")

            missing_dir = tmp_path / "nonexistent_profiles"
            empty_dir = tmp_path / "empty_profiles"
            empty_dir.mkdir()

            corrupt_dir = tmp_path / "corrupt_profiles"
            corrupt_dir.mkdir()
            for pname in ("go.json", "java.json", "node.json"):
                (corrupt_dir / pname).write_text(
                    (DEFAULT_PROFILES_DIR / pname).read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
            (corrupt_dir / "go.json").write_text("{corrupt json", encoding="utf-8")

            for idx, bad_dir in enumerate((missing_dir, empty_dir, corrupt_dir)):
                ev_dir = tmp_path / f"ev_prof_{idx}"
                res = subprocess.run(
                    [
                        sys.executable,
                        str(fips_script),
                        "-w",
                        str(ws),
                        "-e",
                        str(ev_dir),
                        "--profiles-dir",
                        str(bad_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 1, f"Expected exit 1 for {bad_dir}: {res.stderr}")
                self.assertIn("[FATAL]", res.stderr)
                written_files = list(ev_dir.iterdir()) if ev_dir.exists() else []
                self.assertEqual(written_files, [])

    def test_custom_catalog_and_profiles_dir_real_path_provenance_and_isolation(self) -> None:
        """
        Verifies custom external --policy, --cmvp-catalog, --crypto-catalog, and --profiles-dir:
          1. Record REAL resolved custom paths (never hardcoded 'rules/...') and exact SHA-256 hashes
             in both `fips_findings.json` and `fips_provenance.json`.
          2. Isolate custom `profiles_dir` per `FIPSAssessmentEngine` instance without polluting
             the default in-repo profile packs.
        """
        fips_script = SCRIPTS_DIR / "fips_discovery.py"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp).resolve()
            ws = tmp_path / "ws"
            ws.mkdir()
            (ws / "custom.go").write_text(
                'package main\nfunc run() { CustomWeakMarker() }\n',
                encoding="utf-8",
            )

            ext_dir = tmp_path / "custom_rules"
            ext_profiles = ext_dir / "profiles"
            ext_profiles.mkdir(parents=True)

            # Copy & bump metadata versions so SHA-256 digests differ from in-repo defaults
            custom_policy = ext_dir / "org_policy.json"
            pol_data = json.loads((REPO_ROOT / "rules" / "fips_algorithm_policy.json").read_text(encoding="utf-8"))
            pol_data.setdefault("catalog_metadata", {})["version"] = "9.1.0"
            custom_policy.write_text(json.dumps(pol_data, indent=2), encoding="utf-8")

            custom_cmvp = ext_dir / "org_cmvp.json"
            cmvp_data = json.loads((REPO_ROOT / "rules" / "cmvp_catalog.json").read_text(encoding="utf-8"))
            cmvp_data["catalog_metadata"]["version"] = "9.2.0"
            custom_cmvp.write_text(json.dumps(cmvp_data, indent=2), encoding="utf-8")

            custom_crypto = ext_dir / "org_crypto.json"
            crypto_data = json.loads((REPO_ROOT / "rules" / "crypto_catalog.json").read_text(encoding="utf-8"))
            crypto_data["catalog_metadata"]["version"] = "9.3.0"
            custom_crypto.write_text(json.dumps(crypto_data, indent=2), encoding="utf-8")

            for pname in ("go.json", "java.json", "node.json"):
                pdata = json.loads((DEFAULT_PROFILES_DIR / pname).read_text(encoding="utf-8"))
                pdata["catalog_metadata"]["version"] = "9.4.0"
                if pname == "go.json":
                    pdata["asset_patterns"].append({
                        "id": "custom-weak-marker",
                        "regex": "\\bCustomWeakMarker\\s*\\(",
                        "asset_kind": "algorithm",
                        "name": "md5",
                        "api": "CustomWeakMarker",
                        "detection_method": "lexical",
                        "confidence": "HIGH",
                        "purpose": "hashing",
                    })
                (ext_profiles / pname).write_text(json.dumps(pdata, indent=2), encoding="utf-8")

            ev_dir = tmp_path / "ev_custom"
            res = subprocess.run(
                [
                    sys.executable,
                    str(fips_script),
                    "-w",
                    str(ws),
                    "-e",
                    str(ev_dir),
                    "--policy",
                    str(custom_policy),
                    "--cmvp-catalog",
                    str(custom_cmvp),
                    "--crypto-catalog",
                    str(custom_crypto),
                    "--profiles-dir",
                    str(ext_profiles),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"Custom catalog CLI run failed: {res.stderr}")

            findings_env = json.loads((ev_dir / "fips_findings.json").read_text(encoding="utf-8"))
            prov_env = json.loads((ev_dir / "fips_provenance.json").read_text(encoding="utf-8"))
            self.assertEqual(grc_common.validate_finding_envelope(findings_env), [])

            expected_files = [
                custom_policy,
                custom_cmvp,
                custom_crypto,
                ext_profiles / "go.json",
                ext_profiles / "java.json",
                ext_profiles / "node.json",
            ]
            expected_paths = [str(p.resolve()).replace("\\", "/") for p in expected_files]
            expected_shas = [grc_common.sha256_file(p) for p in expected_files]

            actual_cats = findings_env["engine"]["catalogs"]
            self.assertEqual(prov_env["catalogs"], actual_cats)
            self.assertEqual([c["path"] for c in actual_cats], expected_paths)
            self.assertEqual([c["sha256"] for c in actual_cats], expected_shas)
            self.assertTrue(all(not c["path"].startswith("rules/") for c in actual_cats))
            # Custom Go rule fired
            self.assertTrue(any(f["subject"]["name"] == "md5" for f in findings_env["findings"]))

            # Concurrent isolation: default engine does NOT fire custom-weak-marker and keeps repo-relative labels
            eng_custom = fips_discovery.FIPSAssessmentEngine(workspace_root=ws, profiles_dir=ext_profiles)
            eng_default = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            env_custom = eng_custom.run()
            env_default = eng_default.run()
            self.assertEqual(len(env_custom["findings"]), 1)
            self.assertEqual(len(env_default["findings"]), 0)
            self.assertEqual(
                [c["path"] for c in env_default["engine"]["catalogs"]],
                [
                    "rules/fips_algorithm_policy.json",
                    "rules/cmvp_catalog.json",
                    "rules/crypto_catalog.json",
                    "rules/profiles/go.json",
                    "rules/profiles/java.json",
                    "rules/profiles/node.json",
                ],
            )


# ==============================================================================
# 11. DEPLOY & MANIFEST HOOK TESTS (Phase B Step B3)
# ==============================================================================

class TestDeployAndManifestHooks(unittest.TestCase):
    """Validates Phase B Step B3 file-level deploy hooks and explicit manifest hooks."""

    def test_python_dockerfile_multiline_precedence_and_statelessness(self) -> None:
        """
        Verifies PythonProfile.scan_deploy_file:
          1. Multi-line backslash-continued Dockerfile installing system-linked
             cryptography wins over plain `pip install` in the same Dockerfile.
          2. Calling scan_deploy_file across two Dockerfiles on the SAME PythonProfile
             instance leaks zero state from the first file into the second.
          3. YAML deploy files are ignored by PythonProfile.
        """
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            # Multi-line backslash-continued Dockerfile where pip install appears AFTER system package
            (ws / "Dockerfile").write_text(
                "FROM registry.access.redhat.com/ubi9/python-312\n"
                "RUN dnf install -y \\\n"
                "    python3-cryptography && \\\n"
                "    dnf clean all\n"
                "RUN pip install --no-cache-dir flask\n",
                encoding="utf-8",
            )
            # Second Dockerfile in a subdirectory using only plain PyPI wheel install
            sub = ws / "worker"
            sub.mkdir()
            (sub / "Dockerfile").write_text(
                "FROM python:3.12-slim\n"
                "RUN pip3 install cryptography\n",
                encoding="utf-8",
            )

            scanner = fips_discovery.WorkspaceCryptoScanner(ws)
            scanner.scan()

            py_sigs = [
                s for s in scanner.config_signals
                if s["kind"] in (
                    SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
                    SignalKind.DOCKERFILE_PYTHON_PYPI_WHEEL,
                )
            ]
            by_path = {s["path"]: s for s in py_sigs}
            self.assertEqual(set(by_path.keys()), {"Dockerfile", "worker/Dockerfile"})
            self.assertEqual(by_path["Dockerfile"]["kind"], SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL)
            self.assertEqual(by_path["Dockerfile"]["line"], 2)
            self.assertEqual(by_path["Dockerfile"]["evidence_tag"], "Dockerfile:system-openssl-linked")
            # Zero cross-file leakage from root Dockerfile into worker/Dockerfile
            self.assertEqual(by_path["worker/Dockerfile"]["kind"], SignalKind.DOCKERFILE_PYTHON_PYPI_WHEEL)
            self.assertEqual(by_path["worker/Dockerfile"]["line"], 2)
            self.assertEqual(by_path["worker/Dockerfile"]["evidence_tag"], "worker/Dockerfile:pypi-wheel-install")

        # Direct profile test: --no-binary after pip install still wins; YAML ignored
        profile = PythonProfile()
        ctx1 = ScanContext(Path("/virtual"))
        profile.scan_deploy_file(
            ctx1,
            "dockerfile",
            "svc/Dockerfile",
            [
                (1, "FROM registry.access.redhat.com/ubi9/ubi-minimal"),
                (2, "RUN pip install -r requirements.txt"),
                (3, "RUN pip install --no-binary cryptography cryptography==42.0.5"),
            ],
        )
        self.assertEqual(len(ctx1.config_signals), 1)
        self.assertEqual(ctx1.config_signals[0]["kind"], SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL)
        self.assertEqual(ctx1.config_signals[0]["line"], 3)

        ctx2 = ScanContext(Path("/virtual"))
        profile.scan_deploy_file(
            ctx2,
            "dockerfile",
            "other/Dockerfile",
            [(1, "RUN pip install cryptography==42.0.5")],
        )
        self.assertEqual(len(ctx2.config_signals), 1)
        self.assertEqual(ctx2.config_signals[0]["kind"], SignalKind.DOCKERFILE_PYTHON_PYPI_WHEEL)

        ctx_yaml = ScanContext(Path("/virtual"))
        profile.scan_deploy_file(
            ctx_yaml,
            "yaml",
            "deploy.yaml",
            [(1, "command: pip install cryptography")],
        )
        self.assertEqual(ctx_yaml.config_signals, [])

    def test_go_deploy_file_dockerfile_and_yaml(self) -> None:
        """Verifies GoProfile.scan_deploy_file handles Dockerfile and YAML deploy signals cleanly."""
        profile = GoProfile()
        ctx_df = ScanContext(Path("/virtual"))
        profile.scan_deploy_file(
            ctx_df,
            "dockerfile",
            "go/Dockerfile",
            [
                (1, "FROM golang:1.24"),
                (2, "ENV GODEBUG=fips140=only"),
                (3, "ENV GODEBUG=fips140=off"),
                (4, "RUN GOEXPERIMENT=boringcrypto go build ./..."),
            ],
        )
        self.assertEqual(
            [(s["kind"], s["line"]) for s in ctx_df.config_signals],
            [
                (SignalKind.GO_FIPS_ENABLED, 2),
                (SignalKind.GO_FIPS_DISABLED, 3),
                (SignalKind.GO_BORINGCRYPTO_ENABLED, 4),
            ],
        )

        # YAML: ignores full-line comments and preserves raw line snippet for active lines
        ctx_yml = ScanContext(Path("/virtual"))
        profile.scan_deploy_file(
            ctx_yml,
            "yaml",
            "k8s/deploy.yaml",
            [
                (1, "# value: GODEBUG=fips140=only"),
                (2, "value: GODEBUG=fips140=only # enforce strict"),
            ],
        )
        self.assertEqual(len(ctx_yml.config_signals), 1)
        self.assertEqual(ctx_yml.config_signals[0]["kind"], SignalKind.GO_FIPS_ENABLED)
        self.assertEqual(ctx_yml.config_signals[0]["line"], 2)
        self.assertEqual(ctx_yml.config_signals[0]["snippet"], "value: GODEBUG=fips140=only # enforce strict")

    def test_node_deploy_file_dockerfile_and_yaml(self) -> None:
        """Verifies NodeProfile.scan_deploy_file separates --force-fips vs --enable-fips in Dockerfiles and YAML."""
        profile = NodeProfile()
        ctx = ScanContext(Path("/virtual"))
        profile.scan_deploy_file(
            ctx,
            "dockerfile",
            "portal/Dockerfile",
            [
                (1, 'CMD ["node", "--force-fips", "server.js"]'),
                (2, 'ENTRYPOINT ["node", "--enable-fips", "worker.js"]'),
                (3, 'RUN npm ci'),
            ],
        )
        self.assertEqual(len(ctx.config_signals), 2)
        self.assertEqual(
            [s["kind"] for s in ctx.config_signals],
            [SignalKind.NODE_FIPS_ENABLED, SignalKind.NODE_FIPS_MUTABLE_ENABLED],
        )
        self.assertEqual([s["line"] for s in ctx.config_signals], [1, 2])

        ctx_yml = ScanContext(Path("/virtual"))
        profile.scan_deploy_file(
            ctx_yml,
            "yaml",
            "deploy.yaml",
            [
                (1, 'args: ["--force-fips"]'),
                (2, 'NODE_OPTIONS: "--enable-fips" # mutable flag'),
                (3, '# args: ["--force-fips"]'),
            ],
        )
        self.assertEqual(
            [(s["kind"], s["line"]) for s in ctx_yml.config_signals],
            [
                (SignalKind.NODE_FIPS_ENABLED, 1),
                (SignalKind.NODE_FIPS_MUTABLE_ENABLED, 2),
            ],
        )

    def test_rust_manifest_hook_cargo_toml_and_no_manifest_double_count(self) -> None:
        """
        Verifies RustProfile.scan_manifest_file:
          1. Extracts Cargo `fips` features via TOML and regex fallback.
          2. Emits exact `rust_fips_feature` signal shape during WorkspaceCryptoScanner.scan().
          3. Does NOT double-count `surface_counts["manifests"]`, and `pip.conf` does NOT increment it.
          4. Preserves `FIPSAssessmentEngine.cargo_features` and avoids duplicate findings.
        """
        self.assertEqual(RustProfile.manifest_names, ("Cargo.toml",))

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
                '[dependencies]\n'
                'aws-lc-rs = { version = "1.9.3", features = ["bindgen", "fips"] }\n'
                'serde = { version = "1.0", features = ["fips"] }\n'
                'rustls = { version = "0.23", features = ["ring"] }\n\n'
                '[features]\n'
                'fips-tls = ["rustls/fips", "boring?/fips"]\n',
                encoding="utf-8",
            )
            (ws / "pip.conf").write_text("[global]\nno-binary = cryptography\n", encoding="utf-8")

            # Direct RustProfile.scan_manifest_file check
            ctx = ScanContext(ws)
            RustProfile().scan_manifest_file(ctx, ws / "Cargo.toml", "Cargo.toml", "Cargo.toml")
            by_tag = {s["evidence_tag"]: s for s in ctx.config_signals}
            self.assertEqual(
                set(by_tag.keys()),
                {"Cargo.toml:aws-lc-rs[fips]", "Cargo.toml:rustls[fips]", "Cargo.toml:boring[fips]"},
            )
            aws_sig = by_tag["Cargo.toml:aws-lc-rs[fips]"]
            self.assertEqual(aws_sig["kind"], SignalKind.RUST_FIPS_FEATURE)
            self.assertEqual(aws_sig["path"], "Cargo.toml")
            self.assertEqual(aws_sig["line"], 1)
            self.assertEqual(aws_sig["snippet"], "aws-lc-rs features = ['bindgen', 'fips']")

            # Regex fallback path (unparseable TOML)
            bad_toml = ws / "fallback_Cargo.toml"
            bad_toml.write_text(
                '[dependencies\naws-lc-rs = { version = "1.7.0", features = ["fips"] }\n',
                encoding="utf-8",
            )
            ctx_fb = ScanContext(ws)
            RustProfile().scan_manifest_file(ctx_fb, bad_toml, "sub/Cargo.toml", "Cargo.toml")
            self.assertEqual(len(ctx_fb.config_signals), 1)
            self.assertEqual(ctx_fb.config_signals[0]["evidence_tag"], "sub/Cargo.toml:aws-lc-rs[fips]")
            bad_toml.unlink()

            # End-to-end WorkspaceCryptoScanner & FIPSAssessmentEngine check
            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            env = eng.run()
            # Only Cargo.toml is counted as a manifest (not double-counted; pip.conf is not a manifest)
            self.assertEqual(eng.ws_scanner.surface_counts["manifests"], 1)
            # Engine still exposes cargo_features cleanly
            self.assertIn("fips", eng.cargo_features.get("aws-lc-rs", set()))
            # Exactly one finding per FIPS-enabled crate (no duplicate from old engine loop)
            rust_findings = [f for f in env["findings"] if f["rule_id"] == "fips-cfg:rust-fips-feature"]
            self.assertEqual(len(rust_findings), 3)

    def test_dispatch_deploy_and_manifest_helpers(self) -> None:
        """Verifies dispatch_deploy_file and dispatch_manifest_file route across registered profiles."""
        ctx = ScanContext(Path("/virtual"))
        dispatch_deploy_file(
            ctx,
            "dockerfile",
            "Dockerfile",
            [
                (1, "ENV GODEBUG=fips140=only"),
                (2, 'CMD ["node", "--force-fips", "app.js"]'),
                (3, "RUN dnf install -y python3-cryptography"),
            ],
        )
        kinds = [s["kind"] for s in ctx.config_signals]
        self.assertEqual(
            kinds,
            [
                SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL,
                SignalKind.GO_FIPS_ENABLED,
                SignalKind.NODE_FIPS_ENABLED,
            ],
        )

        # dispatch_manifest_file routes Cargo.toml to RustProfile and ignores non-matching manifests
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cargo = ws / "Cargo.toml"
            cargo.write_text(
                '[dependencies]\naws-lc-rs = { version = "1.7.0", features = ["fips"] }\n',
                encoding="utf-8",
            )
            pkg = ws / "package.json"
            pkg.write_text('{"name": "demo"}\n', encoding="utf-8")

            m_ctx = ScanContext(ws)
            dispatch_manifest_file(m_ctx, cargo, "Cargo.toml", "Cargo.toml")
            dispatch_manifest_file(m_ctx, pkg, "package.json", "package.json")
            self.assertEqual(len(m_ctx.config_signals), 1)
            self.assertEqual(m_ctx.config_signals[0]["kind"], SignalKind.RUST_FIPS_FEATURE)


# ==============================================================================
# 12. CENTRALIZED SIGNAL OWNERSHIP & EVALUATION API TESTS (Phase B Step B3b)
# ==============================================================================

class TestSignalOwnershipAndEvaluationAPI(unittest.TestCase):
    """Validates Phase B Step B3b signal ownership invariants, AST audit, and EvaluationAPI."""

    def _resolve_ast_kind_expr(self, node: ast.AST, source_label: str) -> List[str]:
        """Recursively resolves string literals, SignalKind.<ATTR>, and IfExp in `"kind"` AST values."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "SignalKind"
        ):
            val = getattr(SignalKind, node.attr, None)
            self.assertIsInstance(
                val,
                str,
                f"Unknown SignalKind attribute {node.attr!r} at {source_label}",
            )
            return [val]
        if isinstance(node, ast.IfExp):
            return (
                self._resolve_ast_kind_expr(node.body, source_label)
                + self._resolve_ast_kind_expr(node.orelse, source_label)
            )
        self.fail(
            f"Unresolvable dynamic signal 'kind' AST expression ({type(node).__name__}) at {source_label}"
        )
        return []

    def test_signal_kind_registry_exhaustive_and_disjoint(self) -> None:
        """Asserts every SignalKind constant belongs to exactly one owner (CORE_SIGNAL_KINDS XOR SIGNAL_OWNER)."""
        all_kinds = SignalKind.all_kinds()
        profile_kinds = frozenset(SIGNAL_OWNER.keys())

        # Disjoint & exhaustive partition of SignalKind
        self.assertEqual(CORE_SIGNAL_KINDS & profile_kinds, frozenset())
        self.assertEqual(CORE_SIGNAL_KINDS | profile_kinds, all_kinds)

        # Every profile's declared signal_kinds maps back to that exact profile instance
        for profile in PROFILES:
            for kind in profile.signal_kinds:
                self.assertIs(profile_for_signal(kind), profile)

        # NativeProfile owns zero signals (its emitted OpenSSL signals belong to core)
        native = next(p for p in PROFILES if p.name == "native")
        self.assertEqual(native.signal_kinds, frozenset())
        for core_kind in CORE_SIGNAL_KINDS:
            self.assertIsNone(profile_for_signal(core_kind))

        # SIGNAL_OWNER registry is immutable
        with self.assertRaises(TypeError):
            SIGNAL_OWNER["injected_signal"] = native  # type: ignore[index]

        # Registry builder fails fast on core overlap or duplicate profile ownership
        class _BadCoreClaim(LanguageProfile):
            name = "bad_core"
            signal_kinds = frozenset({SignalKind.KERNEL_FIPS_ENABLED})

        with self.assertRaises(ValueError):
            fips_profiles._build_signal_owner_registry((_BadCoreClaim(),))

        class _DupA(LanguageProfile):
            name = "dup_a"
            signal_kinds = frozenset({SignalKind.GO_FIPS_ENABLED})

        class _DupB(LanguageProfile):
            name = "dup_b"
            signal_kinds = frozenset({SignalKind.GO_FIPS_ENABLED})

        with self.assertRaises(ValueError):
            fips_profiles._build_signal_owner_registry((_DupA(), _DupB()))

    def test_ast_all_emitted_config_signals_have_single_valid_owner(self) -> None:
        """
        Parses AST of scripts/fips_discovery.py, scripts/fips_workspace.py, and all
        scripts/fips_profiles/*.py, extracting every `config_signals.append({...})`
        `"kind"` value (string literals, SignalKind.<ATTR>, and ternaries) and asserting
        exact 1-to-1 ownership.
        """
        scan_files = [
            SCRIPTS_DIR / "fips_discovery.py",
            SCRIPTS_DIR / "fips_workspace.py",
        ] + sorted(
            (SCRIPTS_DIR / "fips_profiles").glob("*.py")
        )
        emitted_all: Set[str] = set()
        native_emitted: Set[str] = set()
        append_sites = 0

        for py_file in scan_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            rel_name = str(py_file.relative_to(REPO_ROOT))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if not (isinstance(node.func, ast.Attribute) and node.func.attr == "append"):
                    continue
                target = node.func.value
                is_config_signals = (
                    (isinstance(target, ast.Attribute) and target.attr == "config_signals")
                    or (isinstance(target, ast.Name) and target.id == "config_signals")
                )
                if not is_config_signals:
                    continue
                append_sites += 1
                self.assertTrue(
                    node.args and isinstance(node.args[0], ast.Dict),
                    f"Expected dict literal in config_signals.append at {rel_name}:{node.lineno}",
                )
                dict_node = node.args[0]
                kind_expr = None
                for k_node, v_node in zip(dict_node.keys, dict_node.values):
                    if isinstance(k_node, ast.Constant) and k_node.value == "kind":
                        kind_expr = v_node
                        break
                self.assertIsNotNone(
                    kind_expr,
                    f"Missing 'kind' key in config_signals.append at {rel_name}:{node.lineno}",
                )
                assert kind_expr is not None
                resolved_kinds = self._resolve_ast_kind_expr(
                    kind_expr, f"{rel_name}:{node.lineno}"
                )
                for kind in resolved_kinds:
                    emitted_all.add(kind)
                    if py_file.name == "native.py":
                        native_emitted.add(kind)
                    in_core = kind in CORE_SIGNAL_KINDS
                    in_profiles = kind in SIGNAL_OWNER
                    self.assertTrue(
                        in_core ^ in_profiles,
                        f"Signal kind {kind!r} at {rel_name}:{node.lineno} must have exactly one owner "
                        f"(core={in_core}, profile={in_profiles})",
                    )

        self.assertGreater(append_sites, 0)
        # Every declared SignalKind constant is actually emitted in the codebase
        self.assertEqual(emitted_all, SignalKind.all_kinds())
        # Every signal emitted in native.py belongs to CORE_SIGNAL_KINDS
        self.assertTrue(native_emitted)
        self.assertTrue(native_emitted.issubset(CORE_SIGNAL_KINDS))

    def test_unknown_signal_kind_raises_value_error_in_engine_and_profiles(self) -> None:
        """Asserts unowned/typo'd config signal kinds raise ValueError instead of failing silently."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            eng.ws_scanner.config_signals.append({
                "kind": "totally_unknown_signal_kind",
                "path": "app.py",
                "line": 1,
                "snippet": "invalid",
            })
            with self.assertRaises(ValueError) as cm:
                eng._evaluate_config_signals()
            self.assertIn("totally_unknown_signal_kind", str(cm.exception))

        api = EvaluationAPI(
            policy={},
            cmvp_catalog={},
            record_mode_flag_fn=lambda f, t, p="": None,
            add_finding_fn=lambda **kw: None,
            has_mode_flag_fn=lambda f, p="": False,
        )
        for profile in PROFILES:
            if not profile.signal_kinds:
                continue
            with self.assertRaises(ValueError):
                profile.evaluate_signal(api, {"kind": "unowned_signal_kind", "path": "x", "line": 1})

    def test_evaluation_api_readonly_catalogs_and_mode_flag_scoping(self) -> None:
        """Asserts EvaluationAPI enforces read-only policy/cmvp_catalog views and scoped has_mode_flag."""
        api = EvaluationAPI(
            policy={"hash_algorithms": {"approved": ["sha256"]}},
            cmvp_catalog={"certificates": {"5247": {"status": "Active"}}},
            record_mode_flag_fn=lambda f, t, p="": None,
            add_finding_fn=lambda **kw: None,
            has_mode_flag_fn=lambda f, p="": f == "java_fips_enabled",
        )
        self.assertEqual(api.policy["hash_algorithms"]["approved"], ["sha256"])
        self.assertEqual(api.cmvp_catalog["certificates"]["5247"]["status"], "Active")

        with self.assertRaises(TypeError):
            api.policy["tampered"] = True  # type: ignore[index]
        with self.assertRaises(TypeError):
            api.cmvp_catalog["tampered"] = True  # type: ignore[index]
        with self.assertRaises(AttributeError):
            api.policy = {}  # type: ignore[misc]
        with self.assertRaises(AttributeError):
            api.cmvp_catalog = {}  # type: ignore[misc]

        # Engine _has_mode_flag supports both workspace-wide and component-scoped queries
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            eng._record_mode_flag("java_fips_enabled", "svc-a/java.security:1", path="svc-a/java.security")
            self.assertTrue(eng._has_mode_flag("java_fips_enabled"))
            self.assertTrue(eng._has_mode_flag("java_fips_enabled", path="svc-a/pom.xml"))
            self.assertFalse(eng._has_mode_flag("java_fips_enabled", path="svc-b/pom.xml"))
            self.assertFalse(eng._has_mode_flag("go_fips_enabled"))

    def test_conflicting_mode_flags_declarative_mapping(self) -> None:
        """Asserts CONFLICTING_MODE_FLAGS is read-only and declares the OpenSSL and Java conflict pairs."""
        self.assertEqual(
            dict(CONFLICTING_MODE_FLAGS),
            {
                SignalKind.OPENSSL_FIPS_ENABLED: SignalKind.OPENSSL_FIPS_DISABLED,
                SignalKind.JAVA_FIPS_ENABLED: SignalKind.JAVA_FIPS_DISABLED,
            },
        )
        with self.assertRaises(TypeError):
            CONFLICTING_MODE_FLAGS["foo"] = "bar"  # type: ignore[index]


# ==============================================================================
# 13. SCHEMA 1.1.0, HISTORICAL (K2/R5), LANGUAGES ASSESSED & MANDATORY R2 (Step B4)
# ==============================================================================

class TestSchema110HistoricalLanguagesAndR2(unittest.TestCase):
    """Validates Phase B Step B4: Schema 1.1.0, HISTORICAL fips_status, scope.languages, and R2."""

    def test_schema_110_scope_languages_and_historical_validation(self) -> None:
        """Verifies rules/finding_schema.json v1.1.0, stale draft removal, and strict validator checks."""
        schema = json.loads((REPO_ROOT / "rules" / "finding_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["$id"], "https://grc-xmini.local/schemas/finding/1.1.0")
        self.assertIn("HISTORICAL", schema["$defs"]["fips_extension"]["properties"]["fips_status"]["enum"])
        self.assertIn("HISTORICAL", grc_common.VALID_FIPS_STATUSES)
        self.assertIn("languages", schema["properties"]["scope"]["properties"])
        self.assertFalse(schema["properties"]["scope"]["properties"]["languages"]["items"]["additionalProperties"])

        # Stale draft copy removed
        self.assertFalse((REPO_ROOT / "security-reviews" / "finding_schema.json").exists())

        # Valid v1.1.0 envelope with scope.languages and HISTORICAL passes cleanly
        base_env: Dict[str, Any] = {
            "schema_version": "1.1.0",
            "engine": {"name": "FIPSDiscovery", "version": "1.6.0"},
            "generated_at": "2026-11-22T00:00:00Z",
            "scope": {
                "assessed_controls": ["SC-13"],
                "languages": [
                    {
                        "language": "java",
                        "files_inspected": 1,
                        "approved_mode_evidence": ["java.security:1"],
                        "cmvp_status_note": "bc-fips 1.0.2.5 -> #3673 (FIPS 140-2 HISTORICAL)",
                        "counts": {
                            "FAIL": 1,
                            "WARN": 0,
                            "NEEDS_REVIEW": 0,
                            "CANNOT_DETERMINE_STATICALLY": 0,
                            "PASS": 0,
                        },
                    }
                ],
            },
            "findings": [
                {
                    "finding_id": "fipsdisc-1234567890abcdef",
                    "rule_id": "fips-cmvp:bc-fips-1x",
                    "aoc": {"id": "AOC-09", "title": "Crypto Dependencies"},
                    "controls": ["SC-13"],
                    "determination": "FAIL",
                    "determination_detail": "FAIL_HISTORICAL_CERT",
                    "severity": "HIGH",
                    "subject": {"kind": "module", "name": "bc-fips", "version": "1.0.2.5", "ecosystem": "maven"},
                    "location": {"kind": "manifest", "path": "pom.xml"},
                    "detection": {"method": "manifest", "confidence": "HIGH"},
                    "title": "Historical FIPS 140-2 module certificate only: bc-fips (1.0.2.5)",
                    "message": "Maps only to Historical FIPS 140-2 cert #3673.",
                    "remediation": "Upgrade to bc-fips 2.0.0+.",
                    "extensions": {
                        "fips": {
                            "fips_status": "HISTORICAL",
                            "cmvp_cert": "3673",
                            "cert_standard": "FIPS 140-2",
                            "cert_status": "Historical",
                        }
                    },
                }
            ],
        }
        self.assertEqual(grc_common.validate_finding_envelope(base_env), [])

        # Reject unexpected field in scope.languages[0]
        bad_extra = json.loads(json.dumps(base_env))
        bad_extra["scope"]["languages"][0]["unexpected_field"] = True
        self.assertTrue(any("Unexpected scope.languages[0]" in e for e in grc_common.validate_finding_envelope(bad_extra)))

        # Reject boolean or negative counts / files_inspected
        bad_bool = json.loads(json.dumps(base_env))
        bad_bool["scope"]["languages"][0]["files_inspected"] = True
        self.assertTrue(any("files_inspected" in e for e in grc_common.validate_finding_envelope(bad_bool)))

        bad_cnt = json.loads(json.dumps(base_env))
        bad_cnt["scope"]["languages"][0]["counts"]["EXTRA"] = 0
        self.assertTrue(any("counts" in e for e in grc_common.validate_finding_envelope(bad_cnt)))

        # Reject invalid fips_status
        bad_stat = json.loads(json.dumps(base_env))
        bad_stat["findings"][0]["extensions"]["fips"]["fips_status"] = "DEPRECATED_LEGACY"
        self.assertTrue(any("fips_status" in e for e in grc_common.validate_finding_envelope(bad_stat)))

    def test_k2_r5_historical_fips_status_in_cryptoscan_and_fips_discovery(self) -> None:
        """Verifies K2/R5: bc-fips 1.0.2.5 and OpenSSL 1.x emit HISTORICAL (never CAPABLE_IF_CONFIGURED)."""
        cat = crypto_lib_scan.load_crypto_catalog(REPO_ROOT / "rules" / "crypto_catalog.json", strict=True)
        c_scanner = crypto_lib_scan.CryptoScanner(cat)
        c_findings = c_scanner.evaluate([("bc-fips", "1.0.2.5", "signer/pom.xml", "java")])
        self.assertEqual(len(c_findings), 1)
        self.assertEqual(c_findings[0].status, "FAIL_HISTORICAL_FIPS")
        self.assertEqual(c_findings[0].fips_status, "HISTORICAL")

        term_txt = crypto_lib_scan.CryptoReporter.to_terminal(c_findings, "/tmp/ws")
        self.assertIn("FAIL_HISTORICAL_FIPS (FIPS: HISTORICAL)", term_txt)
        self.assertNotIn("CAPABLE_IF_CONFIGURED", term_txt)

        c_env = json.loads(crypto_lib_scan.CryptoReporter.to_json(c_findings, "/tmp/ws"))
        self.assertEqual(c_env["schema_version"], "1.1.0")
        self.assertEqual(grc_common.validate_finding_envelope(c_env), [])
        hist_c = [f for f in c_env["findings"] if f.get("determination_detail") == "FAIL_HISTORICAL_CERT"]
        self.assertEqual(len(hist_c), 1)
        self.assertEqual(hist_c[0]["extensions"]["fips"]["fips_status"], "HISTORICAL")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ev = Path(tmp) / "ev"
            ws.mkdir()
            (ws / "pom.xml").write_text(
                "<project><dependencies><dependency>"
                "<groupId>org.bouncycastle</groupId>"
                "<artifactId>bc-fips</artifactId>"
                "<version>1.0.2.5</version>"
                "</dependency></dependencies></project>\n",
                encoding="utf-8",
            )
            (ws / "libcrypto.so.1.1").write_bytes(b"stub")

            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            f_env = eng.run()
            self.assertEqual(f_env["schema_version"], "1.1.0")
            self.assertEqual(grc_common.validate_finding_envelope(f_env), [])

            hist_f = [f for f in f_env["findings"] if f.get("determination_detail") == "FAIL_HISTORICAL_CERT"]
            self.assertEqual(len(hist_f), 2)
            for hf in hist_f:
                self.assertEqual(hf["extensions"]["fips"]["fips_status"], "HISTORICAL")

            # Reporter ingests both v1.1.0 envelopes cleanly
            eng.write_deliverables(ev)
            (ev / "crypto_findings.json").write_text(json.dumps(c_env, indent=2), encoding="utf-8")
            rep = grc_reporter.GRCComplianceReporter(evidence_dir=ev, workspace_dir=ws)
            rep.run(write_files=True)
            pkg = json.loads((ev / "scr_scn_package.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(pkg["findings"]), 2)

    def test_per_language_scope_markdown_and_terminal_rendering(self) -> None:
        """Verifies profile_file_counts, scope.languages, ### Languages Assessed markdown, and terminal preview."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "app.py").write_text("import hashlib\nhashlib.sha256(b'ok')\n", encoding="utf-8")
            (ws / "main.go").write_text('//go:debug fips140=only\npackage main\nimport "crypto/sha256"\nvar _ = sha256.New\n', encoding="utf-8")
            (ws / "Signer.java").write_text('import java.security.MessageDigest;\nclass S { void f() throws Exception { MessageDigest.getInstance("SHA-256"); } }\n', encoding="utf-8")
            (ws / "pom.xml").write_text(
                "<project><dependencies><dependency>"
                "<groupId>org.bouncycastle</groupId><artifactId>bc-fips</artifactId><version>1.0.2.5</version>"
                "</dependency></dependencies></project>\n",
                encoding="utf-8",
            )

            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            env = eng.run()
            self.assertEqual(eng.ws_scanner.profile_file_counts["python"], 1)
            self.assertEqual(eng.ws_scanner.profile_file_counts["go"], 1)
            self.assertEqual(eng.ws_scanner.profile_file_counts["java"], 1)
            self.assertEqual(eng.ws_scanner.profile_file_counts["rust"], 0)

            langs = env["scope"]["languages"]
            self.assertEqual([item["language"] for item in langs], ["python", "go", "java"])
            by_lang = {item["language"]: item for item in langs}
            self.assertIn("HISTORICAL", by_lang["java"]["cmvp_status_note"])
            self.assertEqual(by_lang["go"]["approved_mode_evidence"], ["main.go:1"])

            md = eng.build_assessment_markdown()
            self.assertIn("### Languages Assessed", md)
            self.assertIn("| `java` | `1` |", md)
            self.assertIn("bc-fips 1.0.2.5 -> #3673 (FIPS 140-2 HISTORICAL)", md)

            term = eng.build_terminal_preview(dry_run=True)
            self.assertIn("Languages Assessed:", term)
            self.assertIn("python   files=1", term)
            self.assertIn("go       files=1", term)
            self.assertIn("java     files=1", term)

    def test_r2_refuses_to_write_or_seal_empty_and_non_assessable_workspaces(self) -> None:
        """Verifies mandatory R2: refuses to write/seal on 0 assessable files unless --allow-empty is passed."""
        fips_script = SCRIPTS_DIR / "fips_discovery.py"
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)

            # 1. Completely empty workspace (0 files total) without --allow-empty
            empty_ws = tdir / "empty_ws"
            empty_ws.mkdir()
            ev_empty_blocked = tdir / "ev_empty_blocked"
            res_empty = subprocess.run(
                [sys.executable, str(fips_script), "-w", str(empty_ws), "-e", str(ev_empty_blocked)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_empty.returncode, 2)
            self.assertIn("is empty (0 files found)", res_empty.stderr)
            self.assertIn("--allow-empty", res_empty.stderr)
            self.assertFalse(ev_empty_blocked.exists(), "R2 must not create/seal evidence dir on empty workspace")

            # 2. Populated workspace with 0 assessable crypto/config files without --allow-empty
            non_assess_ws = tdir / "non_assess_ws"
            non_assess_ws.mkdir()
            (non_assess_ws / "README.md").write_text("# Docs\n", encoding="utf-8")
            (non_assess_ws / "notes.txt").write_text("plain text\n", encoding="utf-8")
            (non_assess_ws / "image.png").write_bytes(b"\x89PNG\r\n")
            ev_non_assess_blocked = tdir / "ev_non_assess_blocked"
            res_non = subprocess.run(
                [sys.executable, str(fips_script), "-w", str(non_assess_ws), "-e", str(ev_non_assess_blocked)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_non.returncode, 2)
            self.assertIn("0 assessable files among 3 total workspace files", res_non.stderr)
            self.assertIn("--allow-empty", res_non.stderr)
            self.assertFalse(ev_non_assess_blocked.exists(), "R2 must not create/seal evidence dir on non-assessable workspace")

            # 3. Single-file -o output also blocked without --allow-empty
            out_json = tdir / "blocked.json"
            res_out = subprocess.run(
                [sys.executable, str(fips_script), "-w", str(non_assess_ws), "-f", "json", "-o", str(out_json)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_out.returncode, 2)
            self.assertFalse(out_json.exists())

            # 4. With --allow-empty, populated non-assessable workspace writes/seals cleanly and exits 0
            ev_allowed = tdir / "ev_non_assess_allowed"
            res_ok = subprocess.run(
                [sys.executable, str(fips_script), "-w", str(non_assess_ws), "-e", str(ev_allowed), "--allow-empty"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertTrue((ev_allowed / "sha256sum").is_file())
            self.assertTrue((ev_allowed / "fips_findings.json").is_file())
            env_allowed = json.loads((ev_allowed / "fips_findings.json").read_text(encoding="utf-8"))
            self.assertEqual(env_allowed["scope"]["files_inspected"]["total"], 0)
            self.assertEqual(env_allowed["scope"]["files_inspected"]["workspace_files_total"], 3)
            self.assertEqual(env_allowed["scope"]["languages"], [])

            rep = grc_reporter.GRCComplianceReporter(evidence_dir=ev_allowed, workspace_dir=non_assess_ws)
            rep.run(write_files=True)
            pkg = json.loads((ev_allowed / "scr_scn_package.json").read_text(encoding="utf-8"))
            self.assertEqual(pkg["summary"]["overall_status"], "NOT_ASSESSED")


# ==============================================================================
# 14. GO PROFILE B5.1 STRICTNESS, go.mod < 1.24, GOFIPS140 & CMVP #5247 TESTS
# ==============================================================================

class TestGoProfileB51StrictnessAndCMVP5247(unittest.TestCase):
    """Validates Phase B Step B5.1 Go profile rules and NIST CMVP #5247 linkage."""

    def test_fips140_on_downgraded_to_needs_review_while_only_passes_with_5247(self) -> None:
        """Must-Fix False-PASS #1: fips140=on emits NEEDS_REVIEW (never PASS); fips140=only emits PASS + #5247."""
        with tempfile.TemporaryDirectory() as tmp:
            ws_on = Path(tmp) / "ws_on"
            ws_on.mkdir()
            (ws_on / "go.mod").write_text("module example.com/on\n\ngo 1.24\n", encoding="utf-8")
            (ws_on / "main.go").write_text(
                '//go:debug fips140=on\npackage main\nimport "crypto/sha256"\nvar _ = sha256.New\n',
                encoding="utf-8",
            )
            (ws_on / "Dockerfile").write_text(
                "FROM golang:1.24\nENV GODEBUG=fips140=on\n",
                encoding="utf-8",
            )
            (ws_on / "deploy.yaml").write_text(
                "env: GODEBUG=fips140=on\n",
                encoding="utf-8",
            )
            eng_on = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_on)
            env_on = eng_on.run()
            self.assertEqual(grc_common.validate_finding_envelope(env_on), [])

            perm = [f for f in env_on["findings"] if f["rule_id"] == "fips-cfg:go-fips-permissive-on"]
            self.assertEqual(len(perm), 3)
            self.assertTrue(all(f["determination"] == "NEEDS_REVIEW" for f in perm))
            self.assertFalse(any(f["rule_id"] == "fips-cfg:go-fips-enabled" for f in env_on["findings"]))
            self.assertNotIn("go_fips_enabled", eng_on.mode_flags)

            ws_only = Path(tmp) / "ws_only"
            ws_only.mkdir()
            (ws_only / "go.mod").write_text("module example.com/only\n\ngo 1.24\n", encoding="utf-8")
            (ws_only / "main.go").write_text(
                '//go:debug fips140=only\npackage main\nimport "crypto/sha256"\nvar _ = sha256.New\n',
                encoding="utf-8",
            )
            eng_only = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_only)
            env_only = eng_only.run()
            self.assertEqual(grc_common.validate_finding_envelope(env_only), [])

            strict = [f for f in env_only["findings"] if f["rule_id"] == "fips-cfg:go-fips-enabled"]
            self.assertEqual(len(strict), 1)
            self.assertEqual(strict[0]["determination"], "PASS")
            fips_ext = strict[0]["extensions"]["fips"]
            self.assertEqual(fips_ext["cmvp_cert"], "5247")
            self.assertEqual(fips_ext["cert_standard"], "FIPS 140-3")
            self.assertEqual(fips_ext["cert_status"], "Active")
            self.assertEqual(fips_ext["module_name"], "Go Cryptographic Module")
            # Unpinned GOFIPS140 carries version/OE alignment caveat in finding & scope.limitations
            self.assertIn("GOFIPS140=v1.0.0", strict[0]["message"])
            self.assertTrue(any("#5247" in lim for lim in env_only["scope"]["limitations"]))

            # Non-Go workspace should NOT receive the Go #5247 static limitation
            ws_py = Path(tmp) / "ws_py"
            ws_py.mkdir()
            (ws_py / "app.py").write_text("import hashlib\nhashlib.sha256(b'ok')\n", encoding="utf-8")
            env_py = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_py).run()
            self.assertFalse(any("#5247" in lim for lim in env_py["scope"]["limitations"]))

    def test_go_mod_below_1_24_check_order_independent_and_scoped(self) -> None:
        """Verifies go.mod < 1.24 fails ONLY when paired with Go native fips140/GOFIPS140 in scope."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. go 1.22 + //go:debug fips140=only + GOFIPS140=v1.0.0 -> FAIL, ZERO contradictory #5247 PASS
            ws1 = Path(tmp) / "ws_legacy_fips"
            (ws1 / "z_cmd").mkdir(parents=True)
            (ws1 / "go.mod").write_text("module example.com/legacy\n\ngo 1.22.4\n", encoding="utf-8")
            (ws1 / "z_cmd" / "main.go").write_text("//go:debug fips140=only\npackage main\n", encoding="utf-8")
            (ws1 / "Dockerfile").write_text(
                "FROM golang:1.22\nENV GOFIPS140=v1.0.0\nENV GODEBUG=fips140=only\n",
                encoding="utf-8",
            )
            eng1 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws1)
            env1 = eng1.run()
            self.assertEqual(grc_common.validate_finding_envelope(env1), [])
            mod_fails1 = [f for f in env1["findings"] if f["rule_id"] == "fips-cfg:go-mod-below-1-24"]
            self.assertEqual(len(mod_fails1), 1)
            self.assertEqual(mod_fails1[0]["determination"], "FAIL")
            self.assertEqual(mod_fails1[0]["severity"], "HIGH")
            self.assertEqual(mod_fails1[0]["location"]["path"], "go.mod")
            self.assertEqual([f for f in env1["findings"] if f["determination"] == "PASS"], [])
            self.assertNotIn(SignalKind.GO_FIPS_ENABLED, eng1.mode_flags)
            self.assertNotIn(SignalKind.GO_FIPS140_BUILD_VALIDATED, eng1.mode_flags)

            # 2. Reverse order: a_cmd/main.go visited BEFORE z_mod/go.mod -> still FAIL (order-independent)
            ws2 = Path(tmp) / "ws_reverse_order"
            (ws2 / "a_svc").mkdir(parents=True)
            (ws2 / "a_svc" / "a_main.go").write_text("//go:debug fips140=on\npackage main\n", encoding="utf-8")
            (ws2 / "a_svc" / "go.mod").write_text("module example.com/rev\n\ngo 1.23\n", encoding="utf-8")
            env2 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws2).run()
            self.assertTrue(any(f["rule_id"] == "fips-cfg:go-mod-below-1-24" for f in env2["findings"]))

            # 3. go 1.22 WITHOUT any fips140 / GOFIPS140 setting -> NO spurious fail
            ws3 = Path(tmp) / "ws_legacy_nofips"
            ws3.mkdir()
            (ws3 / "go.mod").write_text("module example.com/nofips\n\ngo 1.22\n", encoding="utf-8")
            (ws3 / "main.go").write_text('package main\nimport "crypto/sha256"\nvar _ = sha256.New\n', encoding="utf-8")
            env3 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws3).run()
            self.assertFalse(any(f["rule_id"] == "fips-cfg:go-mod-below-1-24" for f in env3["findings"]))

            # 4. go 1.24 (with commented-out // go 1.20 above it) + fips140=only -> NO fail
            ws4 = Path(tmp) / "ws_124"
            ws4.mkdir()
            (ws4 / "go.mod").write_text("module example.com/ok\n// go 1.20\ngo 1.24\n", encoding="utf-8")
            (ws4 / "main.go").write_text("//go:debug fips140=only\npackage main\n", encoding="utf-8")
            env4 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws4).run()
            self.assertFalse(any(f["rule_id"] == "fips-cfg:go-mod-below-1-24" for f in env4["findings"]))

            # 5. Component isolation: sibling svc-b fips140=only must NOT trigger fail on svc-a/go.mod (1.22)
            ws5 = Path(tmp) / "ws_monorepo"
            (ws5 / "svc-a").mkdir(parents=True)
            (ws5 / "svc-b").mkdir(parents=True)
            (ws5 / "svc-a" / "go.mod").write_text("module example.com/a\n\ngo 1.22\n", encoding="utf-8")
            (ws5 / "svc-b" / "go.mod").write_text("module example.com/b\n\ngo 1.24\n", encoding="utf-8")
            (ws5 / "svc-b" / "main.go").write_text("//go:debug fips140=only\npackage main\n", encoding="utf-8")
            env5 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws5).run()
            self.assertFalse(any(f["rule_id"] == "fips-cfg:go-mod-below-1-24" for f in env5["findings"]))

    def test_gofips140_build_versions_in_dockerfile_and_yaml(self) -> None:
        """Verifies GOFIPS140=v1.0.0/certified/latest/off handling with and without fips140=only."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. GOFIPS140=v1.0.0 + fips140=only -> PASS citing #5247
            ws_pin = Path(tmp) / "ws_pin"
            ws_pin.mkdir()
            (ws_pin / "go.mod").write_text("module example.com/pin\n\ngo 1.24\n", encoding="utf-8")
            (ws_pin / "Dockerfile").write_text(
                "FROM golang:1.24\nENV GOFIPS140=v1.0.0\nENV GODEBUG=fips140=only\n",
                encoding="utf-8",
            )
            env_pin = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_pin).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_pin), [])
            pin_hits = [f for f in env_pin["findings"] if f["rule_id"] == "fips-cfg:go-fips140-build-validated"]
            self.assertEqual(len(pin_hits), 1)
            self.assertEqual(pin_hits[0]["determination"], "PASS")
            self.assertEqual(pin_hits[0]["extensions"]["fips"]["cmvp_cert"], "5247")

            # 2. GOFIPS140=certified in YAML + //go:debug fips140=only -> PASS citing #5247
            ws_cert = Path(tmp) / "ws_cert"
            ws_cert.mkdir()
            (ws_cert / "build.yaml").write_text('env:\n  GOFIPS140: "certified"\n', encoding="utf-8")
            (ws_cert / "main.go").write_text("//go:debug fips140=only\npackage main\n", encoding="utf-8")
            env_cert = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_cert).run()
            self.assertTrue(
                any(
                    f["rule_id"] == "fips-cfg:go-fips140-build-validated" and f["determination"] == "PASS"
                    for f in env_cert["findings"]
                )
            )

            # 3. GOFIPS140=v1.0.0 WITHOUT fips140=only -> NEEDS_REVIEW (build-time intent only)
            ws_no_only = Path(tmp) / "ws_no_only"
            ws_no_only.mkdir()
            (ws_no_only / "Dockerfile").write_text("FROM golang:1.24\nENV GOFIPS140=v1.0.0\n", encoding="utf-8")
            env_no_only = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_no_only).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_no_only), [])
            no_only_hits = [f for f in env_no_only["findings"] if f["rule_id"] == "fips-cfg:go-fips140-without-only"]
            self.assertEqual(len(no_only_hits), 1)
            self.assertEqual(no_only_hits[0]["determination"], "NEEDS_REVIEW")

            # 4. GOFIPS140=latest and GOFIPS140=v2.0.0-rc1 -> NEEDS_REVIEW even with fips140=only
            ws_unval = Path(tmp) / "ws_unval"
            ws_unval.mkdir()
            (ws_unval / "Dockerfile").write_text(
                "FROM golang:1.24\nENV GOFIPS140=latest\nENV GODEBUG=fips140=only\n",
                encoding="utf-8",
            )
            (ws_unval / "ci.yaml").write_text("GOFIPS140: v2.0.0-rc1\n", encoding="utf-8")
            env_unval = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_unval).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_unval), [])
            unval_hits = [f for f in env_unval["findings"] if f["rule_id"] == "fips-cfg:go-fips140-build-unvalidated"]
            self.assertEqual(len(unval_hits), 2)
            self.assertTrue(all(f["determination"] == "NEEDS_REVIEW" for f in unval_hits))

            # 5. GOFIPS140=off -> FAIL
            ws_off = Path(tmp) / "ws_off"
            ws_off.mkdir()
            (ws_off / "Dockerfile").write_text("FROM golang:1.24\nENV GOFIPS140=off\n", encoding="utf-8")
            env_off = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_off).run()
            off_hits = [f for f in env_off["findings"] if f["rule_id"] == "fips-cfg:go-fips-disabled"]
            self.assertEqual(len(off_hits), 1)
            self.assertEqual(off_hits[0]["determination"], "FAIL")

    def test_boringcrypto_cgo_disabled_conflict_stage_aware(self) -> None:
        """Verifies CGO_ENABLED=0 + GOEXPERIMENT=boringcrypto emits FAIL in same stage, not across stages."""
        with tempfile.TemporaryDirectory() as tmp:
            # Same stage -> FAIL
            ws_bad = Path(tmp) / "ws_bad"
            ws_bad.mkdir()
            (ws_bad / "Dockerfile").write_text(
                "FROM golang:1.24 AS builder\n"
                "ENV CGO_ENABLED=0\n"
                "RUN GOEXPERIMENT=boringcrypto go build -o app ./...\n",
                encoding="utf-8",
            )
            eng_bad = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_bad)
            env_bad = eng_bad.run()
            self.assertEqual(grc_common.validate_finding_envelope(env_bad), [])
            cgo_fails = [f for f in env_bad["findings"] if f["rule_id"] == "fips-cfg:go-boringcrypto-cgo-disabled"]
            self.assertEqual(len(cgo_fails), 1)
            self.assertEqual(cgo_fails[0]["determination"], "FAIL")
            self.assertEqual(cgo_fails[0]["severity"], "HIGH")
            # Conflicted stage must emit ZERO contradictory BoringCrypto PASS findings
            self.assertEqual([f for f in env_bad["findings"] if f["determination"] == "PASS"], [])
            self.assertNotIn(SignalKind.GO_BORINGCRYPTO_ENABLED, eng_bad.mode_flags)

            # Separate stages & CGO_ENABLED=1 override -> NO conflict (emits PASS)
            ws_ok = Path(tmp) / "ws_ok"
            ws_ok.mkdir()
            (ws_ok / "Dockerfile").write_text(
                "FROM golang:1.24 AS helper\n"
                "ENV CGO_ENABLED=0\n"
                "RUN go build -o helper ./cmd/helper\n"
                "FROM golang:1.24 AS fips_builder\n"
                "ENV CGO_ENABLED=0\n"
                "ENV CGO_ENABLED=1\n"
                "RUN GOEXPERIMENT=boringcrypto go build -o app ./cmd/app\n",
                encoding="utf-8",
            )
            env_ok = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_ok).run()
            self.assertFalse(any(f["rule_id"] == "fips-cfg:go-boringcrypto-cgo-disabled" for f in env_ok["findings"]))
            self.assertTrue(
                any(
                    f["rule_id"] == "fips-cfg:go-fips-enabled" and f["determination"] == "PASS"
                    for f in env_ok["findings"]
                )
            )

            # YAML same doc vs separate docs
            ws_yml = Path(tmp) / "ws_yml"
            ws_yml.mkdir()
            (ws_yml / "bad.yaml").write_text(
                "CGO_ENABLED: 0\n"
                "cmd: GOEXPERIMENT=boringcrypto go build\n",
                encoding="utf-8",
            )
            (ws_yml / "ok.yaml").write_text(
                "CGO_ENABLED: 0\n"
                "---\n"
                "cmd: GOEXPERIMENT=boringcrypto go build\n",
                encoding="utf-8",
            )
            env_yml = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_yml).run()
            yml_fails = [f for f in env_yml["findings"] if f["rule_id"] == "fips-cfg:go-boringcrypto-cgo-disabled"]
            self.assertEqual(len(yml_fails), 1)
            self.assertEqual(yml_fails[0]["location"]["path"], "bad.yaml")
            self.assertFalse(
                any(f["location"]["path"] == "bad.yaml" and f["determination"] == "PASS" for f in env_yml["findings"])
            )
            self.assertTrue(
                any(f["location"]["path"] == "ok.yaml" and f["determination"] == "PASS" for f in env_yml["findings"])
            )


# ==============================================================================
# 15. JAVA PROFILE B5.2 STRICTNESS: COUPLED BCFIPS, ORDER, CO-REG BC & NSS CAVEAT
# ==============================================================================

class TestJavaProfileB52Strictness(unittest.TestCase):
    """Validates Phase B Step B5.2 Java profile rules (False-PASS #2, ordering, BC co-reg, NSS caveat)."""

    _POM_BCFIPS_V2 = (
        "<project><dependencies><dependency>"
        "<groupId>org.bouncycastle</groupId>"
        "<artifactId>bc-fips</artifactId>"
        "<version>2.0.0</version>"
        "</dependency></dependencies></project>\n"
    )

    def test_bcfips_coupled_with_approved_only_passes_order_independently(self) -> None:
        """Coupled BCFIPS + approved-only (code, System.setProperty, Dockerfile, YAML, java.security) -> PASS."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Sibling conf/ + src/ with BouncyCastleJsseProvider fips:BCFIPS (must NOT trigger non-FIPS BC)
            ws1 = Path(tmp) / "ws_code"
            (ws1 / "signer" / "conf").mkdir(parents=True)
            (ws1 / "signer" / "src" / "main" / "java").mkdir(parents=True)
            (ws1 / "signer" / "conf" / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n"
                "security.provider.2=org.bouncycastle.jsse.provider.BouncyCastleJsseProvider fips:BCFIPS\n"
                "security.provider.3=sun.security.provider.Sun\n",
                encoding="utf-8",
            )
            (ws1 / "signer" / "src" / "main" / "java" / "Signer.java").write_text(
                "public class Signer {\n"
                "  void init() { CryptoServicesRegistrar.setApprovedOnlyMode(true); }\n"
                "}\n",
                encoding="utf-8",
            )
            (ws1 / "signer" / "pom.xml").write_text(self._POM_BCFIPS_V2, encoding="utf-8")
            env1 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws1).run()
            self.assertEqual(grc_common.validate_finding_envelope(env1), [])
            self.assertEqual([f for f in env1["findings"] if f["determination"] != "PASS"], [])
            cfg1 = [f for f in env1["findings"] if f["rule_id"] == "fips-cfg:java-security-fips-provider"]
            self.assertEqual(len(cfg1), 2)
            self.assertTrue(all(f["extensions"]["fips"]["cmvp_cert"] == "4743" for f in cfg1))
            cmvp1 = [f for f in env1["findings"] if f["rule_id"] == "fips-cmvp:bc-fips-v2"]
            self.assertEqual(len(cmvp1), 1)
            self.assertEqual(cmvp1[0]["determination"], "PASS")

            # 2. Reverse scan order: conf/java.security scanned BEFORE z_deploy/k8s.yaml (-D approved_only)
            ws2 = Path(tmp) / "ws_yaml_order"
            (ws2 / "conf").mkdir(parents=True)
            (ws2 / "deploy").mkdir(parents=True)
            (ws2 / "conf" / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                encoding="utf-8",
            )
            (ws2 / "deploy" / "z_deploy.yaml").write_text(
                "env:\n"
                "  - name: JAVA_OPTS\n"
                '    value: "-Dorg.bouncycastle.fips.approved_only=true"\n',
                encoding="utf-8",
            )
            env2 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws2).run()
            self.assertEqual(grc_common.validate_finding_envelope(env2), [])
            self.assertEqual([f for f in env2["findings"] if f["determination"] != "PASS"], [])
            self.assertEqual(
                len([f for f in env2["findings"] if f["rule_id"] == "fips-cfg:java-security-fips-provider"]),
                2,
            )

            # 3. Dockerfile -Dorg.bouncycastle.fips.approved_only=true + System.setProperty + java.security property
            ws3 = Path(tmp) / "ws_dockerfile"
            (ws3 / "conf").mkdir(parents=True)
            (ws3 / "conf" / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                encoding="utf-8",
            )
            (ws3 / "Dockerfile").write_text(
                'FROM eclipse-temurin:21\n'
                'ENTRYPOINT ["java", "-Dorg.bouncycastle.fips.approved_only=true", "-jar", "app.jar"]\n',
                encoding="utf-8",
            )
            env3 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws3).run()
            self.assertEqual(grc_common.validate_finding_envelope(env3), [])
            self.assertTrue(
                any(
                    f["location"]["path"] == "conf/java.security" and f["determination"] == "PASS"
                    for f in env3["findings"]
                )
            )
            self.assertTrue(
                any(
                    f["location"]["path"] == "Dockerfile"
                    and f["rule_id"] == "fips-cfg:java-security-fips-provider"
                    and f["determination"] == "PASS"
                    for f in env3["findings"]
                )
            )

            # 4. System.setProperty("org.bouncycastle.fips.approved_only", "true") in Java source
            ws4 = Path(tmp) / "ws_sysprop"
            (ws4 / "conf").mkdir(parents=True)
            (ws4 / "src").mkdir(parents=True)
            (ws4 / "conf" / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                encoding="utf-8",
            )
            (ws4 / "src" / "Boot.java").write_text(
                'public class Boot {\n'
                '  static { System.setProperty("org.bouncycastle.fips.approved_only", "true"); }\n'
                '}\n',
                encoding="utf-8",
            )
            env4 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws4).run()
            self.assertEqual([f for f in env4["findings"] if f["determination"] != "PASS"], [])

            # 5. Direct org.bouncycastle.fips.approved_only=true inside java.security
            ws5 = Path(tmp) / "ws_javasec_prop"
            ws5.mkdir()
            (ws5 / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n"
                "org.bouncycastle.fips.approved_only=true\n",
                encoding="utf-8",
            )
            env5 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws5).run()
            self.assertEqual([f for f in env5["findings"] if f["determination"] != "PASS"], [])

    def test_bcfips_without_approved_only_downgraded_to_needs_review_and_scoped(self) -> None:
        """Must-Fix False-PASS #2: uncoupled BCFIPS emits NEEDS_REVIEW (never PASS) and blocks CMVP PASS."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws_uncoupled"
            (ws / "conf").mkdir(parents=True)
            (ws / "src").mkdir(parents=True)
            (ws / "conf" / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n"
                "# org.bouncycastle.fips.approved_only=true\n",
                encoding="utf-8",
            )
            (ws / "src" / "App.java").write_text(
                "public class App {\n"
                "  // CryptoServicesRegistrar.setApprovedOnlyMode(true);\n"
                "  void init() {\n"
                "    Security.addProvider(new BouncyCastleFipsProvider());\n"
                "    CryptoServicesRegistrar.setApprovedOnlyMode(false);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (ws / "Dockerfile").write_text(
                "FROM eclipse-temurin:21\n"
                "# ENV JAVA_OPTS=-Dorg.bouncycastle.fips.approved_only=true\n"
                'ENV JAVA_OPTS="-Dorg.bouncycastle.fips.approved_only=false"\n',
                encoding="utf-8",
            )
            (ws / "deploy.yaml").write_text(
                "# JAVA_OPTS: -Dorg.bouncycastle.fips.approved_only=true\n"
                'JAVA_OPTS: "-Dorg.bouncycastle.fips.approved_only=false"\n',
                encoding="utf-8",
            )
            (ws / "pom.xml").write_text(self._POM_BCFIPS_V2, encoding="utf-8")

            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            env = eng.run()
            self.assertEqual(grc_common.validate_finding_envelope(env), [])
            unver = [f for f in env["findings"] if f["rule_id"] == "fips-cfg:java-bcfips-approved-only-unverified"]
            self.assertEqual(len(unver), 2)
            self.assertTrue(all(f["determination"] == "NEEDS_REVIEW" for f in unver))
            self.assertTrue(all(f["determination_detail"] == "NEEDS_CONTEXT_REVIEW" for f in unver))
            self.assertFalse(any(f["rule_id"] == "fips-cfg:java-security-fips-provider" for f in env["findings"]))
            self.assertNotIn("java_fips_enabled", eng.mode_flags)

            cmvp = [f for f in env["findings"] if f["rule_id"] == "fips-cmvp:bc-fips-v2"]
            self.assertEqual(len(cmvp), 1)
            self.assertEqual(cmvp[0]["determination"], "CANNOT_DETERMINE_STATICALLY")

            # Monorepo component isolation: svc-b approved-only must NOT satisfy svc-a uncoupled BCFIPS
            ws_mono = Path(tmp) / "ws_mono"
            (ws_mono / "svc-a" / "conf").mkdir(parents=True)
            (ws_mono / "svc-b").mkdir(parents=True)
            (ws_mono / "svc-a" / "conf" / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                encoding="utf-8",
            )
            (ws_mono / "svc-b" / "Dockerfile").write_text(
                'FROM eclipse-temurin:21\nENV JAVA_OPTS="-Dorg.bouncycastle.fips.approved_only=true"\n',
                encoding="utf-8",
            )
            env_mono = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_mono).run()
            svc_a_hits = [
                f for f in env_mono["findings"]
                if f["location"]["path"] == "svc-a/conf/java.security"
            ]
            self.assertEqual(len(svc_a_hits), 1)
            self.assertEqual(svc_a_hits[0]["rule_id"], "fips-cfg:java-bcfips-approved-only-unverified")
            self.assertEqual(svc_a_hits[0]["determination"], "NEEDS_REVIEW")

    def test_bcfips_below_priority_one_emits_high_fail_without_duplicate(self) -> None:
        """BCFIPS at security.provider.2 (below Sun or missing pos 1) emits HIGH FAIL without duplicates."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Sun at pos 1, BCFIPS at pos 2
            ws1 = Path(tmp) / "ws_pos2"
            ws1.mkdir()
            (ws1 / "java.security").write_text(
                "security.provider.1=sun.security.provider.Sun\n"
                "security.provider.2=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                encoding="utf-8",
            )
            (ws1 / "pom.xml").write_text(self._POM_BCFIPS_V2, encoding="utf-8")
            eng1 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws1)
            env1 = eng1.run()
            self.assertEqual(grc_common.validate_finding_envelope(env1), [])

            cfg_hits = [f for f in env1["findings"] if f["location"]["path"] == "java.security"]
            self.assertEqual(len(cfg_hits), 1)
            self.assertEqual(cfg_hits[0]["rule_id"], "fips-cfg:java-fips-provider-not-first")
            self.assertEqual(cfg_hits[0]["determination"], "FAIL")
            self.assertEqual(cfg_hits[0]["severity"], "HIGH")
            self.assertIn("priority 2", cfg_hits[0]["message"])
            self.assertIn("sun.security.provider.Sun", cfg_hits[0]["message"])
            self.assertIn("java_fips_disabled", eng1.mode_flags)

            cmvp1 = [f for f in env1["findings"] if f["rule_id"] == "fips-cmvp:bc-fips-v2"]
            self.assertEqual(len(cmvp1), 1)
            self.assertEqual(cmvp1[0]["determination"], "FAIL")

            # 2. Standalone security.provider.2=BCFIPS without security.provider.1
            ws2 = Path(tmp) / "ws_only_pos2"
            ws2.mkdir()
            (ws2 / "java.security").write_text(
                "security.provider.2=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                encoding="utf-8",
            )
            env2 = fips_discovery.FIPSAssessmentEngine(workspace_root=ws2).run()
            cfg2 = [f for f in env2["findings"] if f["location"]["path"] == "java.security"]
            self.assertEqual(len(cfg2), 1)
            self.assertEqual(cfg2[0]["rule_id"], "fips-cfg:java-fips-provider-not-first")
            self.assertEqual(cfg2[0]["determination"], "FAIL")

    def test_coregistered_non_fips_bc_emits_high_fail_and_suppresses_pass(self) -> None:
        """Co-registered standard non-FIPS BouncyCastleProvider/bcprov alongside BCFIPS -> HIGH FAIL."""
        with tempfile.TemporaryDirectory() as tmp:
            ws_bad = Path(tmp) / "ws_coreg"
            ws_bad.mkdir()
            (ws_bad / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n"
                "security.provider.2=org.bouncycastle.jce.provider.BouncyCastleProvider\n"
                "org.bouncycastle.fips.approved_only=true\n",
                encoding="utf-8",
            )
            (ws_bad / "pom.xml").write_text(self._POM_BCFIPS_V2, encoding="utf-8")
            eng_bad = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_bad)
            env_bad = eng_bad.run()
            self.assertEqual(grc_common.validate_finding_envelope(env_bad), [])

            coreg = [f for f in env_bad["findings"] if f["rule_id"] == "fips-cfg:java-non-fips-bc-coregistered"]
            self.assertEqual(len(coreg), 1)
            self.assertEqual(coreg[0]["determination"], "FAIL")
            self.assertEqual(coreg[0]["severity"], "HIGH")
            self.assertEqual(coreg[0]["aoc"]["id"], "AOC-12")
            self.assertEqual(coreg[0]["controls"], ["SC-13", "CM-6"])
            self.assertEqual(coreg[0]["location"]["line_start"], 2)
            self.assertIn("java_fips_disabled", eng_bad.mode_flags)

            # Co-registered non-FIPS BC must suppress ALL contradictory PASS findings (including approved_only)
            self.assertEqual([f for f in env_bad["findings"] if f["determination"] == "PASS"], [])
            self.assertNotIn("java_fips_enabled", eng_bad.mode_flags)

            # pom.xml bc-fips fails due to explicit java_fips_disabled conflict
            cmvp_bad = [f for f in env_bad["findings"] if f["rule_id"] == "fips-cmvp:bc-fips-v2"]
            self.assertEqual(len(cmvp_bad), 1)
            self.assertEqual(cmvp_bad[0]["determination"], "FAIL")

            # Misplaced BCFIPS (pos 2) or non-FIPS provider + setApprovedOnlyMode(true) -> ZERO PASS findings
            for label, jsec in (
                (
                    "not_first",
                    "security.provider.1=sun.security.provider.Sun\n"
                    "security.provider.2=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                ),
                (
                    "disabled",
                    "security.provider.1=sun.security.provider.Sun\n",
                ),
            ):
                ws_conf = Path(tmp) / f"ws_conflict_{label}"
                (ws_conf / "conf").mkdir(parents=True)
                (ws_conf / "src").mkdir(parents=True)
                (ws_conf / "conf" / "java.security").write_text(jsec, encoding="utf-8")
                (ws_conf / "src" / "Init.java").write_text(
                    "public class Init { void f() { CryptoServicesRegistrar.setApprovedOnlyMode(true); } }\n",
                    encoding="utf-8",
                )
                eng_conf = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_conf)
                env_conf = eng_conf.run()
                self.assertEqual(
                    [f for f in env_conf["findings"] if f["determination"] == "PASS"],
                    [],
                    msg=label,
                )
                self.assertNotIn("java_fips_enabled", eng_conf.mode_flags, msg=label)

            # Commented-out non-FIPS BC must NOT trigger co-registration fail
            ws_ok = Path(tmp) / "ws_commented_bc"
            ws_ok.mkdir()
            (ws_ok / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n"
                "# security.provider.2=org.bouncycastle.jce.provider.BouncyCastleProvider\n"
                "security.provider.2=org.bouncycastle.jsse.provider.BouncyCastleJsseProvider fips:BCFIPS\n"
                "org.bouncycastle.fips.approved_only=true\n",
                encoding="utf-8",
            )
            env_ok = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_ok).run()
            self.assertFalse(
                any(f["rule_id"] == "fips-cfg:java-non-fips-bc-coregistered" for f in env_ok["findings"])
            )
            self.assertEqual([f for f in env_ok["findings"] if f["determination"] != "PASS"], [])

            # bcprov co-registered alongside BCFIPS -> HIGH FAIL
            ws_bcprov = Path(tmp) / "ws_bcprov"
            ws_bcprov.mkdir()
            (ws_bcprov / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n"
                "security.provider.2=org.bouncycastle.bcprov\n",
                encoding="utf-8",
            )
            env_bcprov = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_bcprov).run()
            self.assertTrue(
                any(
                    f["rule_id"] == "fips-cfg:java-non-fips-bc-coregistered"
                    and f["determination"] == "FAIL"
                    for f in env_bcprov["findings"]
                )
            )

            # Non-FIPS BC at pos 1 AND BCFIPS at pos 2 -> emits BOTH not-first and co-registered HIGH FAILs
            ws_both = Path(tmp) / "ws_both"
            ws_both.mkdir()
            (ws_both / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jce.provider.BouncyCastleProvider\n"
                "security.provider.2=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n",
                encoding="utf-8",
            )
            env_both = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_both).run()
            both_rules = {f["rule_id"] for f in env_both["findings"] if f["determination"] == "FAIL"}
            self.assertEqual(
                both_rules,
                {
                    "fips-cfg:java-fips-provider-not-first",
                    "fips-cfg:java-non-fips-bc-coregistered",
                },
            )

    def test_sunpkcs11_nss_fips_passes_with_runtime_caveat_and_scope_limitation(self) -> None:
        """SunPKCS11-NSS-FIPS at pos 1 emits PASS with NSS DB caveat in message & scope.limitations."""
        with tempfile.TemporaryDirectory() as tmp:
            ws_nss = Path(tmp) / "ws_nss"
            ws_nss.mkdir()
            (ws_nss / "java.security").write_text(
                "security.provider.1=SunPKCS11-NSS-FIPS\n"
                "security.provider.2=sun.security.provider.Sun\n",
                encoding="utf-8",
            )
            env_nss = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_nss).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_nss), [])

            hits = [f for f in env_nss["findings"] if f["rule_id"] == "fips-cfg:java-security-fips-provider"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["determination"], "PASS")
            self.assertIn("NSS database", hits[0]["message"])
            self.assertTrue(
                any("SunPKCS11-NSS-FIPS" in lim and "NSS database" in lim for lim in env_nss["scope"]["limitations"])
            )

            # Non-SunPKCS11 workspace must NOT receive the NSS DB limitation
            ws_bc = Path(tmp) / "ws_bc"
            ws_bc.mkdir()
            (ws_bc / "java.security").write_text(
                "security.provider.1=org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider\n"
                "org.bouncycastle.fips.approved_only=true\n",
                encoding="utf-8",
            )
            env_bc = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_bc).run()
            self.assertFalse(
                any("SunPKCS11-NSS-FIPS" in lim for lim in env_bc["scope"]["limitations"])
            )


# ==============================================================================
# 16. NODE.JS PROFILE B5.3 STRICTNESS: --force-fips VS --enable-fips & OPENSSL_CONF
# ==============================================================================

class TestNodeProfileB53Strictness(unittest.TestCase):
    """Validates Phase B Step B5.3 Node.js strictness (False-PASS #3, package.json, NODE_OPTIONS, OPENSSL_CONF)."""

    def test_mutable_enable_fips_and_set_fips_true_downgraded_to_needs_review(self) -> None:
        """Must-Fix False-PASS #3: --enable-fips and crypto.setFips(true/1) emit NEEDS_REVIEW, never PASS."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws_mutable"
            ws.mkdir()
            (ws / "Dockerfile").write_text(
                'FROM node:20-bookworm-slim\n'
                'ENV NODE_OPTIONS="--enable-fips"\n'
                'CMD ["node", "--enable-fips", "server.js"]\n',
                encoding="utf-8",
            )
            (ws / "k8s.yaml").write_text(
                "env:\n"
                "  - name: NODE_OPTIONS\n"
                '    value: "--enable-fips"\n'
                "# value: --force-fips\n",
                encoding="utf-8",
            )
            (ws / "server.js").write_text(
                "const crypto = require('crypto');\n"
                "crypto.setFips(true);\n"
                "crypto.setFips(1);\n",
                encoding="utf-8",
            )
            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            env = eng.run()
            self.assertEqual(grc_common.validate_finding_envelope(env), [])

            mutable = [f for f in env["findings"] if f["rule_id"] == "fips-cfg:node-fips-mutable-enabled"]
            self.assertEqual(len(mutable), 5)
            self.assertTrue(all(f["determination"] == "NEEDS_REVIEW" for f in mutable))
            self.assertTrue(all(f["determination_detail"] == "NEEDS_CONTEXT_REVIEW" for f in mutable))
            self.assertFalse(any(f["rule_id"] == "fips-cfg:node-fips-enabled" for f in env["findings"]))
            self.assertNotIn("node_fips_enabled", eng.mode_flags)

            # crypto.setFips(false/0) still emits HIGH FAIL
            ws_off = Path(tmp) / "ws_off"
            ws_off.mkdir()
            (ws_off / "off.js").write_text("const crypto = require('crypto');\ncrypto.setFips(false);\n", encoding="utf-8")
            env_off = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_off).run()
            fails = [f for f in env_off["findings"] if f["rule_id"] == "fips-cfg:node-fips-disabled"]
            self.assertEqual(len(fails), 1)
            self.assertEqual(fails[0]["determination"], "FAIL")
            self.assertEqual(fails[0]["severity"], "HIGH")

    def test_force_fips_passes_with_shared_openssl_caveat_and_scope_limitation(self) -> None:
        """--force-fips emits PASS with static OpenSSL linkage caveat in message and scope.limitations."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws_force"
            ws.mkdir()
            (ws / "Dockerfile").write_text(
                "FROM registry.access.redhat.com/ubi9/nodejs-20\n"
                'ENV NODE_OPTIONS="--force-fips"\n'
                'CMD ["node", "--force-fips", "--enable-fips", "server.js"]\n',
                encoding="utf-8",
            )
            (ws / "deploy.yaml").write_text(
                "spec:\n"
                "  containers:\n"
                "    - name: api\n"
                '      args: ["--force-fips", "server.js"]\n',
                encoding="utf-8",
            )
            (ws / "server.js").write_text(
                "const crypto = require('crypto');\n"
                "const ok = crypto.getFips();\n"
                "crypto.createHash('sha256').update('data').digest('hex');\n",
                encoding="utf-8",
            )
            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            env = eng.run()
            self.assertEqual(grc_common.validate_finding_envelope(env), [])

            # Line 3 with both --force-fips and --enable-fips must only emit PASS (no duplicate NEEDS_REVIEW)
            self.assertFalse(any(f["rule_id"] == "fips-cfg:node-fips-mutable-enabled" for f in env["findings"]))
            forced = [f for f in env["findings"] if f["rule_id"] == "fips-cfg:node-fips-enabled"]
            self.assertEqual(len(forced), 3)
            self.assertTrue(all(f["determination"] == "PASS" for f in forced))
            self.assertTrue(all("shared-OpenSSL" in f["message"] for f in forced))
            self.assertIn("node_fips_enabled", eng.mode_flags)
            self.assertTrue(
                any(
                    "Upstream Node.js statically links a non-FIPS OpenSSL build" in lim
                    for lim in env["scope"]["limitations"]
                )
            )

            # Non-Node workspace must NOT receive the Node.js static OpenSSL limitation
            ws_py = Path(tmp) / "ws_py"
            ws_py.mkdir()
            (ws_py / "app.py").write_text("import hashlib\nhashlib.sha256(b'ok')\n", encoding="utf-8")
            env_py = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_py).run()
            self.assertFalse(
                any("Upstream Node.js statically links" in lim for lim in env_py["scope"]["limitations"])
            )

    def test_package_json_scripts_force_vs_enable_fips_and_malformed_safety(self) -> None:
        """package.json scripts accurately detect --force-fips (PASS) vs --enable-fips (NEEDS_REVIEW) & handle malformed JSON."""
        self.assertEqual(NodeProfile.manifest_names, ("package.json",))
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws_pkg"
            ws.mkdir()
            (ws / "package.json").write_text(
                '{\n'
                '  "name": "node-fips-demo",\n'
                '  "description": "mentions --force-fips in docs only",\n'
                '  "scripts": {\n'
                '    "start": "node --force-fips server.js",\n'
                '    "dev": "NODE_OPTIONS=--enable-fips node dev.js",\n'
                '    "both": "node --force-fips --enable-fips worker.js",\n'
                '    "lint": "eslint ."\n'
                '  }\n'
                '}\n',
                encoding="utf-8",
            )
            eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
            env = eng.run()
            self.assertEqual(grc_common.validate_finding_envelope(env), [])
            # package.json must only be counted once as a manifest
            self.assertEqual(eng.ws_scanner.surface_counts["manifests"], 1)

            pkg_passes = [
                f for f in env["findings"]
                if f["location"]["path"] == "package.json" and f["rule_id"] == "fips-cfg:node-fips-enabled"
            ]
            pkg_reviews = [
                f for f in env["findings"]
                if f["location"]["path"] == "package.json" and f["rule_id"] == "fips-cfg:node-fips-mutable-enabled"
            ]
            self.assertEqual(sorted(f["location"]["line_start"] for f in pkg_passes), [5, 7])
            self.assertEqual([f["location"]["line_start"] for f in pkg_reviews], [6])
            self.assertTrue(all(f["determination"] == "PASS" for f in pkg_passes))
            self.assertEqual(pkg_reviews[0]["determination"], "NEEDS_REVIEW")

            # Malformed package.json must be ignored safely without crashing
            ws_bad = Path(tmp) / "ws_bad_json"
            ws_bad.mkdir()
            (ws_bad / "package.json").write_text('{"scripts": {"start": "node --force-fips"', encoding="utf-8")
            env_bad = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_bad).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_bad), [])
            self.assertFalse(any(f["location"]["path"] == "package.json" for f in env_bad["findings"]))

    def test_openssl_conf_correlation_active_disabled_and_unverified(self) -> None:
        """OPENSSL_CONF correlates order-independently with active (PASS), disabled (FAIL), or absent (NEEDS_REVIEW) openssl.cnf."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Active openssl.cnf ([fips_sect] activate = 1) + Dockerfile & YAML OPENSSL_CONF -> PASS
            ws_ok = Path(tmp) / "ws_oc_ok"
            (ws_ok / "etc" / "ssl").mkdir(parents=True)
            (ws_ok / "Dockerfile").write_text(
                'FROM registry.access.redhat.com/ubi9/nodejs-20\n'
                'ENV OPENSSL_CONF="/etc/ssl/openssl.cnf"\n',
                encoding="utf-8",
            )
            (ws_ok / "k8s.yaml").write_text(
                "env:\n"
                "  - name: OPENSSL_CONF\n"
                '    value: "/etc/ssl/openssl.cnf"\n',
                encoding="utf-8",
            )
            (ws_ok / "etc" / "ssl" / "openssl.cnf").write_text(
                "openssl_conf = openssl_init\n"
                "[openssl_init]\nproviders = provider_sect\n"
                "[provider_sect]\nfips = fips_sect\n"
                "[fips_sect]\nactivate = 1\n",
                encoding="utf-8",
            )
            env_ok = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_ok).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_ok), [])
            oc_ok = [f for f in env_ok["findings"] if f["rule_id"] == "fips-cfg:node-openssl-conf-fips"]
            self.assertEqual(len(oc_ok), 2)
            self.assertTrue(all(f["determination"] == "PASS" for f in oc_ok))
            self.assertTrue(all("shared-OpenSSL" in f["message"] for f in oc_ok))

            # 2. Disabled openssl.cnf (missing fips activation) + OPENSSL_CONF -> HIGH FAIL
            ws_bad = Path(tmp) / "ws_oc_bad"
            (ws_bad / "conf").mkdir(parents=True)
            (ws_bad / "Dockerfile").write_text(
                "FROM node:20\n"
                "ENV OPENSSL_CONF /app/conf/openssl.cnf\n",
                encoding="utf-8",
            )
            (ws_bad / "conf" / "openssl.cnf").write_text(
                "openssl_conf = openssl_init\n"
                "[openssl_init]\nproviders = provider_sect\n"
                "[provider_sect]\ndefault = default_sect\n",
                encoding="utf-8",
            )
            env_bad = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_bad).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_bad), [])
            oc_bad = [f for f in env_bad["findings"] if f["rule_id"] == "fips-cfg:node-openssl-conf-non-fips"]
            self.assertEqual(len(oc_bad), 1)
            self.assertEqual(oc_bad[0]["determination"], "FAIL")
            self.assertEqual(oc_bad[0]["severity"], "HIGH")
            self.assertEqual(oc_bad[0]["aoc"]["id"], "AOC-12")
            self.assertEqual(oc_bad[0]["controls"], ["SC-13"])

            # 3. Absent openssl.cnf (and sibling-service isolation) + OPENSSL_CONF -> NEEDS_REVIEW
            ws_unv = Path(tmp) / "ws_oc_unv"
            (ws_unv / "svc-a").mkdir(parents=True)
            (ws_unv / "svc-b" / "conf").mkdir(parents=True)
            (ws_unv / "svc-a" / "deploy.yaml").write_text(
                "OPENSSL_CONF: /etc/pki/tls/openssl.cnf\n",
                encoding="utf-8",
            )
            # Active openssl.cnf in sibling svc-b must NOT satisfy svc-a
            (ws_unv / "svc-b" / "conf" / "openssl.cnf").write_text(
                "openssl_conf = openssl_init\n[fips_sect]\nactivate = 1\n",
                encoding="utf-8",
            )
            env_unv = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_unv).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_unv), [])
            oc_unv = [f for f in env_unv["findings"] if f["rule_id"] == "fips-cfg:node-openssl-conf-unverified"]
            self.assertEqual(len(oc_unv), 1)
            self.assertEqual(oc_unv[0]["determination"], "NEEDS_REVIEW")
            self.assertEqual(oc_unv[0]["determination_detail"], "NEEDS_CONTEXT_REVIEW")


# ==============================================================================
# 17. PYTHON PROFILE B5.4 EXTENDED H7 LINKAGE & §11 STATIC LIMITATIONS
# ==============================================================================

class TestPythonProfileB54ExtendedH7Linkage(unittest.TestCase):
    """Validates Phase B Step B5.4 Python H7 linkage (requirements*.txt, pip.conf) & §11 limitations."""

    _UBI9_PLAIN_PIP_DOCKERFILE = (
        "FROM registry.access.redhat.com/ubi9/python-312\n"
        "COPY requirements*.txt ./\n"
        "RUN pip install -r requirements.txt\n"
    )

    def test_requirements_txt_no_binary_variants_and_negative_traps(self) -> None:
        """requirements*.txt --no-binary variants enable pyca/cryptography PASS; comments/other pkgs do not."""
        self.assertEqual(PythonProfile.manifest_names, ("requirements*.txt", "pip.conf"))
        with tempfile.TemporaryDirectory() as tmp:
            # 1. --no-binary cryptography, --no-binary=:all:, --no-binary=foo,cryptography, requirements-prod.txt
            variants = [
                ("space", "requirements.txt", "--no-binary cryptography\ncryptography==42.0.5\n"),
                ("eq_all", "requirements.txt", "--no-binary=:all:\ncryptography==42.0.5\n"),
                ("comma", "requirements.txt", "--no-binary=foo,cryptography\ncryptography==42.0.5\n"),
                ("prod_glob", "requirements-prod.txt", "cryptography==42.0.5 --no-binary=cryptography\n"),
            ]
            for label, fname, content in variants:
                ws = Path(tmp) / f"ws_{label}"
                ws.mkdir()
                (ws / "Dockerfile").write_text(self._UBI9_PLAIN_PIP_DOCKERFILE, encoding="utf-8")
                (ws / fname).write_text(content, encoding="utf-8")
                eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
                env = eng.run()
                self.assertEqual(grc_common.validate_finding_envelope(env), [])
                self.assertIn(SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL, eng.mode_flags, msg=label)
                cmvp = [f for f in env["findings"] if f["rule_id"] == "fips-cmvp:cryptography-pyca"]
                self.assertEqual(len(cmvp), 1, msg=label)
                self.assertEqual(cmvp[0]["determination"], "PASS", msg=label)
                self.assertIn(
                    f"{fname}:no-binary-cryptography",
                    cmvp[0]["extensions"]["fips"]["approved_mode_evidence"],
                    msg=label,
                )

            # 2. Negative traps: commented --no-binary, unrelated package, cryptography-vectors
            ws_neg = Path(tmp) / "ws_neg"
            ws_neg.mkdir()
            (ws_neg / "Dockerfile").write_text(self._UBI9_PLAIN_PIP_DOCKERFILE, encoding="utf-8")
            (ws_neg / "requirements.txt").write_text(
                "# --no-binary cryptography\n"
                "--no-binary=otherpkg,cryptography-vectors\n"
                "cryptography==42.0.5\n",
                encoding="utf-8",
            )
            eng_neg = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_neg)
            env_neg = eng_neg.run()
            self.assertEqual(grc_common.validate_finding_envelope(env_neg), [])
            self.assertNotIn(SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL, eng_neg.mode_flags)
            cmvp_neg = [f for f in env_neg["findings"] if f["rule_id"] == "fips-cmvp:cryptography-pyca"]
            self.assertEqual(len(cmvp_neg), 1)
            self.assertEqual(cmvp_neg[0]["determination"], "CANNOT_DETERMINE_STATICALLY")

    def test_pip_conf_no_binary_variants_negative_traps_and_surface_count(self) -> None:
        """pip.conf no-binary = cryptography / :all: enables PASS; comments/other pkgs do not; counts under os_config."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. [global] no-binary = cryptography (and :all:, comma list, indented continuation)
            pip_cases = [
                ("direct", "[global]\nno-binary = cryptography\n"),
                ("all", "[global]\nno-binary = :all:\n"),
                ("comma", "[install]\nno-binary = pyyaml, cryptography\n"),
                ("multiline", "[global]\nno-binary =\n    pyyaml\n    cryptography\n"),
            ]
            for label, pip_txt in pip_cases:
                ws = Path(tmp) / f"ws_pip_{label}"
                ws.mkdir()
                (ws / "Dockerfile").write_text(self._UBI9_PLAIN_PIP_DOCKERFILE, encoding="utf-8")
                (ws / "requirements.txt").write_text("cryptography==42.0.5\n", encoding="utf-8")
                (ws / "pip.conf").write_text(pip_txt, encoding="utf-8")
                eng = fips_discovery.FIPSAssessmentEngine(workspace_root=ws)
                env = eng.run()
                self.assertEqual(grc_common.validate_finding_envelope(env), [])
                self.assertIn(SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL, eng.mode_flags, msg=label)
                cmvp = [f for f in env["findings"] if f["rule_id"] == "fips-cmvp:cryptography-pyca"]
                self.assertEqual(len(cmvp), 1, msg=label)
                self.assertEqual(cmvp[0]["determination"], "PASS", msg=label)
                self.assertIn(
                    "pip.conf:pip-conf-no-binary",
                    cmvp[0]["extensions"]["fips"]["approved_mode_evidence"],
                    msg=label,
                )

            # 2. Negative traps: commented # / ; lines and non-cryptography package
            ws_neg = Path(tmp) / "ws_pip_neg"
            ws_neg.mkdir()
            (ws_neg / "Dockerfile").write_text(self._UBI9_PLAIN_PIP_DOCKERFILE, encoding="utf-8")
            (ws_neg / "requirements.txt").write_text("cryptography==42.0.5\n", encoding="utf-8")
            (ws_neg / "pip.conf").write_text(
                "[global]\n"
                "# no-binary = cryptography\n"
                "; no-binary = :all:\n"
                "no-binary = otherpkg\n",
                encoding="utf-8",
            )
            eng_neg = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_neg)
            env_neg = eng_neg.run()
            self.assertNotIn(SignalKind.DOCKERFILE_PYTHON_SYSTEM_OPENSSL, eng_neg.mode_flags)
            cmvp_neg = [f for f in env_neg["findings"] if f["rule_id"] == "fips-cmvp:cryptography-pyca"]
            self.assertEqual(cmvp_neg[0]["determination"], "CANNOT_DETERMINE_STATICALLY")

            # 3. Standalone pip.conf workspace increments os_config (not manifests) so R2 sees 1 assessable file
            ws_only_pip = Path(tmp) / "ws_only_pip"
            ws_only_pip.mkdir()
            (ws_only_pip / "pip.conf").write_text("[global]\nno-binary = cryptography\n", encoding="utf-8")
            eng_only = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_only_pip)
            env_only = eng_only.run()
            self.assertEqual(eng_only.ws_scanner.surface_counts["manifests"], 0)
            self.assertEqual(eng_only.ws_scanner.surface_counts["os_config"], 1)
            self.assertEqual(env_only["scope"]["files_inspected"]["total"], 1)

    def test_monorepo_isolation_and_section11_python_limitations(self) -> None:
        """svc-a --no-binary cryptography does NOT rescue svc-b; §11 Python limitation is scoped to Python workspaces."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Monorepo under shared root UBI 9 Dockerfile: svc-a PASS, svc-b CANNOT_DETERMINE_STATICALLY
            ws = Path(tmp) / "ws_mono"
            (ws / "svc-a").mkdir(parents=True)
            (ws / "svc-b").mkdir(parents=True)
            (ws / "Dockerfile").write_text(self._UBI9_PLAIN_PIP_DOCKERFILE, encoding="utf-8")
            (ws / "svc-a" / "requirements.txt").write_text(
                "--no-binary cryptography\ncryptography==42.0.5\n",
                encoding="utf-8",
            )
            (ws / "svc-b" / "requirements.txt").write_text(
                "cryptography==42.0.5\n",
                encoding="utf-8",
            )
            env = fips_discovery.FIPSAssessmentEngine(workspace_root=ws).run()
            self.assertEqual(grc_common.validate_finding_envelope(env), [])
            by_path = {
                f["location"]["path"]: f["determination"]
                for f in env["findings"]
                if f["rule_id"] == "fips-cmvp:cryptography-pyca"
            }
            self.assertEqual(by_path["svc-a/requirements.txt"], "PASS")
            self.assertEqual(by_path["svc-b/requirements.txt"], "CANNOT_DETERMINE_STATICALLY")

            # Python workspace includes §11 stdlib ssl/hashlib & uv/poetry pip.conf limitation
            self.assertTrue(
                any(
                    "Python standard library ssl and hashlib link OpenSSL independently" in lim
                    and "uv, poetry" in lim
                    for lim in env["scope"]["limitations"]
                )
            )

            # 2. Monorepo <service>/etc/pip.conf must NOT leak PASS across sibling services
            ws_pip_mono = Path(tmp) / "ws_pip_mono"
            (ws_pip_mono / "svc-a" / "etc").mkdir(parents=True)
            (ws_pip_mono / "svc-b").mkdir(parents=True)
            (ws_pip_mono / "etc" / "crypto-policies").mkdir(parents=True)
            (ws_pip_mono / "etc" / "crypto-policies" / "config").write_text("FIPS\n", encoding="utf-8")
            (ws_pip_mono / "Dockerfile").write_text(self._UBI9_PLAIN_PIP_DOCKERFILE, encoding="utf-8")
            (ws_pip_mono / "svc-a" / "etc" / "pip.conf").write_text(
                "[global]\nno-binary = cryptography\n",
                encoding="utf-8",
            )
            (ws_pip_mono / "svc-a" / "requirements.txt").write_text("cryptography==42.0.5\n", encoding="utf-8")
            (ws_pip_mono / "svc-b" / "requirements.txt").write_text("cryptography==42.0.5\n", encoding="utf-8")
            env_pip_mono = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_pip_mono).run()
            self.assertEqual(grc_common.validate_finding_envelope(env_pip_mono), [])
            pip_by_path = {
                f["location"]["path"]: f["determination"]
                for f in env_pip_mono["findings"]
                if f["rule_id"] == "fips-cmvp:cryptography-pyca"
            }
            self.assertEqual(pip_by_path["svc-a/requirements.txt"], "PASS")
            self.assertEqual(pip_by_path["svc-b/requirements.txt"], "CANNOT_DETERMINE_STATICALLY")

            # Root etc/pip.conf and appliance/rootfs/etc/pip.conf DO act as host-wide OS pip config
            ws_host_pip = Path(tmp) / "ws_host_pip"
            (ws_host_pip / "appliance" / "rootfs" / "etc").mkdir(parents=True)
            (ws_host_pip / "svc-b").mkdir(parents=True)
            (ws_host_pip / "Dockerfile").write_text(self._UBI9_PLAIN_PIP_DOCKERFILE, encoding="utf-8")
            (ws_host_pip / "appliance" / "rootfs" / "etc" / "pip.conf").write_text(
                "[global]\nno-binary = cryptography\n",
                encoding="utf-8",
            )
            (ws_host_pip / "svc-b" / "requirements.txt").write_text("cryptography==42.0.5\n", encoding="utf-8")
            env_host_pip = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_host_pip).run()
            host_cmvp = [f for f in env_host_pip["findings"] if f["rule_id"] == "fips-cmvp:cryptography-pyca"]
            self.assertEqual(len(host_cmvp), 1)
            self.assertEqual(host_cmvp[0]["determination"], "PASS")

            # 3. Non-Python workspace (Go-only) must NOT receive §11 Python limitation
            ws_go = Path(tmp) / "ws_go"
            ws_go.mkdir()
            (ws_go / "main.go").write_text(
                '//go:debug fips140=only\npackage main\nimport "crypto/sha256"\nvar _ = sha256.New\n',
                encoding="utf-8",
            )
            env_go = fips_discovery.FIPSAssessmentEngine(workspace_root=ws_go).run()
            self.assertFalse(
                any("Python standard library ssl and hashlib" in lim for lim in env_go["scope"]["limitations"])
            )


# ==============================================================================
# PHASE C MODULE EXTRACTION & IMPORT ISOLATION TESTS
# ==============================================================================

class TestPhaseCModuleIsolation(unittest.TestCase):
    """
    Validates Phase C module extraction invariants:
      1. Fresh-interpreter import isolation & zero disk I/O across all 5 extracted modules:
         - fips_catalogs
         - fips_deliverables
         - fips_workspace
         - fips_profiles
         - crypto_lib_scan
         Each module must NOT import fips_discovery into sys.modules and must open ZERO files.
      2. fips_deliverables.AssessmentResult is frozen and deeply immutable:
         - Attribute mutation raises FrozenInstanceError / AttributeError.
         - Nested dictionary / mapping mutation raises TypeError.
      3. All backward-compatible re-exports on fips_discovery remain present and functional.
    """

    def test_fresh_interpreter_import_isolation_and_zero_disk_io(self) -> None:
        """Asserts each of the 5 modules imports cleanly without touching disk or importing fips_discovery."""
        modules_to_test = [
            "fips_catalogs",
            "fips_deliverables",
            "fips_workspace",
            "fips_profiles",
            "crypto_lib_scan",
        ]
        for mod_name in modules_to_test:
            code = (
                "import sys, builtins, io\n"
                f"sys.path.insert(0, {repr(str(SCRIPTS_DIR))})\n"
                "opened = []\n"
                "orig_open = builtins.open\n"
                "orig_io = io.open\n"
                "def track_open(*args, **kwargs):\n"
                "    opened.append(args[0] if args else kwargs.get('file'))\n"
                "    return orig_open(*args, **kwargs)\n"
                "builtins.open = track_open\n"
                "io.open = track_open\n"
                f"import {mod_name}\n"
                "builtins.open = orig_open\n"
                "io.open = orig_io\n"
                "assert 'fips_discovery' not in sys.modules, f'fips_discovery leaked: {list(sys.modules)}'\n"
                "assert len(opened) == 0, f'{mod_name} opened files at import: {opened}'\n"
                "print('OK')\n"
            )
            res = subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"Module {mod_name} failed import isolation check:\nStderr: {res.stderr}\nStdout: {res.stdout}",
            )
            self.assertIn("OK", res.stdout)

    def test_assessment_result_immutability(self) -> None:
        """Asserts AssessmentResult dataclass is frozen and deeply immutable."""
        import fips_deliverables
        from dataclasses import FrozenInstanceError

        res = fips_deliverables.AssessmentResult(
            engine_name="FIPSDiscovery",
            engine_version="1.6.1",
            workspace_root=Path("/tmp"),
            envelope={"scope": {"files": 1}},
            findings=({"id": "1"},),
            assets=(),
            config_signals=({"sig": "test"},),
            cmvp_mappings=({"mod": "test"},),
            mode_flags={"fips140=only"},
            target_metadata={"target": "test"},
            staleness_warning=None,
            cmvp_integrity={"status": "OK"},
            cmvp_catalog={"entries": {}},
            files_inspected={"total": 1},
            languages_summary=({"language": "go"},),
            limitations=("limitation 1",),
        )

        # 1. Attribute assignment must raise FrozenInstanceError / AttributeError
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            res.engine_name = "mutated"  # type: ignore[misc]

        # 2. Nested MappingProxyType mutations must raise TypeError
        with self.assertRaises(TypeError):
            res.envelope["scope"] = "mutated"  # type: ignore[index]

        with self.assertRaises(TypeError):
            res.target_metadata["target"] = "mutated"  # type: ignore[index]

        with self.assertRaises(TypeError):
            res.files_inspected["total"] = 999  # type: ignore[index]

        with self.assertRaises(TypeError):
            res.cmvp_integrity["status"] = "TAMPERED"  # type: ignore[index]

        with self.assertRaises(TypeError):
            res.findings[0]["id"] = "mutated"  # type: ignore[index]

        with self.assertRaises(TypeError):
            res.config_signals[0]["sig"] = "mutated"  # type: ignore[index]

    def test_fips_discovery_phase_c_reexports(self) -> None:
        """Asserts all Phase C re-exports and delegates exist on fips_discovery and FIPSAssessmentEngine."""
        module_reexports = [
            "WorkspaceCryptoScanner",
            "PROVENANCE_FILENAMES",
            "AssessmentResult",
            "load_cmvp_catalog",
            "check_cmvp_staleness",
            "load_algorithm_policy",
            "verify_catalog_authenticity",
            "match_cmvp_mapping",
            "build_cbom_cyclonedx",
            "build_sarif",
            "build_sarif_report",
            "build_cmvp_markdown",
            "build_cmvp_mapping_markdown",
            "build_assessment_markdown",
            "format_terminal_summary",
            "build_terminal_preview",
            "write_deliverables",
        ]
        for sym in module_reexports:
            self.assertTrue(
                hasattr(fips_discovery, sym),
                f"fips_discovery missing required Phase C re-export: {sym}",
            )
            val = getattr(fips_discovery, sym)
            self.assertIsNotNone(val, f"fips_discovery.{sym} is None")

        # Invariant: FIPSAssessmentEngine instance delegates
        with tempfile.TemporaryDirectory() as tmp:
            engine = fips_discovery.FIPSAssessmentEngine(workspace_root=Path(tmp))
            engine_delegates = [
                "build_cbom_cyclonedx",
                "build_sarif",
                "build_cmvp_mapping_markdown",
                "build_assessment_markdown",
                "build_provenance",
                "build_terminal_preview",
                "write_deliverables",
            ]
            for method_name in engine_delegates:
                self.assertTrue(
                    hasattr(engine, method_name),
                    f"FIPSAssessmentEngine missing delegate method: {method_name}",
                )
                self.assertTrue(
                    callable(getattr(engine, method_name)),
                    f"FIPSAssessmentEngine.{method_name} is not callable",
                )


# ==============================================================================
# MAIN ENTRYPOINT
# ==============================================================================

if __name__ == "__main__":
    unittest.main()
