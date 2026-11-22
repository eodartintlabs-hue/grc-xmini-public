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

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TESTING_DIR = REPO_ROOT / "testing"
for _p in (str(SCRIPTS_DIR), str(TESTING_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import fips_discovery  # noqa: E402
import fips_profiles  # noqa: E402
from fips_profiles import (  # noqa: E402
    CONFLICTING_MODE_FLAGS,
    CORE_SIGNAL_KINDS,
    MAX_TEXT_READ_BYTES,
    PROFILES,
    CryptoAssetRecord,
    DotNetProfile,
    EvaluationAPI,
    GoProfile,
    JavaProfile,
    LanguageProfile,
    NativeProfile,
    NodeProfile,
    PythonProfile,
    RustProfile,
    ScanContext,
    SignalKind,
    _NONSEC_HINT_RE,
    _PythonCryptoVisitor,
    _SECRET_ASSIGN_REDACT_RE,
    _SECURITY_VAR_RE,
    _redact_snippet,
    _strip_c_style_comments,
    profile_for_file,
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
        """Should-match: BouncyCastleFipsProvider and setApprovedOnlyMode(true) emit JAVA_FIPS_ENABLED."""
        code = (
            'public class FipsSetup {\n'
            '    public void setup() {\n'
            '        Security.addProvider(new BouncyCastleFipsProvider());\n'
            '        CryptoServicesRegistrar.setApprovedOnlyMode(true);\n'
            '    }\n'
            '}\n'
        )
        _, signals = self.scan_content(self.profile, "FipsSetup.java", code)
        self.assertEqual(len(signals), 2)
        self.assertTrue(all(s["kind"] == SignalKind.JAVA_FIPS_ENABLED for s in signals))

        # Commented-out approved mode signals should not fire
        code_commented = '// CryptoServicesRegistrar.setApprovedOnlyMode(true);\n'
        _, signals_commented = self.scan_content(self.profile, "Commented.java", code_commented)
        self.assertEqual(len(signals_commented), 0)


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
        """Should-match: crypto.setFips(true/1) emits NODE_FIPS_ENABLED; setFips(false/0) emits NODE_FIPS_DISABLED."""
        code_on = "crypto.setFips(true);\ncrypto.setFips(1);\n"
        _, sigs_on = self.scan_content(self.profile, "fips_on.js", code_on)
        self.assertEqual(len(sigs_on), 2)
        self.assertTrue(all(s["kind"] == SignalKind.NODE_FIPS_ENABLED for s in sigs_on))

        code_off = "crypto.setFips(false);\ncrypto.setFips(0);\n"
        _, sigs_off = self.scan_content(self.profile, "fips_off.js", code_off)
        self.assertEqual(len(sigs_off), 2)
        self.assertTrue(all(s["kind"] == SignalKind.NODE_FIPS_DISABLED for s in sigs_off))

        code_commented = "// crypto.setFips(true);\n"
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
# MAIN ENTRYPOINT
# ==============================================================================

if __name__ == "__main__":
    unittest.main()
