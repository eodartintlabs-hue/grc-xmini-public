#!/usr/bin/env python3
"""
fips_parity.py - Golden Capture & Zero-Diff Parity Harness for GRC-xMINI FIPS & CryptoScan
==========================================================================================

Zero External Dependencies: 100% Python 3.9+ Standard Library.

Captures and compares normalized deliverables produced by `./grc fips`
(`scripts/fips_discovery.py`) and `./grc crypto` (`scripts/crypto_lib_scan.py`)
for a target workspace without ever writing to `artifacts/pick-up/`.

Captured normalized artifacts per workspace:
  1. `fips_findings.json`    (`fips -f json`)
  2. `cbom.cdx.json`         (`fips -f cbom`)
  3. `fips_findings.sarif`   (`fips -f sarif`)
  4. `cmvp_mapping.md`       (`fips -f cmvp`)
  5. `fips_assessment.md`    (`fips -f markdown`)
  6. `terminal_preview.txt`  (`fips --dry-run`)
  7. `fips_provenance.json`  (`fips -e <tmp_ev>` full `write_deliverables()` run)
  8. `deliverables_meta.json` (sorted 7-file list, live `sha256sum` format & digest
                               self-consistency verification, and CLI exit codes for
                               default, `--fail-on FAIL`, and `--fail-on NEEDS_REVIEW`)
  9. `crypto_findings.json`  (`crypto -f json`)

CLI Usage:
  python3 testing/fips_parity.py capture -w <workspace> -o <golden_dir>
  python3 testing/fips_parity.py compare -w <workspace> -g <golden_dir>
"""

import argparse
import difflib
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

REPO_ROOT = Path(__file__).resolve().parent.parent
FIPS_SCRIPT = REPO_ROOT / "scripts" / "fips_discovery.py"
CRYPTO_SCRIPT = REPO_ROOT / "scripts" / "crypto_lib_scan.py"

EXPECTED_DELIVERABLES: Tuple[str, ...] = (
    "cbom.cdx.json",
    "cmvp_mapping.md",
    "fips_assessment.md",
    "fips_findings.json",
    "fips_findings.sarif",
    "fips_provenance.json",
    "sha256sum",
)

JSON_ARTIFACTS: Tuple[str, ...] = (
    "fips_findings.json",
    "cbom.cdx.json",
    "fips_findings.sarif",
    "fips_provenance.json",
    "deliverables_meta.json",
    "crypto_findings.json",
)

TEXT_ARTIFACTS: Tuple[str, ...] = (
    "cmvp_mapping.md",
    "fips_assessment.md",
    "terminal_preview.txt",
)

ALL_ARTIFACTS: Tuple[str, ...] = (
    "fips_findings.json",
    "cbom.cdx.json",
    "fips_findings.sarif",
    "cmvp_mapping.md",
    "fips_assessment.md",
    "terminal_preview.txt",
    "fips_provenance.json",
    "deliverables_meta.json",
    "crypto_findings.json",
)

_SHA256SUM_LINE_RE = re.compile(r"^(?P<digest>[a-f0-9]{64})  (?P<filename>[^\s/\\]+)$")

# Anchored header normalization patterns for Markdown / CMVP / Terminal text.
# Intentionally narrow so catalog `last_updated` dates, `retrieved_at` dates,
# FIPS 140-2 historical cutoff dates, and dependency version rows stay intact.
_GENERATED_HEADER_RE = re.compile(r"^> \*\*Generated\*\*:\s*.*$")
_ENGINE_HEADER_VER_RE = re.compile(
    r"^(> \*\*Engine\*\*:\s*`?FIPSDiscovery\s+)v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?(.*)$"
)
_FIPS_ENGINE_VER_RE = re.compile(
    r"\b(FIPSDiscovery\s+)v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?\b"
)
_TARGET_ID_HEADER_RE = re.compile(r"^(> \*\*Target Identifier\*\*:\s*`)([^`]+)(`\s*)$")
_TERMINAL_TARGET_WS_RE = re.compile(r"^(\s*Target Workspace\s*:\s*<WS>\s*\()([^)]+)(\)\s*)$")
_REPORT_PATH_LINE_RE = re.compile(r"^(\s*Report Path\s*:\s*).*$")

_SARIF_TIMESTAMP_KEYS = frozenset({
    "generated_at",
    "timestamp",
    "startTimeUtc",
    "endTimeUtc",
})


# ==============================================================================
# HELPERS: PROVENANCE DETECTION, PATH REPLACEMENT & SUBPROCESS EXECUTION
# ==============================================================================

def _sha256_file(path: Path, block_size: int = 65536) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(block_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _detect_workspace_provenance(ws: Path) -> Tuple[bool, Optional[str]]:
    """
    Returns `(True, identifier)` when `bundle_provenance.json` or `ami_provenance.json`
    exists in `ws` and supplies an explicit target/bundle/AMI identifier; otherwise
    `(False, None)`.
    """
    for pname in ("bundle_provenance.json", "ami_provenance.json"):
        p = ws / pname
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    ident = (
                        data.get("target_identifier")
                        or data.get("bundle_identifier")
                        or data.get("ami_identifier")
                    )
                    if ident:
                        return True, str(ident)
            except Exception:
                pass
    return False, None


def _build_path_replacements(
    ws: Path,
    ev_dir: Optional[Path] = None,
    repo_root: Path = REPO_ROOT,
) -> List[Tuple[str, str]]:
    """
    Builds `(raw_path, placeholder)` replacement pairs sorted longest-first so nested
    paths (e.g. `<REPO>/ephemeral_kb` or macOS `/private/var/...` vs `/var/...`) always
    match the most specific placeholder first.
    """
    pairs: Dict[str, str] = {}

    def _add(p: Optional[Path], token: str) -> None:
        if p is None:
            return
        candidates = []
        try:
            candidates.append(str(p.resolve()))
        except OSError:
            pass
        try:
            candidates.append(str(p.absolute()))
        except OSError:
            pass
        candidates.append(str(p))
        for raw in candidates:
            clean = raw.rstrip("/\\")
            if clean and clean not in pairs:
                pairs[clean] = token

    # Register most specific targets first in case two paths coincide.
    _add(ev_dir, "<EV>")
    _add(ws, "<WS>")
    _add(repo_root, "<REPO>")

    return sorted(pairs.items(), key=lambda kv: len(kv[0]), reverse=True)


def _replace_paths_in_str(text: str, replacements: Sequence[Tuple[str, str]]) -> str:
    out = text
    for raw, token in replacements:
        if raw and raw in out:
            out = out.replace(raw, token)
    return out


def _normalize_json_strings_and_drop_keys(
    obj: Any,
    replacements: Sequence[Tuple[str, str]],
    drop_keys: frozenset = frozenset(),
) -> Any:
    """
    Recursively clones JSON structures, dropping exact keys in `drop_keys` at any depth
    and normalizing path substrings in strings. Preserves exact list ordering.
    """
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if k in drop_keys:
                continue
            out[k] = _normalize_json_strings_and_drop_keys(v, replacements, drop_keys)
        return out
    if isinstance(obj, list):
        return [
            _normalize_json_strings_and_drop_keys(item, replacements, drop_keys)
            for item in obj
        ]
    if isinstance(obj, str):
        return _replace_paths_in_str(obj, replacements)
    return obj


def _run_cmd(
    cmd: Sequence[str],
    *,
    allowed_exit_codes: Sequence[int] = (0, 2),
    require_nonempty_stdout: bool = True,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        list(cmd),
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    stderr_text = proc.stderr or ""
    if "Traceback (most recent call last):" in stderr_text or "[FATAL]" in stderr_text:
        raise RuntimeError(
            f"Command failed fatally (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDERR:\n{stderr_text}"
        )
    if proc.returncode not in allowed_exit_codes:
        raise RuntimeError(
            f"Unexpected exit code {proc.returncode} (expected one of {list(allowed_exit_codes)}) "
            f"for command: {' '.join(cmd)}\nSTDERR:\n{stderr_text}"
        )
    if require_nonempty_stdout and not (proc.stdout or "").strip():
        raise RuntimeError(
            f"Command produced empty stdout (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDERR:\n{stderr_text}"
        )
    return proc


# ==============================================================================
# STRICT ARTIFACT NORMALIZERS
# ==============================================================================

def normalize_envelope(
    data: Dict[str, Any],
    *,
    ws: Path,
    has_prov_id: bool,
    replacements: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """
    Normalizes `fips_findings.json` envelope:
      - Drops `generated_at`, `engine.version`, and any key named `workspace_path` at any depth.
      - NEVER sorts `findings` (or any list).
      - Normalizes `target.identifier` -> `<WS_NAME>` ONLY when no provenance file exists.
    """
    norm = _normalize_json_strings_and_drop_keys(
        data,
        replacements,
        drop_keys=frozenset({"workspace_path"}),
    )
    norm.pop("generated_at", None)
    if isinstance(norm.get("engine"), dict):
        norm["engine"].pop("version", None)
    if not has_prov_id and isinstance(norm.get("target"), dict):
        if norm["target"].get("identifier") == ws.resolve().name:
            norm["target"]["identifier"] = "<WS_NAME>"
    return norm


def normalize_cbom(
    data: Dict[str, Any],
    *,
    ws: Path,
    has_prov_id: bool,
    prov_ident: Optional[str],
    replacements: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """
    Normalizes `cbom.cdx.json`:
      - Drops `serialNumber`, `metadata.timestamp`, and `metadata.tools[*].version`
        (handling both CycloneDX 1.6 `metadata.tools.components[]` and legacy `metadata.tools[]`).
      - Verifies temp workspace basename (`ws.name`) does not leak into
        `metadata.component.name` when a provenance file exists.
      - Normalizes `metadata.component.name` -> `<WS_NAME>` ONLY when no provenance file exists.
      - Preserves exact `components` ordering.
    """
    ws_name = ws.resolve().name
    raw_meta = data.get("metadata") if isinstance(data, dict) else None
    raw_comp = raw_meta.get("component") if isinstance(raw_meta, dict) else None
    raw_comp_name = raw_comp.get("name") if isinstance(raw_comp, dict) else None

    if has_prov_id and isinstance(raw_comp_name, str):
        if prov_ident is not None and ws_name != prov_ident and raw_comp_name == ws_name:
            raise ValueError(
                f"CBOM metadata.component.name leaked workspace basename '{ws_name}' "
                f"despite provenance identifier '{prov_ident}'."
            )

    norm = _normalize_json_strings_and_drop_keys(
        data,
        replacements,
        drop_keys=frozenset({"workspace_path"}),
    )
    norm.pop("serialNumber", None)
    meta = norm.get("metadata")
    if isinstance(meta, dict):
        meta.pop("timestamp", None)
        tools = meta.get("tools")
        if isinstance(tools, dict) and isinstance(tools.get("components"), list):
            for tool_comp in tools["components"]:
                if isinstance(tool_comp, dict):
                    tool_comp.pop("version", None)
        elif isinstance(tools, list):
            for tool_item in tools:
                if isinstance(tool_item, dict):
                    tool_item.pop("version", None)

        comp = meta.get("component")
        if not has_prov_id and isinstance(comp, dict):
            if comp.get("name") == ws_name:
                comp["name"] = "<WS_NAME>"
    return norm


def normalize_sarif(
    data: Dict[str, Any],
    *,
    replacements: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """
    Normalizes `fips_findings.sarif`:
      - Drops `runs[*].tool.driver.version` and any timestamp fields.
      - Preserves exact `rules` and `results` ordering.
    """
    norm = _normalize_json_strings_and_drop_keys(
        data,
        replacements,
        drop_keys=frozenset({"workspace_path"}) | _SARIF_TIMESTAMP_KEYS,
    )
    runs = norm.get("runs")
    if isinstance(runs, list):
        for run in runs:
            if not isinstance(run, dict):
                continue
            tool = run.get("tool")
            if isinstance(tool, dict):
                driver = tool.get("driver")
                if isinstance(driver, dict):
                    driver.pop("version", None)
    return norm


def normalize_provenance(
    data: Dict[str, Any],
    *,
    ws: Path,
    has_prov_id: bool,
    prov_ident: Optional[str],
    replacements: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """
    Normalizes `fips_provenance.json`:
      - Drops `generated_at`, `engine_version`, and `engine.version`.
      - Normalizes absolute `<WS>` and `<REPO>` paths (keeping `workspace_path` as `"<WS>"`).
      - Normalizes `target_identifier` -> `<WS_NAME>` ONLY when no provenance file exists.
    """
    ws_name = ws.resolve().name
    if has_prov_id and prov_ident is not None:
        raw_tgt = data.get("target_identifier")
        if isinstance(raw_tgt, str) and ws_name != prov_ident and raw_tgt == ws_name:
            raise ValueError(
                f"Provenance target_identifier leaked workspace basename '{ws_name}' "
                f"despite provenance identifier '{prov_ident}'."
            )

    norm = _normalize_json_strings_and_drop_keys(data, replacements)
    norm.pop("generated_at", None)
    norm.pop("engine_version", None)
    if isinstance(norm.get("engine"), dict):
        norm["engine"].pop("version", None)
    if not has_prov_id and norm.get("target_identifier") == ws_name:
        norm["target_identifier"] = "<WS_NAME>"
    return norm


def normalize_crypto_json(
    data: Dict[str, Any],
    *,
    ws: Path,
    has_prov_id: bool,
    replacements: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """
    Normalizes `crypto_findings.json` (`./grc crypto -f json`):
      - Drops `generated_at`, timestamp fields, `engine.version`, and any `workspace_path`.
      - Replaces `<WS>` and `<REPO>` paths.
      - Normalizes `target.identifier` -> `<WS_NAME>` ONLY when no provenance file exists.
      - Preserves exact `findings` ordering.
    """
    norm = _normalize_json_strings_and_drop_keys(
        data,
        replacements,
        drop_keys=frozenset({"workspace_path", "generated_at", "timestamp"}),
    )
    if isinstance(norm.get("engine"), dict):
        norm["engine"].pop("version", None)
    if not has_prov_id and isinstance(norm.get("target"), dict):
        if norm["target"].get("identifier") == ws.resolve().name:
            norm["target"]["identifier"] = "<WS_NAME>"
    return norm


def normalize_text_artifact(
    text: str,
    *,
    ws: Path,
    has_prov_id: bool,
    replacements: Sequence[Tuple[str, str]],
) -> str:
    """
    Normalizes Markdown (`fips_assessment.md`), CMVP (`cmvp_mapping.md`), and Terminal
    (`terminal_preview.txt`) text using ONLY anchored header patterns and explicit path
    substitutions. Preserves exact line count and never blanket-strips dates or version
    substrings so catalog metadata and dependency table rows remain fully protected.
    """
    ws_name = ws.resolve().name
    in_lines = text.splitlines()
    out_lines: List[str] = []

    for raw_line in in_lines:
        line = _replace_paths_in_str(raw_line, replacements)

        if _GENERATED_HEADER_RE.match(line):
            line = "> **Generated**: <GENERATED_AT>"
        elif _ENGINE_HEADER_VER_RE.match(line):
            line = _ENGINE_HEADER_VER_RE.sub(r"\1<ENGINE_VERSION>\2", line)
        elif _REPORT_PATH_LINE_RE.match(line):
            line = _REPORT_PATH_LINE_RE.sub(r"\1<EV>", line)
        else:
            line = _FIPS_ENGINE_VER_RE.sub(r"\1<ENGINE_VERSION>", line)

        if not has_prov_id:
            m_tgt = _TARGET_ID_HEADER_RE.match(line)
            if m_tgt and m_tgt.group(2) == ws_name:
                line = f"{m_tgt.group(1)}<WS_NAME>{m_tgt.group(3)}"
            else:
                m_ws = _TERMINAL_TARGET_WS_RE.match(line)
                if m_ws and m_ws.group(2) == ws_name:
                    line = f"{m_ws.group(1)}<WS_NAME>{m_ws.group(3)}"

        out_lines.append(line)

    return "\n".join(out_lines) + "\n"


def verify_deliverables_dir(ev_dir: Path) -> Dict[str, Any]:
    """
    Inspects the evidence directory produced by `write_deliverables()` and verifies:
      1. Exact sorted deliverable filename list.
      2. `sha256sum` line format (`^[a-f0-9]{64}  <filename>$`).
      3. Live SHA-256 self-consistency of every non-manifest deliverable in `ev_dir`.
    """
    actual_files = sorted(
        p.name for p in ev_dir.iterdir() if p.is_file() and not p.name.startswith(".")
    )
    non_manifest_files = [name for name in actual_files if name != "sha256sum"]

    errors: List[str] = []
    sha_entries: List[str] = []
    format_valid = True
    self_consistent = True

    manifest_path = ev_dir / "sha256sum"
    if not manifest_path.is_file():
        format_valid = False
        self_consistent = False
        errors.append("Missing sha256sum manifest file in evidence directory.")
    else:
        raw_lines = manifest_path.read_text(encoding="utf-8").splitlines()
        seen_entries: Dict[str, str] = {}
        for idx, line in enumerate(raw_lines, start=1):
            m = _SHA256SUM_LINE_RE.match(line)
            if not m:
                format_valid = False
                self_consistent = False
                errors.append(f"sha256sum line {idx} has invalid format: {line!r}")
                continue
            digest = m.group("digest")
            fname = m.group("filename")
            if fname in seen_entries:
                format_valid = False
                self_consistent = False
                errors.append(f"sha256sum duplicate entry for '{fname}' on line {idx}")
                continue
            seen_entries[fname] = digest
            sha_entries.append(fname)

        if sorted(seen_entries.keys()) != non_manifest_files:
            self_consistent = False
            missing_from_manifest = sorted(set(non_manifest_files) - set(seen_entries.keys()))
            extra_in_manifest = sorted(set(seen_entries.keys()) - set(non_manifest_files))
            if missing_from_manifest:
                errors.append(f"Files missing from sha256sum: {missing_from_manifest}")
            if extra_in_manifest:
                errors.append(f"Unexpected entries in sha256sum: {extra_in_manifest}")

        if sha_entries != sorted(sha_entries):
            format_valid = False
            errors.append(f"sha256sum entries are not sorted: {sha_entries}")

        for fname, expected_digest in seen_entries.items():
            fpath = ev_dir / fname
            if not fpath.is_file():
                self_consistent = False
                errors.append(f"sha256sum references missing file: '{fname}'")
                continue
            live_digest = _sha256_file(fpath)
            if live_digest != expected_digest:
                self_consistent = False
                errors.append(
                    f"sha256sum mismatch for '{fname}': manifest={expected_digest}, live={live_digest}"
                )

    return {
        "deliverable_count": len(actual_files),
        "deliverable_files": actual_files,
        "sha256sum_entries": sha_entries,
        "sha256sum_format_valid": format_valid,
        "sha256sum_self_consistent": self_consistent,
        "sha256sum_errors": errors,
    }


# ==============================================================================
# PUBLIC API: COLLECT, CAPTURE, COMPARE
# ==============================================================================

def collect_normalized_bundle(ws: Union[Path, str]) -> Dict[str, Any]:
    """
    Runs `./grc fips` (all single formats, `--dry-run`, full `-e <tmp_ev>` deliverable
    sealing, and `--fail-on` exit code probes) and `./grc crypto` (`-f json`) against
    workspace `ws`, returning a dictionary mapping each artifact filename to its
    normalized object (dict for JSON artifacts, str for text artifacts).

    Never writes to `artifacts/pick-up/`.
    """
    ws_path = Path(ws).resolve()
    if not ws_path.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: {ws_path}")

    has_prov_id, prov_ident = _detect_workspace_provenance(ws_path)
    base_replacements = _build_path_replacements(ws_path)

    # 1-5. Single-format FIPS deliverables via stdout (writes nothing to disk)
    proc_json = _run_cmd([sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "-f", "json"])
    proc_cbom = _run_cmd([sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "-f", "cbom"])
    proc_sarif = _run_cmd([sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "-f", "sarif"])
    proc_cmvp = _run_cmd([sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "-f", "cmvp"])
    proc_md = _run_cmd([sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "-f", "markdown"])

    # 6. Terminal preview (`--dry-run`, writes nothing to disk)
    proc_term = _run_cmd([sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "--dry-run"])

    # 7. Full `write_deliverables()` run into an isolated TemporaryDirectory
    with tempfile.TemporaryDirectory(prefix="grc_fips_parity_ev_") as tmp_ev_str:
        tmp_ev = Path(tmp_ev_str)
        ev_replacements = _build_path_replacements(ws_path, ev_dir=tmp_ev)

        proc_ev = _run_cmd([sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "-e", str(tmp_ev)])
        default_rc = proc_ev.returncode

        deliv_meta = verify_deliverables_dir(tmp_ev)

        prov_path = tmp_ev / "fips_provenance.json"
        if not prov_path.is_file():
            raise RuntimeError(f"write_deliverables() did not create {prov_path.name}")
        raw_prov = json.loads(prov_path.read_text(encoding="utf-8"))
        norm_prov = normalize_provenance(
            raw_prov,
            ws=ws_path,
            has_prov_id=has_prov_id,
            prov_ident=prov_ident,
            replacements=ev_replacements,
        )

    # 8. CLI exit code checks via `--dry-run --fail-on ...` (no pick-up folders created)
    proc_fail = _run_cmd(
        [sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "--dry-run", "--fail-on", "FAIL"],
        allowed_exit_codes=(0, 1, 2),
    )
    proc_nr = _run_cmd(
        [sys.executable, str(FIPS_SCRIPT), "-w", str(ws_path), "--dry-run", "--fail-on", "NEEDS_REVIEW"],
        allowed_exit_codes=(0, 1, 2),
    )
    deliv_meta["exit_codes"] = {
        "default": default_rc,
        "fail_on_FAIL": proc_fail.returncode,
        "fail_on_NEEDS_REVIEW": proc_nr.returncode,
    }

    # 9. CryptoScan JSON (`./grc crypto -w <ws> -f json`)
    proc_crypto = _run_cmd(
        [sys.executable, str(CRYPTO_SCRIPT), "-w", str(ws_path), "-f", "json"],
        allowed_exit_codes=(0,),
    )

    norm_envelope = normalize_envelope(
        json.loads(proc_json.stdout),
        ws=ws_path,
        has_prov_id=has_prov_id,
        replacements=base_replacements,
    )
    norm_cbom = normalize_cbom(
        json.loads(proc_cbom.stdout),
        ws=ws_path,
        has_prov_id=has_prov_id,
        prov_ident=prov_ident,
        replacements=base_replacements,
    )
    norm_sarif = normalize_sarif(
        json.loads(proc_sarif.stdout),
        replacements=base_replacements,
    )
    norm_cmvp = normalize_text_artifact(
        proc_cmvp.stdout,
        ws=ws_path,
        has_prov_id=has_prov_id,
        replacements=base_replacements,
    )
    norm_md = normalize_text_artifact(
        proc_md.stdout,
        ws=ws_path,
        has_prov_id=has_prov_id,
        replacements=base_replacements,
    )
    norm_term = normalize_text_artifact(
        proc_term.stdout,
        ws=ws_path,
        has_prov_id=has_prov_id,
        replacements=base_replacements,
    )
    norm_crypto = normalize_crypto_json(
        json.loads(proc_crypto.stdout),
        ws=ws_path,
        has_prov_id=has_prov_id,
        replacements=base_replacements,
    )

    return {
        "fips_findings.json": norm_envelope,
        "cbom.cdx.json": norm_cbom,
        "fips_findings.sarif": norm_sarif,
        "cmvp_mapping.md": norm_cmvp,
        "fips_assessment.md": norm_md,
        "terminal_preview.txt": norm_term,
        "fips_provenance.json": norm_prov,
        "deliverables_meta.json": deliv_meta,
        "crypto_findings.json": norm_crypto,
    }


def _serialize_artifact(name: str, value: Any) -> str:
    if name in JSON_ARTIFACTS:
        return json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    text = str(value)
    return text if text.endswith("\n") else text + "\n"


def capture_workspace(ws: Union[Path, str], out_dir: Union[Path, str]) -> None:
    """
    Captures all normalized FIPS + CryptoScan parity artifacts for `ws` into `out_dir`.
    Fails loudly if `write_deliverables()` fails live `sha256sum` self-consistency checks.
    """
    bundle = collect_normalized_bundle(ws)
    meta = bundle["deliverables_meta.json"]
    if not meta.get("sha256sum_format_valid") or not meta.get("sha256sum_self_consistent"):
        raise RuntimeError(
            f"Refusing to capture golden: sha256sum verification failed: {meta.get('sha256sum_errors')}"
        )
    if meta.get("deliverable_count") != len(EXPECTED_DELIVERABLES):
        raise RuntimeError(
            f"Refusing to capture golden: expected {len(EXPECTED_DELIVERABLES)} deliverables, "
            f"got {meta.get('deliverable_count')} ({meta.get('deliverable_files')})"
        )

    dest = Path(out_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for name in ALL_ARTIFACTS:
        content = _serialize_artifact(name, bundle[name])
        (dest / name).write_text(content, encoding="utf-8")


def _unified_diff(name: str, golden_lines: List[str], actual_lines: List[str]) -> str:
    diff_iter = difflib.unified_diff(
        golden_lines,
        actual_lines,
        fromfile=f"golden/{name}",
        tofile=f"actual/{name}",
        lineterm="",
    )
    return "\n".join(diff_iter)


def compare_workspace(ws: Union[Path, str], golden_dir: Union[Path, str]) -> List[str]:
    """
    Runs parity collection against `ws` and compares every normalized artifact against
    `golden_dir`. Returns a list of human-readable diff/mismatch descriptions (empty
    list means 100% zero-diff parity).
    """
    gdir = Path(golden_dir).resolve()
    if not gdir.is_dir():
        return [f"Golden directory does not exist: {gdir}"]

    bundle = collect_normalized_bundle(ws)
    diffs: List[str] = []

    meta = bundle["deliverables_meta.json"]
    if not meta.get("sha256sum_format_valid") or not meta.get("sha256sum_self_consistent"):
        diffs.append(
            f"deliverables_meta.json: live sha256sum verification failed: {meta.get('sha256sum_errors')}"
        )

    for name in ALL_ARTIFACTS:
        golden_file = gdir / name
        if not golden_file.is_file():
            diffs.append(f"{name}: missing golden file at {golden_file}")
            continue

        golden_raw = golden_file.read_text(encoding="utf-8")
        actual_raw = _serialize_artifact(name, bundle[name])

        if name in JSON_ARTIFACTS:
            try:
                golden_obj = json.loads(golden_raw)
            except json.JSONDecodeError as exc:
                diffs.append(f"{name}: invalid JSON in golden file ({exc})")
                continue

            golden_canon = json.dumps(golden_obj, indent=2, ensure_ascii=False) + "\n"
            if golden_canon != actual_raw:
                g_lines = golden_canon.splitlines()
                a_lines = actual_raw.splitlines()
                udiff = _unified_diff(name, g_lines, a_lines)
                diffs.append(f"{name}: JSON mismatch\n{udiff}")
        else:
            g_lines = golden_raw.splitlines()
            a_lines = actual_raw.splitlines()
            if len(g_lines) != len(a_lines):
                udiff = _unified_diff(name, g_lines, a_lines)
                diffs.append(
                    f"{name}: normalized line count mismatch "
                    f"(golden={len(g_lines)}, actual={len(a_lines)})\n{udiff}"
                )
            elif g_lines != a_lines:
                udiff = _unified_diff(name, g_lines, a_lines)
                diffs.append(f"{name}: content mismatch\n{udiff}")

    return diffs


# ==============================================================================
# CLI ENTRY POINT
# ==============================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fips_parity.py",
        description="Golden capture and zero-diff parity harness for GRC-xMINI FIPS & CryptoScan.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_cap = sub.add_parser("capture", help="Capture normalized golden artifacts for a workspace.")
    p_cap.add_argument("-w", "--workspace", required=True, help="Target workspace directory.")
    p_cap.add_argument("-o", "--output", required=True, help="Destination golden directory.")

    p_cmp = sub.add_parser("compare", help="Compare live workspace output against a golden directory.")
    p_cmp.add_argument("-w", "--workspace", required=True, help="Target workspace directory.")
    p_cmp.add_argument("-g", "--golden", required=True, help="Golden directory to compare against.")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "capture":
        ws = Path(args.workspace).resolve()
        out_dir = Path(args.output).resolve()
        capture_workspace(ws, out_dir)
        print(f"[SUCCESS] Captured {len(ALL_ARTIFACTS)} normalized parity artifacts to: {out_dir}")
        return 0

    if args.command == "compare":
        ws = Path(args.workspace).resolve()
        golden_dir = Path(args.golden).resolve()
        diffs = compare_workspace(ws, golden_dir)
        if not diffs:
            print(f"[PASS] Zero-diff parity verified across {len(ALL_ARTIFACTS)} artifacts against: {golden_dir}")
            return 0
        print(f"[FAIL] Parity mismatch ({len(diffs)} difference(s)) against: {golden_dir}", file=sys.stderr)
        for entry in diffs:
            print("-" * 72, file=sys.stderr)
            print(entry, file=sys.stderr)
        return 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
