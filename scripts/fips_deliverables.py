#!/usr/bin/env python3
"""
fips_deliverables.py - FIPS 140-3 CBOM, SARIF, Markdown, Provenance & Sealing Builders
======================================================================================

Renders and cryptographically seals the 7 `FIPSDiscovery` assessment deliverables
from a frozen, read-only `AssessmentResult` snapshot:
  1. `fips_findings.json`    (Normalized Finding Envelope `v1.1.0`)
  2. `cbom.cdx.json`         (CycloneDX 1.6 Cryptographic Bill of Materials)
  3. `fips_findings.sarif`   (SARIF v2.1.0 actionable findings)
  4. `cmvp_mapping.md`       (NIST CMVP module mapping & approved-mode traceability)
  5. `fips_assessment.md`    (Executive & technical conformance assessment report)
  6. `fips_provenance.json`  (Chain-of-custody & catalog SHA-256 provenance record)
  7. `sha256sum`             (Cryptographic digest manifest sealing all deliverables)

Design Invariants:
  - 100% Python 3.9+ Standard Library only; zero third-party dependencies.
  - Zero disk I/O at import time.
  - Acyclic imports: imports `{grc_common, fips_profiles.base}` and never imports
    `fips_discovery`.
  - Builders accept a frozen `AssessmentResult` whose nested containers are
    immutable (`tuple`, `frozenset`, `MappingProxyType`), guaranteeing rendering
    can never mutate post-evaluation engine state.
"""

import dataclasses
import json
import os
import sys
import uuid
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from fips_profiles.base import CryptoAssetRecord
    from grc_common import sha256_file, utc_now_iso, utc_now_str
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from fips_profiles.base import CryptoAssetRecord
    from grc_common import sha256_file, utc_now_iso, utc_now_str


# ==============================================================================
# IMMUTABILITY & JSON SERIALIZATION HELPERS
# ==============================================================================

def _freeze_view(value: Any) -> Any:
    """Recursively converts dicts/lists/sets into read-only MappingProxyType/tuple/frozenset views."""
    if isinstance(value, MappingProxyType):
        return MappingProxyType({k: _freeze_view(v) for k, v in value.items()})
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_view(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_view(v) for v in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_view(v) for v in value)
    return value


def _to_jsonable(value: Any) -> Any:
    """Recursively converts read-only MappingProxyType/tuple views back into plain JSON-serializable objects."""
    if isinstance(value, Mapping):
        return {str(k): _to_jsonable(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_to_jsonable(v) for v in value]
    if isinstance(value, list):
        return [_to_jsonable(v) for v in value]
    if isinstance(value, frozenset):
        return sorted(_to_jsonable(v) for v in value)
    return value


# ==============================================================================
# FROZEN READ-ONLY ASSESSMENT RESULT SNAPSHOT
# ==============================================================================

@dataclasses.dataclass(frozen=True)
class AssessmentResult:
    """
    Immutable post-evaluation snapshot consumed by all `fips_deliverables` builders.

    All nested mappings and sequences are recursively frozen in `__post_init__` so
    deliverable renderers cannot mutate findings, assets, or scope metadata.
    """

    engine_name: str
    engine_version: str
    workspace_root: Path
    envelope: Mapping[str, Any]
    findings: Tuple[Mapping[str, Any], ...]
    assets: Tuple[CryptoAssetRecord, ...]
    config_signals: Tuple[Mapping[str, Any], ...]
    cmvp_mappings: Tuple[Mapping[str, Any], ...]
    mode_flags: FrozenSet[str]
    target_metadata: Mapping[str, Any]
    staleness_warning: Optional[str]
    cmvp_integrity: Mapping[str, str]
    cmvp_catalog: Mapping[str, Any]
    files_inspected: Mapping[str, int]
    languages_summary: Tuple[Mapping[str, Any], ...]
    limitations: Tuple[str, ...]
    default_evidence_slug: str = "fips"

    def __post_init__(self) -> None:
        object.__setattr__(self, "workspace_root", Path(self.workspace_root).resolve())
        object.__setattr__(self, "envelope", _freeze_view(self.envelope))
        object.__setattr__(self, "findings", tuple(_freeze_view(f) for f in self.findings))
        object.__setattr__(self, "assets", tuple(self.assets))
        object.__setattr__(self, "config_signals", tuple(_freeze_view(s) for s in self.config_signals))
        object.__setattr__(self, "cmvp_mappings", tuple(_freeze_view(m) for m in self.cmvp_mappings))
        object.__setattr__(self, "mode_flags", frozenset(self.mode_flags))
        object.__setattr__(self, "target_metadata", _freeze_view(self.target_metadata))
        object.__setattr__(self, "cmvp_integrity", _freeze_view(self.cmvp_integrity))
        object.__setattr__(self, "cmvp_catalog", _freeze_view(self.cmvp_catalog))
        object.__setattr__(self, "files_inspected", _freeze_view(self.files_inspected))
        object.__setattr__(self, "languages_summary", tuple(_freeze_view(x) for x in self.languages_summary))
        object.__setattr__(self, "limitations", tuple(str(x) for x in self.limitations))


# ==============================================================================
# DELIVERABLE BUILDERS & CRYPTOGRAPHIC SEALING
# ==============================================================================

def build_cbom_cyclonedx(result: AssessmentResult) -> Dict[str, Any]:
    """Emits a CycloneDX 1.6 Cryptographic Bill of Materials (`cbom.cdx.json`)."""
    components: List[Dict[str, Any]] = []
    seen_refs: Set[str] = set()

    # 1. Source/config cryptographic assets
    for idx, asset in enumerate(result.assets, start=1):
        bom_ref = f"crypto-asset:{idx}:{asset.name}:{asset.file_path}:{asset.line_start or 0}"
        if bom_ref in seen_refs:
            continue
        seen_refs.add(bom_ref)

        crypto_props: Dict[str, Any] = {"assetType": asset.asset_type}
        if asset.asset_type == "algorithm":
            alg_props: Dict[str, Any] = {"primitive": asset.purpose}
            if asset.mode:
                alg_props["mode"] = asset.mode.lower()
            if asset.key_bits is not None:
                alg_props["parameterSetIdentifier"] = str(asset.key_bits)
            if asset.curve:
                alg_props["curve"] = asset.curve
            crypto_props["algorithmProperties"] = alg_props
        elif asset.asset_type == "protocol":
            crypto_props["protocolProperties"] = {"type": "tls", "version": asset.name}

        occurrences = [{"location": asset.file_path, **({"line": asset.line_start} if asset.line_start else {})}]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": asset.name,
            "cryptoProperties": crypto_props,
            "evidence": {"occurrences": occurrences},
            "properties": [
                {"name": "grc:language", "value": asset.language},
                {"name": "grc:api", "value": asset.api},
                {"name": "grc:detection_method", "value": asset.detection_method},
                {"name": "grc:confidence", "value": asset.confidence},
            ],
        })

    # 2. Cryptographic module / library dependencies
    for m in result.cmvp_mappings:
        ref = f"crypto-module:{m['ecosystem']}:{m['dependency']}@{m['version']}"
        if ref in seen_refs:
            continue
        seen_refs.add(ref)
        props = [
            {"name": "grc:ecosystem", "value": m["ecosystem"]},
            {"name": "grc:manifest", "value": m["manifest"]},
            {"name": "grc:fips_determination", "value": m["determination"]},
        ]
        for c in m["certificates"]:
            props.append({"name": "grc:cmvp_cert", "value": f"#{c['cert_number']} ({c['standard']} - {c['status']})"})
        comp: Dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "name": m["dependency"],
            "properties": props,
        }
        if m["version"] != "Unknown":
            comp["version"] = m["version"]
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": f"GRC-xMINI {result.engine_name}",
                        "version": result.engine_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": result.target_metadata["identifier"],
            },
        },
        "components": components,
    }


def build_sarif(result: AssessmentResult) -> Dict[str, Any]:
    """Emits SARIF 2.1.0 for actionable assessment findings (`FAIL`, `WARN`, `NEEDS_REVIEW`, `CANNOT_DETERMINE_STATICALLY`)."""
    rules_index: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}

    for f in result.findings:
        if f["determination"] == "PASS":
            continue
        rid = f["rule_id"]
        controls_list = list(f["controls"])
        if rid not in rules_index:
            rules_index[rid] = {
                "id": rid,
                "shortDescription": {"text": f["title"]},
                "help": {"text": f.get("remediation") or f["message"]},
                "properties": {
                    "tags": ["security", "cryptography", "FIPS-140-3"] + controls_list,
                },
            }
        sev = f.get("severity", "INFO")
        loc_obj = f["location"]
        phys_loc: Dict[str, Any] = {
            "artifactLocation": {"uri": loc_obj.get("path", "workspace")},
        }
        if loc_obj.get("line_start"):
            phys_loc["region"] = {"startLine": loc_obj["line_start"]}

        results.append({
            "ruleId": rid,
            "level": level_map.get(sev, "warning") if f["determination"] in ("FAIL", "WARN") else "note",
            "message": {"text": f"[{f['determination']}] {f['message']}"},
            "locations": [{"physicalLocation": phys_loc}],
            "partialFingerprints": {"primaryLocationLineHash": f["finding_id"]},
            "properties": {
                "determination": f["determination"],
                "determination_detail": f.get("determination_detail", ""),
                "controls": controls_list,
                "aoc": f["aoc"]["id"],
                "confidence": f["detection"]["confidence"],
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": f"GRC-xMINI {result.engine_name}",
                        "version": result.engine_version,
                        "informationUri": "https://csrc.nist.gov/projects/cryptographic-module-validation-program",
                        "rules": list(rules_index.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def build_cmvp_mapping_markdown(result: AssessmentResult) -> str:
    """Generates `cmvp_mapping.md` without using 'compliant' or 'certified' claims."""
    now = utc_now_str()
    tgt = result.target_metadata["identifier"]
    meta = result.cmvp_catalog.get("catalog_metadata", {})

    lines = [
        "# NIST CMVP Cryptographic Module Mapping & Approved-Mode Traceability",
        "",
        f"> **Target Identifier**: `{tgt}`  ",
        f"> **Generated**: `{now}`  ",
        f"> **CMVP Reference Snapshot**: `v{meta.get('version', '1.0.0')}` (Retrieved `{meta.get('retrieved_at', 'N/A')}`)  ",
        "> **Primary Control**: NIST SP 800-53 Rev. 5 `SC-13` (Cryptographic Protection) & `IA-7`  ",
        "",
        "---",
        "",
        "## 1. Module Validation & Configuration Intent Matrix",
        "",
        "> **Assessment Framing**: FIPS 140-3 validates cryptographic modules through NIST CMVP, never whole applications or source repositories. Static mapping identifies candidate CMVP certificates and configuration intent only; runtime Operational Environment (OE) verification is mandatory. Note that all FIPS 140-2 certificates moved to **Historical** status on **2026-09-21**.",
        "",
    ]
    if result.staleness_warning:
        lines.extend([f"> [!WARNING]\n> {result.staleness_warning}", ""])

    if not result.cmvp_mappings:
        lines.append("*No cryptographic library dependencies were detected in workspace manifests or shared objects.*")
    else:
        lines.extend([
            "| Dependency / Module | Version | Ecosystem | Manifest | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence | Verification Condition |",
            "| :--- | :---: | :---: | :--- | :---: | :--- | :--- | :--- |",
        ])
        for m in result.cmvp_mappings:
            certs_str = (
                ", ".join(f"`#{c['cert_number']}` ({c['standard']} · {c['status']})" for c in m["certificates"])
                if m["certificates"]
                else "*None (`NOT_VALIDATED`)*"
            )
            evid_str = ", ".join(f"`{e}`" for e in m["approved_mode_evidence"]) if m["approved_mode_evidence"] else "*None in repo*"
            note = m["condition_note"].replace("|", "\\|")
            lines.append(
                f"| **{m['dependency']}** | `{m['version']}` | `{m['ecosystem']}` | `{m['manifest']}` | "
                f"`{m['determination']}` (`{m['determination_detail']}`) | {certs_str} | {evid_str} | {note} |"
            )

    lines.extend([
        "",
        "---",
        f"*Catalog Integrity (`rules/cmvp_catalog.json`)*: SHA-256 `{result.cmvp_integrity['sha256']}` ({result.cmvp_integrity['signature_status']})",
        "",
    ])
    return "\n".join(lines)


def build_assessment_markdown(result: AssessmentResult) -> str:
    """
    Generates `fips_assessment.md` strictly adhering to Handoff §1.1 & §4.5:
    Uses 'conformance indicators' and 'assessment findings' rather than overclaiming 'compliant' or 'certified'.
    """
    now = utc_now_str()
    tgt = result.target_metadata["identifier"]
    fi = result.files_inspected
    counts = {
        "FAIL": sum(1 for f in result.findings if f["determination"] == "FAIL"),
        "WARN": sum(1 for f in result.findings if f["determination"] == "WARN"),
        "NEEDS_REVIEW": sum(1 for f in result.findings if f["determination"] == "NEEDS_REVIEW"),
        "CANNOT_DETERMINE_STATICALLY": sum(1 for f in result.findings if f["determination"] == "CANNOT_DETERMINE_STATICALLY"),
        "PASS": sum(1 for f in result.findings if f["determination"] == "PASS"),
    }

    lines = [
        "# Static FIPS 140-3 Cryptographic Conformance Assessment",
        "",
        f"> **Target Identifier**: `{tgt}`  ",
        f"> **Generated**: `{now}`  ",
        f"> **Engine**: `{result.engine_name} v{result.engine_version}` (Pure Python Stdlib)  ",
        (
            f"> **Files Inspected**: `{fi['total']}` "
            f"(Python: `{fi['python']}`, Polyglot Source: `{fi['polyglot_source']}`, "
            f"Manifests: `{fi['manifests']}`, Deploy/IaC: `{fi['deploy_iac']}`, "
            f"OS Config: `{fi['os_config']}`; Workspace Total: `{fi['workspace_files_total']}`)  "
        ),
        "> **NIST SP 800-53 Rev. 5 Controls**: `SC-13` (Primary), `SC-12`, `SC-8(1)`, `SC-28(1)`, `IA-7`, `SC-23`, `CM-6`  ",
        "",
        "---",
        "",
        "## 1. Scope, Framing & Static Analysis Limitations",
        "",
    ]
    if fi["total"] == 0:
        lines.extend([
            "> [!WARNING]",
            "> **No assessable files found**: Static inspection found `0` assessable cryptographic source, manifest, deploy/IaC, or OS configuration files in the target workspace. Zero findings do not indicate a clean posture.",
            "",
        ])
    lines.extend([
        "* **Module Validation Scope**: FIPS 140-3 validates **cryptographic modules** through the NIST Cryptographic Module Validation Program (CMVP). Applications and source code repositories are **not** module-validated as a whole.",
        "* **Assessment Question**: This assessment evaluates static evidence for the question: *\"Does this code perform all security-relevant cryptography through a FIPS 140-3 validated module, configured in its approved mode, using only approved algorithms and parameters?\"*",
        "* **Historical FIPS 140-2 Sunset**: All FIPS 140-2 module validation certificates transitioned to **Historical** status on **2026-09-21** and are flagged as assessment findings requiring migration to active FIPS 140-3 modules.",
        "* **Indeterminate Static Posture**: Where static source or manifest inspection cannot confirm runtime module linkage, Operational Environment (OE), or approved-mode execution, the determination is recorded as `CANNOT_DETERMINE_STATICALLY` or `NEEDS_REVIEW`, never as a positive pass.",
        "",
        "### Run-Specific Limitations",
    ])
    for lim in result.limitations:
        lines.append(f"* {lim}")

    lines.extend([
        "",
        "---",
        "",
        "## 2. Summary by Determination",
        "",
        "| Determination | Count | Assessment Interpretation |",
        "| :--- | :---: | :--- |",
        f"| **`FAIL` (Assessment Findings)** | **{counts['FAIL']}** | Disallowed algorithm/mode/parameter, disabled FIPS configuration, unvalidated library, or Historical 140-2 module |",
        f"| **`WARN` (Assessment Warnings)** | **{counts['WARN']}** | Sub-baseline cryptographic configuration or library warning |",
        f"| **`NEEDS_REVIEW`** | **{counts['NEEDS_REVIEW']}** | Context-dependent primitive or unpinned dependency version requiring human disposition |",
        f"| **`CANNOT_DETERMINE_STATICALLY`** | **{counts['CANNOT_DETERMINE_STATICALLY']}** | Capable module detected, but runtime linkage/OE/approved mode cannot be proven statically |",
        f"| **`PASS` (Conformance Indicators)** | **{counts['PASS']}** | Approved algorithm/parameter or explicit approved-mode configuration indicator |",
        "",
        "### Languages Assessed",
        "",
    ])

    languages_summary: Sequence[Mapping[str, Any]] = result.languages_summary
    if not languages_summary:
        lines.append("*No language-specific source files, manifests, or language configuration signals were assessed.*")
    else:
        lines.extend([
            "| Language | Files Inspected | Approved-Mode Evidence | CMVP Status Note | `FAIL` | `WARN` | `NEEDS_REVIEW` | `CANNOT_DETERMINE_STATICALLY` | `PASS` |",
            "| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
        ])
        for item in languages_summary:
            ev_list = item.get("approved_mode_evidence", ())
            ev_str = ", ".join(f"`{e}`" for e in ev_list) if ev_list else "*None*"
            note_str = str(item.get("cmvp_status_note", "")).replace("|", "\\|") or "N/A"
            lc = item["counts"]
            lines.append(
                f"| `{item['language']}` | `{item['files_inspected']}` | {ev_str} | {note_str} | "
                f"`{lc['FAIL']}` | `{lc['WARN']}` | `{lc['NEEDS_REVIEW']}` | "
                f"`{lc['CANNOT_DETERMINE_STATICALLY']}` | `{lc['PASS']}` |"
            )

    lines.extend([
        "",
        "---",
        "",
        "## 3. CMVP Module Mapping Summary",
        "",
    ])

    if not result.cmvp_mappings:
        lines.append("*No known cryptographic packages matched in workspace manifests. See `cbom.cdx.json` for source-level primitive usage.*")
    else:
        lines.extend([
            "| Dependency | Version | Determination | Candidate CMVP Cert(s) | Approved-Mode Evidence |",
            "| :--- | :---: | :---: | :--- | :--- |",
        ])
        for m in result.cmvp_mappings:
            c_txt = ", ".join(f"`#{c['cert_number']}` ({c['standard']} · {c['status']})" for c in m["certificates"]) or "None"
            e_txt = ", ".join(f"`{e}`" for e in m["approved_mode_evidence"]) or "None"
            lines.append(f"| **{m['dependency']}** | `{m['version']}` | `{m['determination']}` | {c_txt} | {e_txt} |")

    lines.extend(["", "---", "", "## 4. Actionable Assessment Findings (`FAIL` / `WARN`)", ""])
    actionable = [f for f in result.findings if f["determination"] in ("FAIL", "WARN")]
    if fi["total"] == 0:
        lines.append("*No assessable files found in the target workspace (0 files inspected). A clean assessment result cannot be claimed when nothing was inspected.*")
    elif not actionable:
        lines.append("*No `FAIL` or `WARN` assessment findings were detected in static source or configuration files.*")
    else:
        for idx, f in enumerate(actionable, start=1):
            loc = f["location"]
            loc_str = f"{loc.get('path', 'N/A')}:{loc['line_start']}" if loc.get("line_start") else loc.get("path", "N/A")
            refs = ", ".join(f.get("evidence", {}).get("references", ())) or "NIST SP 800-53 SC-13"
            snip = f.get("evidence", {}).get("snippet", "")
            lines.extend([
                f"### 4.{idx} [{f['determination']} · {f.get('severity', 'MEDIUM')}] {f['title']}",
                f"* **Finding ID**: `{f['finding_id']}` | **Rule**: `{f['rule_id']}` | **Confidence**: `{f['detection']['confidence']}` (`{f['detection']['method']}`)",
                f"* **Location**: `{loc_str}`",
                f"* **Controls**: `{', '.join(f['controls'])}` | **AOC**: `{f['aoc']['id']}`",
                f"* **Normative Citation**: {refs}",
                f"* **Detail**: {f['message']}",
            ])
            if snip:
                lines.append(f"* **Evidence Snippet**: `{snip.replace('`', '')}`")
            if f.get("remediation"):
                lines.append(f"* **Remediation**: {f['remediation']}")
            lines.append("")

    lines.extend(["---", "", "## 5. Items Requiring Human or Runtime Verification (`NEEDS_REVIEW` / `CANNOT_DETERMINE_STATICALLY`)", ""])
    indeterminate = [f for f in result.findings if f["determination"] in ("NEEDS_REVIEW", "CANNOT_DETERMINE_STATICALLY")]
    if not indeterminate:
        lines.append("*No indeterminate items pending human or runtime verification.*")
    else:
        lines.extend([
            "| Finding ID | Determination | Location | Subject | Controls | Verification Requirement |",
            "| :--- | :---: | :--- | :--- | :---: | :--- |",
        ])
        for f in indeterminate:
            loc = f["location"]
            loc_str = f"{loc.get('path', 'N/A')}:{loc['line_start']}" if loc.get("line_start") else loc.get("path", "N/A")
            msg_clean = f["message"].replace("|", "\\|")
            lines.append(
                f"| `{f['finding_id']}` | `{f['determination']}` | `{loc_str}` | "
                f"`{f['subject']['name']}` | `{', '.join(f['controls'])}` | {msg_clean} |"
            )

    lines.extend(["", "---", "", "## 6. Positive Conformance Indicators (`PASS`)", ""])
    positives = [f for f in result.findings if f["determination"] == "PASS"]
    if not positives:
        lines.append("*No positive conformance indicators recorded.*")
    else:
        lines.extend([
            "| Finding ID | Rule | Location | Subject | Indicator Summary |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in positives:
            loc = f["location"]
            loc_str = f"{loc.get('path', 'N/A')}:{loc['line_start']}" if loc.get("line_start") else loc.get("path", "N/A")
            lines.append(
                f"| `{f['finding_id']}` | `{f['rule_id']}` | `{loc_str}` | "
                f"`{f['subject']['name']}` | {f['title'].replace('|', '/')} |"
            )

    lines.extend(["", "---", "", "## 7. Data Catalog Versions & Integrity", ""])
    lines.extend([
        "| Catalog File | Version | Last Updated | SHA-256 Digest |",
        "| :--- | :---: | :---: | :--- |",
    ])
    for cat in result.envelope["engine"]["catalogs"]:
        lines.append(
            f"| `{cat['path']}` | `{cat['version']}` | `{cat.get('last_updated', 'N/A')}` | `{cat.get('sha256', 'N/A')}` |"
        )
    lines.append("")
    return "\n".join(lines)


def build_provenance(result: AssessmentResult) -> Dict[str, Any]:
    """Builds `fips_provenance.json` chain-of-custody metadata."""
    tgt = result.target_metadata
    return {
        "schema": "grc-fips-provenance-v1",
        "generated_at": utc_now_iso(),
        "target_identifier": tgt["identifier"],
        "workspace_path": str(result.workspace_root),
        "upstream_provenance_file": tgt.get("provenance_file"),
        "commit_sha": tgt.get("commit", "UNKNOWN"),
        "engine": {"name": result.engine_name, "version": result.engine_version},
        "files_inspected": dict(result.files_inspected),
        "catalogs": [dict(c) for c in result.envelope["engine"]["catalogs"]],
        "cmvp_authenticity": dict(result.cmvp_integrity),
        "staleness_warning": result.staleness_warning,
    }


def build_terminal_preview(
    result: AssessmentResult,
    evidence_dir: Optional[Path] = None,
    dry_run: bool = True,
) -> str:
    """Renders the human-readable terminal assessment summary."""
    tgt = result.target_metadata["identifier"]
    fi = result.files_inspected
    fails = sum(1 for f in result.findings if f["determination"] == "FAIL")
    warns = sum(1 for f in result.findings if f["determination"] == "WARN")
    reviews = sum(1 for f in result.findings if f["determination"] in ("NEEDS_REVIEW", "CANNOT_DETERMINE_STATICALLY"))
    passes = sum(1 for f in result.findings if f["determination"] == "PASS")

    out = [
        "==========================================================================",
        "  GRC-xMINI · FIPS 140-3 Static Cryptographic Conformance Assessment",
        "==========================================================================",
        f"  Target Workspace : {result.workspace_root} ({tgt})",
        f"  Execution Mode   : {'DRY-RUN PREVIEW (no deliverables written)' if dry_run else 'DELIVERABLE GENERATION'}",
        f"  Evidence Output  : {evidence_dir if evidence_dir and not dry_run else '(stdout / preview)'}",
        (
            f"  Files Inspected  : {fi['total']} "
            f"(python={fi['python']}, polyglot_source={fi['polyglot_source']}, "
            f"manifests={fi['manifests']}, deploy_iac={fi['deploy_iac']}, "
            f"os_config={fi['os_config']}; workspace_total={fi['workspace_files_total']})"
        ),
        "--------------------------------------------------------------------------",
        f"  FAIL Findings                  : {fails}",
        f"  WARN Findings                  : {warns}",
        f"  Indeterminate / Needs Review   : {reviews}",
        f"  Conformance Indicators (PASS)  : {passes}",
        f"  CBOM Cryptographic Assets      : {len(result.assets) + len(result.cmvp_mappings)}",
        "--------------------------------------------------------------------------",
    ]
    languages_summary = result.languages_summary
    if languages_summary:
        out.append("  Languages Assessed:")
        for item in languages_summary:
            lc = item["counts"]
            ev_list = list(item.get("approved_mode_evidence", ()))
            ev_preview = ", ".join(ev_list[:2]) + (f" (+{len(ev_list) - 2})" if len(ev_list) > 2 else "") if ev_list else "none"
            out.append(
                f"    {item['language']:<8} files={item['files_inspected']}  "
                f"FAIL={lc['FAIL']}  WARN={lc['WARN']}  REVIEW={lc['NEEDS_REVIEW']}  "
                f"CANT_DET={lc['CANNOT_DETERMINE_STATICALLY']}  PASS={lc['PASS']}  "
                f"mode={ev_preview}"
            )
        out.append("--------------------------------------------------------------------------")
    if fi["total"] == 0:
        out.append("  [WARN] No assessable files found in workspace (0 files inspected).")
        out.append("--------------------------------------------------------------------------")
    if result.staleness_warning:
        out.append(f"  [WARN] {result.staleness_warning}")
        out.append("--------------------------------------------------------------------------")

    for f in result.findings:
        if f["determination"] == "PASS":
            continue
        loc = f["location"]
        loc_str = f"{loc.get('path', 'N/A')}:{loc['line_start']}" if loc.get("line_start") else loc.get("path", "N/A")
        badge = f"[{f['determination']}]"
        out.append(f"  {badge:<30} {f['rule_id']} @ {loc_str}")
        out.append(f"      {f['title']}")
    out.append("==========================================================================")
    return "\n".join(out)


def write_deliverables(result: AssessmentResult, evidence_dir: Path) -> List[str]:
    """Writes all 6 FIPS assessment deliverables and seals `sha256sum` in `evidence_dir`."""
    ev = Path(evidence_dir).resolve()
    ev.mkdir(parents=True, exist_ok=True)

    files_to_write = {
        "fips_findings.json": json.dumps(_to_jsonable(result.envelope), indent=2) + "\n",
        "cbom.cdx.json": json.dumps(build_cbom_cyclonedx(result), indent=2) + "\n",
        "fips_findings.sarif": json.dumps(build_sarif(result), indent=2) + "\n",
        "cmvp_mapping.md": build_cmvp_mapping_markdown(result) + "\n",
        "fips_assessment.md": build_assessment_markdown(result) + "\n",
        "fips_provenance.json": json.dumps(build_provenance(result), indent=2) + "\n",
    }
    for name, content in files_to_write.items():
        (ev / name).write_text(content, encoding="utf-8")

    # Seal sha256sum across all files in evidence_dir
    manifest_lines: List[str] = []
    for p in sorted(ev.iterdir()):
        if p.is_file() and p.name != "sha256sum" and not p.name.startswith("."):
            manifest_lines.append(f"{sha256_file(p)}  {p.name}")
    (ev / "sha256sum").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
    return list(files_to_write.keys()) + ["sha256sum"]


__all__ = [
    "AssessmentResult",
    "build_assessment_markdown",
    "build_cbom_cyclonedx",
    "build_cmvp_mapping_markdown",
    "build_provenance",
    "build_sarif",
    "build_terminal_preview",
    "write_deliverables",
]
