"""Report formatters: text, json, markdown, csv, and SARIF 2.1.0."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from . import __version__
from .model import AuditResult, Finding
from .rules import RULES

TOOL = "remmap-license-audit"
SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"total": len(findings), "error": 0, "warning": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts


def format_text(result: AuditResult) -> str:
    c = summarize(result.findings)
    header = (
        f"{TOOL} {__version__}: policy={result.policy_name}, files={len(result.files)}, "
        f"components={len(result.components)}, findings={c['total']}, "
        f"error={c['error']}, warning={c['warning']}, info={c['info']}"
    )
    if result.baseline_suppressed:
        header += f", baseline_suppressed={result.baseline_suppressed}"
    if result.waivers_applied:
        header += f", waivers_applied={result.waivers_applied}"
    lines = [header]
    if result.vex:
        states = {}
        for v in result.vex:
            st = str(v.get("state") or "unspecified")
            states[st] = states.get(st, 0) + 1
        lines.append("  vex: " + ", ".join(f"{k}={v}" for k, v in sorted(states.items())))
    if result.project_license:
        lines.append(f"  project_license={result.project_license}")
    for fmeta in result.files:
        lines.append(
            f"  {fmeta['path']}: format={fmeta['format']}, components={fmeta['components']}, findings={fmeta['findings']}"
        )
    for f in result.findings:
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        lines.append(f"{loc}: {f.severity.upper():7s} {f.rule_id} {f.message}")
    if not result.findings:
        lines.append("  No findings.")
    return "\n".join(lines) + "\n"


def format_json(result: AuditResult) -> str:
    payload: dict[str, Any] = {
        "tool": TOOL,
        "version": __version__,
        "policy": result.policy_name,
        "project_license": result.project_license,
        "summary": {
            **summarize(result.findings),
            "components": len(result.components),
            "files": len(result.files),
        },
        "files": result.files,
        "components": [c.to_dict() for c in result.components],
        "findings": [f.to_dict() for f in result.findings],
    }
    if result.baseline_suppressed:
        payload["baseline_suppressed"] = result.baseline_suppressed
    if result.waivers_applied:
        payload["waivers_applied"] = result.waivers_applied
    if result.vex:
        states: dict[str, int] = {}
        for v in result.vex:
            st = str(v.get("state") or "unspecified")
            states[st] = states.get(st, 0) + 1
        payload["vex"] = {
            "total": len(result.vex),
            "by_state": dict(sorted(states.items())),
            "vulnerabilities": [{k: v for k, v in item.items()} for item in result.vex],
        }
    scopes: dict[str, int] = {}
    for c in result.components:
        if c.dependency_scope:
            scopes[c.dependency_scope] = scopes.get(c.dependency_scope, 0) + 1
    if scopes:
        payload["dependency_scopes"] = dict(sorted(scopes.items()))
    if result.diff is not None:
        payload["diff"] = result.diff
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(result: AuditResult) -> str:
    c = summarize(result.findings)
    lines = [
        f"# {TOOL} Report",
        "",
        f"- **Version:** `{__version__}`",
        f"- **Policy:** `{result.policy_name}`",
        f"- **Project License:** `{result.project_license or 'unspecified'}`",
        f"- **Files Audited:** {len(result.files)}",
        f"- **Components:** {len(result.components)}",
        f"- **Findings:** {c['total']} (error: {c['error']}, warning: {c['warning']}, info: {c['info']})",
    ]
    if result.baseline_suppressed:
        lines.append(f"- **Baseline Suppressed:** {result.baseline_suppressed}")
    lines.append("")
    if not result.findings:
        lines.append("No license compliance findings.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | Component | License | Target | Message |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for f in result.findings:
        comp_str = f"{f.component} {f.version}".strip() or "-"
        lic_str = f"`{f.license_expr}`" if f.license_expr else "-"
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        msg = f.message.replace("|", "\\|")
        lines.append(f"| {f.severity.upper()} | `{f.rule_id}` | {comp_str} | {lic_str} | `{loc}` | {msg} |")
    return "\n".join(lines) + "\n"


def format_csv(result: AuditResult) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "rule_id", "component", "version", "license_expr", "target", "line", "message", "remediation"])
    for f in result.findings:
        writer.writerow([
            f.severity,
            f.rule_id,
            f.component,
            f.version,
            f.license_expr,
            f.target,
            f.line if f.line is not None else "",
            f.message,
            f.remediation,
        ])
    return buf.getvalue()


def format_sarif(result: AuditResult) -> str:
    used = sorted({f.rule_id for f in result.findings})
    sarif_rules = []
    for rid in used:
        rule = RULES.get(rid)
        if not rule:
            continue
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(rule.severity, "warning")},
                "properties": {"category": rule.category, "tags": ["license", "compliance", rule.category]},
            }
        )

    sarif_results = []
    for f in result.findings:
        uri = f.target.replace("\\", "/")
        start_line = f.line if f.line is not None else 1
        entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
            "properties": {
                "component": f.component,
                "version": f.version,
                "license": f.license_expr,
            },
        }
        if f.remediation:
            entry["fixes"] = [{"description": {"text": f.remediation}}]
        sarif_results.append(entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL,
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-license-audit",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def format_report(result: AuditResult, fmt: str) -> str:
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    if fmt == "markdown":
        return format_markdown(result)
    if fmt == "csv":
        return format_csv(result)
    if fmt == "sarif":
        return format_sarif(result)
    raise ValueError(f"Unsupported output format: {fmt!r}")
