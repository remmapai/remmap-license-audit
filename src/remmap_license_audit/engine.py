"""Core auditing orchestration engine for remmap-license-audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .extractors import detect_format, extract_file, extract_text
from .model import AuditResult, Component, Finding
from .policy import Policy, evaluate_component, load_policy
from .rules import RULES
from .spdx_expr import ExprNode, SpdxParseError, normalize_license_string, parse_spdx

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".tox",
    ".pytest_cache",
}

_ROOT_LICENSE_NAMES = {
    "license",
    "license.txt",
    "license.md",
    "license.rst",
    "copying",
    "copying.txt",
    "copying.md",
    "licence",
    "licence.txt",
    "licence.md",
}

_SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2}


def discover_files(target: Path) -> list[Path]:
    """Discover auditable SBOMs, lockfiles, manifests, and license files under target."""
    if target.is_file():
        return [target]
    found: list[Path] = []
    for p in sorted(target.rglob("*")):
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file():
            continue
        try:
            if p.stat().st_size > 20 * 1024 * 1024:  # skip >20MB files
                continue
            head = p.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            continue
        if detect_format(p, head) is not None:
            found.append(p)
    return found


def _parse_project_license(lic_str: str) -> ExprNode | None:
    if not lic_str:
        return None
    norm, _ = normalize_license_string(lic_str)
    try:
        return parse_spdx(norm)
    except SpdxParseError:
        return None


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 9),
            f.target,
            f.line or 0,
            f.rule_id,
            f.component.lower(),
            f.version,
        ),
    )


def audit_text(
    text: str,
    *,
    source: str = "<input>",
    input_format: str = "auto",
    policy: Policy | str = "commercial-safe",
    project_license: str = "",
    ignore_dev: bool = False,
) -> AuditResult:
    """Audit raw SBOM, lockfile, manifest, or license text offline."""
    pol = load_policy(policy) if isinstance(policy, str) else policy
    if ignore_dev:
        pol.ignore_dev_dependencies = True

    fmt, components, detected_proj_lic = extract_text(text, source, input_format)
    effective_proj_lic = project_license or pol.project_license or detected_proj_lic
    proj_node = _parse_project_license(effective_proj_lic)

    findings: list[Finding] = []
    for comp in components:
        findings.extend(evaluate_component(comp, pol, proj_node))
    findings = _sort_findings(findings)

    return AuditResult(
        components=components,
        findings=findings,
        files=[{"path": source, "format": fmt, "components": len(components), "findings": len(findings)}],
        policy_name=pol.name,
        project_license=effective_proj_lic,
    )


def audit_path(
    target: Path,
    *,
    input_format: str = "auto",
    policy: Policy | str = "commercial-safe",
    project_license: str = "",
    ignore_dev: bool = False,
) -> AuditResult:
    """Audit a single file or recursively audit a project directory."""
    pol = load_policy(policy) if isinstance(policy, str) else policy
    if ignore_dev:
        pol.ignore_dev_dependencies = True

    files = discover_files(target)
    all_components: list[Component] = []
    file_metas: list[dict[str, Any]] = []
    detected_proj_lic = ""
    per_file_components: list[tuple[Path, str, list[Component]]] = []

    for fpath in files:
        fmt, comps, proj_lic = extract_file(fpath, input_format)
        if proj_lic and not detected_proj_lic:
            detected_proj_lic = proj_lic
        per_file_components.append((fpath, fmt, comps))
        all_components.extend(comps)

    effective_proj_lic = project_license or pol.project_license or detected_proj_lic
    proj_node = _parse_project_license(effective_proj_lic)

    all_findings: list[Finding] = []
    for fpath, fmt, comps in per_file_components:
        file_findings: list[Finding] = []
        for comp in comps:
            file_findings.extend(evaluate_component(comp, pol, proj_node))
        all_findings.extend(file_findings)
        file_metas.append(
            {
                "path": str(fpath),
                "format": fmt,
                "components": len(comps),
                "findings": len(file_findings),
            }
        )

    # LIC013: Missing root project LICENSE file when auditing a directory
    if target.is_dir() and pol.require_project_license:
        has_root_license = any(
            child.is_file() and child.name.lower() in _ROOT_LICENSE_NAMES
            for child in target.iterdir()
        )
        if not has_root_license:
            rule = RULES["LIC013"]
            all_findings.append(
                Finding(
                    rule_id=rule.id,
                    severity=rule.severity,
                    title=rule.title,
                    message=f"No root LICENSE or COPYING file found in '{target}'.",
                    target=str(target),
                    line=None,
                    remediation=rule.remediation,
                )
            )

    all_findings = _sort_findings(all_findings)
    return AuditResult(
        components=all_components,
        findings=all_findings,
        files=file_metas,
        policy_name=pol.name,
        project_license=effective_proj_lic,
    )
