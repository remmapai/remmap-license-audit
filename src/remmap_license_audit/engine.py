"""Core auditing orchestration engine for remmap-license-audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dataclasses import replace

from .depgraph import annotate_file, propagation_conflicts
from .extractors import SOURCE_EXTENSIONS, detect_format, extract_file, extract_text, find_spdx_header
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
        fmt = detect_format(p, head)
        if fmt is not None:
            found.append(p)
            continue
        if p.suffix.lower() in SOURCE_EXTENSIONS:
            try:
                scan = p.read_text(encoding="utf-8", errors="replace")[:65536]
            except OSError:
                continue
            if find_spdx_header(scan):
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

    parse_error = ""
    try:
        fmt, components, detected_proj_lic = extract_text(text, source, input_format)
    except (ValueError, SyntaxError) as exc:
        fmt, components, detected_proj_lic = "unparsable", [], ""
        parse_error = str(exc)
    effective_proj_lic = project_license or pol.project_license or detected_proj_lic
    proj_node = _parse_project_license(effective_proj_lic)

    findings: list[Finding] = []
    for comp in components:
        findings.extend(evaluate_component(comp, pol, proj_node))
    if fmt in {"unknown", "unparsable"}:
        findings.append(_not_inspected(source, fmt, parse_error))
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

    uninspected: list[tuple[Path, str, str]] = []
    vex_entries: list[dict[str, Any]] = []
    label = target.name or "project"
    for fpath in files:
        forced = input_format
        if forced == "auto" and fpath.suffix.lower() in SOURCE_EXTENSIONS and fpath.name.lower() not in _ROOT_LICENSE_NAMES:
            forced = "source-header"
        try:
            fmt, comps, proj_lic = extract_file(fpath, forced)
        except (ValueError, SyntaxError, OSError) as exc:
            fmt, comps, proj_lic = "unparsable", [], ""
            uninspected.append((fpath, fmt, str(exc)))
        if fmt == "unknown":
            uninspected.append((fpath, fmt, ""))
        if fmt == "source-header":
            comps = [_relative_source(c, target) for c in comps]
        elif fmt == "license-file" and target.is_dir() and fpath.parent.resolve() != target.resolve():
            # Nested LICENSE/COPYING files belong to vendored third-party code, not the project itself.
            comps = [replace(c, is_root=False) for c in comps]
            proj_lic = ""
        elif comps:
            comps, info = annotate_file(fpath, fmt, comps, label)
            vex_entries.extend(info.get("vex") or [])
        if proj_lic and not detected_proj_lic:
            detected_proj_lic = proj_lic
        per_file_components.append((fpath, fmt, comps))
        all_components.extend(comps)

    if target.is_file() and not files:
        uninspected.append((target, "unknown", ""))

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

    for fpath, fmt, err in uninspected:
        all_findings.append(_not_inspected(str(fpath), fmt, err))

    all_findings.extend(_propagation_findings(per_file_components, effective_proj_lic))

    for v in vex_entries:
        rule = RULES["LIC019"]
        state = str(v.get("state") or "unspecified")
        sev = "warning" if state in {"exploitable"} else "info"
        affects = ", ".join(v.get("affects") or []) or "unspecified component"
        all_findings.append(
            Finding(
                rule_id=rule.id,
                severity=sev,
                title=rule.title,
                message=f"VEX {v.get('id') or 'vulnerability'} affects {affects}; analysis state: {state}"
                + (f" ({v.get('justification')})" if v.get("justification") else "")
                + ".",
                target=str(v.get("source_file") or target),
                remediation=rule.remediation,
                metadata={"vex_id": v.get("id"), "state": state, "affects": v.get("affects") or []},
            )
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
        vex=vex_entries,
    )


def _relative_source(comp: Component, target: Path) -> Component:
    """Name source-header components by a path relative to the audited directory."""
    try:
        src = Path(comp.source_file)
        if target.is_dir():
            rel = src.resolve().relative_to(target.resolve()).as_posix()
        else:
            rel = src.name
    except (OSError, ValueError):
        rel = Path(comp.source_file).name
    return replace(comp, name=rel, source_file=rel if target.is_dir() else comp.source_file, ref_id=rel)


def _not_inspected(path: str, fmt: str, err: str) -> Finding:
    rule = RULES["LIC017"]
    detail = f": {err}" if err else ""
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        title=rule.title,
        message=f"'{path}' was not inspected ({'unrecognized format' if fmt == 'unknown' else 'parse error'}{detail}).",
        target=path,
        remediation=rule.remediation,
    )


def _propagation_findings(
    per_file: list[tuple[Path, str, list[Component]]],
    project_license: str,
) -> list[Finding]:
    """LIC016: transitive strong/network copyleft propagating into incompatible parents."""
    out: list[Finding] = []
    rule = RULES["LIC016"]
    for _fpath, _fmt, comps in per_file:
        by_label: dict[str, Component] = {}
        for c in comps:
            by_label[c.name + (f"@{c.version}" if c.version else "")] = c
        roots = [c for c in comps if c.is_root and c.effective_license()]
        root_license = roots[0].effective_license() if roots else project_license
        for c in comps:
            if c.dependency_scope != "transitive" or c.is_root:
                continue
            child_expr = c.effective_license()
            if not child_expr:
                continue
            labels = [x.strip() for x in c.dependency_path.split(" -> ")] if c.dependency_path else []
            parents: list[tuple[str, str]] = []
            for lbl in labels[1:-1]:
                pc = by_label.get(lbl)
                if pc is not None and pc.effective_license():
                    parents.append((lbl, pc.effective_license()))
            if root_license:
                parents.append(("project", root_license))
            elif project_license:
                parents.append(("project", project_license))
            for parent_label, parent_expr in parents:
                reason = propagation_conflicts(child_expr, parent_expr)
                if reason:
                    path_str = c.dependency_path or c.name
                    out.append(
                        Finding(
                            rule_id=rule.id,
                            severity=rule.severity,
                            title=rule.title,
                            message=(
                                f"Transitive component '{c.name}' ({c.version or 'unversioned'}) licensed '{child_expr}' "
                                f"propagates via {path_str} into {parent_label} licensed '{parent_expr}': {reason}."
                            ),
                            target=c.source_file,
                            line=c.line,
                            component=c.name,
                            version=c.version,
                            license_expr=child_expr,
                            remediation=rule.remediation,
                            metadata={
                                "dependency_path": path_str,
                                "parent": parent_label,
                                "parent_license": parent_expr,
                                "scope": c.dependency_scope,
                            },
                        )
                    )
                    break
    return out
