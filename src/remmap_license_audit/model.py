"""Core data models for remmap-license-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Component:
    """Normalized software component extracted from an SBOM, lockfile, or manifest."""

    name: str
    version: str = ""
    ecosystem: str = "generic"
    license_expr: str = ""
    declared_license: str = ""
    concluded_license: str = ""
    source_file: str = ""
    line: int | None = None
    is_dev: bool = False
    is_root: bool = False
    purl: str = ""
    copyright_text: str = ""
    homepage: str = ""
    supplier: str = ""
    ref_id: str = ""
    dependency_scope: str = ""
    dependency_path: str = ""

    def effective_license(self) -> str:
        """Return the best available license expression for policy evaluation."""
        for candidate in (self.license_expr, self.concluded_license, self.declared_license):
            cleaned = (candidate or "").strip()
            if cleaned and cleaned.upper() not in {"NOASSERTION", "NONE"}:
                return cleaned
        return (self.license_expr or self.concluded_license or self.declared_license or "").strip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "license_expr": self.effective_license(),
            "declared_license": self.declared_license,
            "concluded_license": self.concluded_license,
            "source_file": self.source_file,
            "line": self.line,
            "is_dev": self.is_dev,
            "is_root": self.is_root,
            "purl": self.purl,
            "copyright_text": self.copyright_text,
            "homepage": self.homepage,
            "supplier": self.supplier,
            "ref_id": self.ref_id,
            "dependency_scope": self.dependency_scope,
            "dependency_path": self.dependency_path,
        }


@dataclass(frozen=True)
class Finding:
    """Single policy or compliance finding."""

    rule_id: str
    severity: str
    title: str
    message: str
    target: str
    line: int | None = None
    component: str = ""
    version: str = ""
    license_expr: str = ""
    remediation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "target": self.target,
            "line": self.line,
            "component": self.component,
            "version": self.version,
            "license_expr": self.license_expr,
            "remediation": self.remediation,
        }
        if self.metadata:
            data["metadata"] = self.metadata
        return data


@dataclass
class AuditResult:
    """Complete result of auditing one or more targets."""

    components: list[Component]
    findings: list[Finding]
    files: list[dict[str, Any]]
    policy_name: str
    project_license: str = ""
    baseline_suppressed: int = 0
    vex: list[dict[str, Any]] = field(default_factory=list)
    waivers_applied: int = 0
    diff: dict[str, Any] | None = None
