"""Deterministic third-party NOTICE / attribution generator."""

from __future__ import annotations

from collections import defaultdict

from .model import Component
from .spdx_data import lookup_license
from .spdx_expr import normalize_license_string


def generate_notice(
    components: list[Component],
    *,
    project_name: str = "",
    ignore_dev: bool = False,
) -> str:
    """Generate a deterministic, sorted, reproducible third-party NOTICE text grouped by license."""
    filtered: list[Component] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    for comp in components:
        if comp.is_root:
            continue
        if ignore_dev and comp.is_dev:
            continue
        raw_lic = comp.effective_license()
        norm_lic, _ = normalize_license_string(raw_lic) if raw_lic else ("UNKNOWN", False)
        if not norm_lic or norm_lic.upper() in {"NOASSERTION", "NONE"}:
            norm_lic = "UNKNOWN"
        key = (comp.name.lower(), comp.version, comp.ecosystem, norm_lic)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        filtered.append(
            Component(
                name=comp.name,
                version=comp.version,
                ecosystem=comp.ecosystem,
                license_expr=norm_lic,
                declared_license=comp.declared_license,
                concluded_license=comp.concluded_license,
                source_file=comp.source_file,
                line=comp.line,
                is_dev=comp.is_dev,
                is_root=comp.is_root,
                purl=comp.purl,
                copyright_text=comp.copyright_text,
                homepage=comp.homepage,
                supplier=comp.supplier,
            )
        )

    grouped: dict[str, list[Component]] = defaultdict(list)
    for comp in filtered:
        grouped[comp.license_expr].append(comp)

    header_title = f"THIRD-PARTY SOFTWARE NOTICES AND INFORMATION — {project_name}" if project_name else "THIRD-PARTY SOFTWARE NOTICES AND INFORMATION"
    lines: list[str] = [
        header_title,
        "=" * len(header_title),
        "",
        "This software incorporates components from the third-party projects listed below.",
        f"Total third-party components: {len(filtered)}",
        f"Distinct license expressions: {len(grouped)}",
        "",
    ]

    for lic_expr in sorted(grouped.keys(), key=lambda s: (s == "UNKNOWN", s.lower())):
        items = sorted(grouped[lic_expr], key=lambda c: (c.name.lower(), c.version, c.ecosystem))
        info = lookup_license(lic_expr)
        lic_heading = f"{lic_expr} ({info.name})" if info else lic_expr
        lines.append("-" * 72)
        lines.append(f"License: {lic_heading}")
        if info and not info.deprecated and info.spdx_id not in {"Proprietary", "UNLICENSED"}:
            lines.append(f"SPDX Reference: https://spdx.org/licenses/{info.spdx_id}.html")
        lines.append(f"Components ({len(items)}):")
        lines.append("")
        for comp in items:
            ver = f" {comp.version}" if comp.version else ""
            eco = f" [{comp.ecosystem}]" if comp.ecosystem and comp.ecosystem != "generic" else ""
            lines.append(f"  * {comp.name}{ver}{eco}")
            if comp.purl:
                lines.append(f"    PURL: {comp.purl}")
            if comp.copyright_text:
                lines.append(f"    Copyright: {comp.copyright_text}")
            if comp.homepage and comp.homepage.upper() not in {"NOASSERTION", "NONE"}:
                lines.append(f"    Homepage: {comp.homepage}")
            if comp.supplier and comp.supplier.upper() not in {"NOASSERTION", "NONE"}:
                lines.append(f"    Supplier: {comp.supplier}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
