"""Multi-source dependency and license extractors (pure Python 3.10+ stdlib)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .model import Component

try:
    import tomllib as _tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    _tomllib = None  # type: ignore[assignment]


SUPPORTED_FORMATS = (
    "spdx-json",
    "spdx-tv",
    "cyclonedx-json",
    "cyclonedx-xml",
    "package-lock",
    "package-json",
    "pyproject",
    "requirements",
    "cargo-lock",
    "go-mod",
    "license-file",
    "spdx3-jsonld",
    "pnpm-lock",
    "poetry-lock",
    "yarn-lock",
    "source-header",
)

_LICENSE_FILE_NAMES = {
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
    "notice",
    "notice.txt",
}

# Classifier mapping for Python pyproject.toml
_TROVE_LICENSE_MAP: dict[str, str] = {
    "mit license": "MIT",
    "apache software license": "Apache-2.0",
    "bsd license": "BSD-3-Clause",
    "isc license (iscl)": "ISC",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.1-only",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "eclipse public license 2.0 (epl-2.0)": "EPL-2.0",
    "the unlicense (unlicense)": "Unlicense",
    "zlib/libpng license": "Zlib",
    "boost software license 1.0 (bsl-1.0)": "BSL-1.0",
    "python software foundation license": "Python-2.0",
    "zero-clause bsd (0bsd)": "0BSD",
}


def identify_license_text(text: str) -> str:
    """Identify common open-source licenses from normalized LICENSE/COPYING text."""
    norm = " ".join((text or "").lower().split())
    if not norm:
        return ""

    # Check explicit SPDX-License-Identifier header first
    m_spdx = re.search(r"spdx-license-identifier:\s*([A-Za-z0-9.\-+ ()]+)", text, re.IGNORECASE)
    if m_spdx:
        return m_spdx.group(1).strip()

    # Check distinctive license phrases in specificity order
    if "gnu affero general public license" in norm:
        if "version 3" in norm:
            return "AGPL-3.0-only"
        return "AGPL-1.0-only"
    if "gnu lesser general public license" in norm:
        if "version 3" in norm:
            return "LGPL-3.0-only"
        if "version 2.1" in norm:
            return "LGPL-2.1-only"
        return "LGPL-2.0-only"
    if "gnu general public license" in norm:
        if "version 3" in norm:
            return "GPL-3.0-only"
        if "version 2" in norm:
            return "GPL-2.0-only"
    if "apache license" in norm and "version 2.0" in norm:
        return "Apache-2.0"
    if "mozilla public license" in norm and "version 2.0" in norm:
        return "MPL-2.0"
    if "eclipse public license" in norm and "v 2.0" in norm or "eclipse public license - v 2.0" in norm:
        return "EPL-2.0"
    if "server side public license" in norm and "version 1" in norm:
        return "SSPL-1.0"
    if "business source license 1.1" in norm:
        return "BUSL-1.1"
    if "boost software license - version 1.0" in norm:
        return "BSL-1.0"
    if "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted" in norm:
        if "provided that the above copyright notice" in norm:
            return "ISC"
        return "0BSD"
    if "permission is hereby granted, free of charge, to any person obtaining a copy" in norm and "without restriction" in norm:
        return "MIT"
    if "redistribution and use in source and binary forms, with or without modification, are permitted provided that" in norm:
        if "neither the name of" in norm or "specific prior written permission" in norm:
            return "BSD-3-Clause"
        if "all advertising materials mentioning features" in norm:
            return "BSD-4-Clause"
        return "BSD-2-Clause"
    if "this is free and unencumbered software released into the public domain" in norm:
        return "Unlicense"
    if "cc0 1.0 universal" in norm or "creative commons zero" in norm:
        return "CC0-1.0"
    if "this software is provided 'as-is', without any express or implied warranty" in norm and "altered source versions must be plainly marked" in norm:
        return "Zlib"
    return ""


def _parse_toml(text: str) -> dict[str, Any]:
    """Parse TOML using stdlib tomllib on 3.11+ or a clean minimal parser on 3.10."""
    if _tomllib is not None:
        return _tomllib.loads(text)
    return _parse_toml_fallback(text)


def _parse_toml_value(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val in ("true", "false"):
        return val == "true"
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("{") and val.endswith("}"):
        out: dict[str, Any] = {}
        inner = val[1:-1].strip()
        if inner:
            for part in inner.split(","):
                if "=" in part:
                    k, v = part.split("=", 1)
                    out[k.strip().strip('"').strip("'")] = _parse_toml_value(v)
        return out
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        for m in re.finditer(r'"([^"]*)"|\'([^\']*)\'', inner):
            items.append(m.group(1) if m.group(1) is not None else m.group(2))
        return items
    try:
        return int(val)
    except ValueError:
        return val


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal TOML subset parser sufficient for pyproject.toml and Cargo.lock on Python 3.10."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]"):
            path = [p.strip() for p in line[2:-2].split(".")]
            target = root
            for part in path[:-1]:
                target = target.setdefault(part, {})
            arr = target.setdefault(path[-1], [])
            item: dict[str, Any] = {}
            arr.append(item)
            current = item
            continue
        if line.startswith("[") and line.endswith("]"):
            path = [p.strip().strip('"').strip("'") for p in line[1:-1].split(".")]
            target = root
            for part in path:
                target = target.setdefault(part, {})
            current = target
            continue
        if "=" in line:
            key, rest = line.split("=", 1)
            key = key.strip().strip('"').strip("'")
            val_str = rest.strip()
            # Handle multiline arrays
            if val_str.startswith("[") and not val_str.endswith("]"):
                buf = [val_str]
                while i < len(lines):
                    nxt = lines[i].strip()
                    i += 1
                    if nxt.startswith("#"):
                        continue
                    buf.append(nxt)
                    if "]" in nxt:
                        break
                val_str = " ".join(buf)
            # Strip trailing inline comment outside quotes
            if not (val_str.startswith('"') or val_str.startswith("'") or val_str.startswith("[") or val_str.startswith("{")):
                val_str = val_str.split("#", 1)[0].strip()
            current[key] = _parse_toml_value(val_str)
    return root


def detect_format(path: Path, text: str) -> str | None:
    """Auto-detect SBOM, lockfile, manifest, or license file format."""
    name = path.name.lower()
    if name in _LICENSE_FILE_NAMES:
        return "license-file"
    if name == "package-lock.json":
        return "package-lock"
    if name == "package.json":
        return "package-json"
    if name == "pyproject.toml":
        return "pyproject"
    if name == "cargo.lock":
        return "cargo-lock"
    if name == "go.mod":
        return "go-mod"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "requirements"
    if name.endswith(".spdx"):
        return "spdx-tv"
    if name.endswith(".spdx.json"):
        try:
            probe = json.loads(text)
        except json.JSONDecodeError:
            probe = None
        from .graph import is_spdx3

        if probe is not None and is_spdx3(probe):
            return "spdx3-jsonld"
        return "spdx-json"
    if name.endswith(".cdx.json"):
        return "cyclonedx-json"
    if name.endswith(".cdx.xml"):
        return "cyclonedx-xml"
    if name in {"pnpm-lock.yaml", "pnpm-lock.yml"}:
        return "pnpm-lock"
    if name == "poetry.lock":
        return "poetry-lock"
    if name == "yarn.lock":
        return "yarn-lock"
    if name.endswith(".spdx.jsonld") or name.endswith(".spdx3.json"):
        return "spdx3-jsonld"

    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        from .graph import is_spdx3

        if is_spdx3(data):
            return "spdx3-jsonld"
        if isinstance(data, dict):
            if "spdxVersion" in data or "SPDXID" in data:
                return "spdx-json"
            if data.get("bomFormat") == "CycloneDX":
                return "cyclonedx-json"
            if "lockfileVersion" in data and ("packages" in data or "dependencies" in data):
                return "package-lock"
            if "name" in data and any(k in data for k in ("dependencies", "devDependencies", "license")):
                return "package-json"
    if stripped.startswith("<"):
        if "cyclonedx" in stripped[:600].lower() or "<bom" in stripped[:400].lower():
            return "cyclonedx-xml"
    if "SPDXVersion:" in text[:800] and "PackageName:" in text:
        return "spdx-tv"
    head = text[:4000]
    if re.search(r"(?m)^lockfileVersion:", head) and re.search(r"(?m)^(packages|snapshots|importers):", text):
        return "pnpm-lock"
    if "[[package]]" in text and re.search(r"(?m)^\[metadata\]", text) and "lock-version" in text:
        return "poetry-lock"
    if head.lstrip().startswith("# yarn lockfile") or (
        "__metadata:" in head and re.search(r"(?m)^\s+version:", text)
    ):
        return "yarn-lock"
    if path.suffix.lower() in SOURCE_EXTENSIONS and SPDX_HEADER_RE.search(text[:65536]):
        return "source-header"
    return None


def _extract_spdx_json(text: str, source: str) -> tuple[list[Component], str]:
    data = json.loads(text)
    components: list[Component] = []
    project_license = ""
    doc_describes = set(data.get("documentDescribes") or [])

    for pkg in data.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        if not name:
            continue
        version = str(pkg.get("versionInfo") or "").strip()
        concluded = str(pkg.get("licenseConcluded") or "").strip()
        declared = str(pkg.get("licenseDeclared") or "").strip()
        purl = ""
        for ref in pkg.get("externalRefs") or []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                purl = str(ref.get("referenceLocator") or "")
                break
        ecosystem = _ecosystem_from_purl(purl)
        is_root = str(pkg.get("SPDXID") or "") in doc_describes
        lic_expr = concluded if concluded and concluded.upper() not in {"NOASSERTION", "NONE"} else declared
        if is_root and lic_expr and lic_expr.upper() not in {"NOASSERTION", "NONE"} and not project_license:
            project_license = lic_expr
        components.append(
            Component(
                name=name,
                version=version,
                ecosystem=ecosystem,
                license_expr=lic_expr,
                declared_license=declared,
                concluded_license=concluded,
                source_file=source,
                is_root=is_root,
                purl=purl,
                copyright_text=_clean_copyright(str(pkg.get("copyrightText") or "")),
                homepage=str(pkg.get("homepage") or ""),
                supplier=str(pkg.get("supplier") or ""),
                ref_id=str(pkg.get("SPDXID") or ""),
            )
        )
    return components, project_license


def _extract_spdx_tv(text: str, source: str) -> tuple[list[Component], str]:
    components: list[Component] = []
    current: dict[str, Any] | None = None

    def flush() -> None:
        if current and current.get("name"):
            concluded = current.get("concluded", "")
            declared = current.get("declared", "")
            lic_expr = concluded if concluded and concluded.upper() not in {"NOASSERTION", "NONE"} else declared
            purl = current.get("purl", "")
            components.append(
                Component(
                    name=current["name"],
                    version=current.get("version", ""),
                    ecosystem=_ecosystem_from_purl(purl),
                    license_expr=lic_expr,
                    declared_license=declared,
                    concluded_license=concluded,
                    source_file=source,
                    line=current.get("line"),
                    purl=purl,
                    copyright_text=_clean_copyright(current.get("copyright", "")),
                    homepage=current.get("homepage", ""),
                    supplier=current.get("supplier", ""),
                )
            )

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if key == "PackageName":
            flush()
            current = {"name": val, "line": idx}
        elif current is not None:
            if key == "PackageVersion":
                current["version"] = val
            elif key == "PackageLicenseConcluded":
                current["concluded"] = val
            elif key == "PackageLicenseDeclared":
                current["declared"] = val
            elif key == "PackageCopyrightText":
                current["copyright"] = val.replace("<text>", "").replace("</text>", "").strip()
            elif key == "PackageHomePage":
                current["homepage"] = val
            elif key == "PackageSupplier":
                current["supplier"] = val
            elif key == "ExternalRef" and "purl " in val:
                parts = val.split()
                if len(parts) >= 3:
                    current["purl"] = parts[-1]
    flush()
    return components, ""


def _parse_cdx_licenses(licenses_field: Any) -> str:
    if not isinstance(licenses_field, list):
        return ""
    parts: list[str] = []
    for item in licenses_field:
        if not isinstance(item, dict):
            continue
        if item.get("expression"):
            parts.append(str(item["expression"]).strip())
        elif isinstance(item.get("license"), dict):
            lic_obj = item["license"]
            if lic_obj.get("id"):
                parts.append(str(lic_obj["id"]).strip())
            elif lic_obj.get("name"):
                parts.append(str(lic_obj["name"]).strip())
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return " AND ".join(f"({p})" if " " in p else p for p in parts)


def _extract_cyclonedx_json(text: str, source: str) -> tuple[list[Component], str]:
    data = json.loads(text)
    components: list[Component] = []
    project_license = ""

    meta_comp = (data.get("metadata") or {}).get("component")
    if isinstance(meta_comp, dict) and meta_comp.get("name"):
        root_lic = _parse_cdx_licenses(meta_comp.get("licenses"))
        if root_lic:
            project_license = root_lic
        components.append(
            Component(
                name=str(meta_comp.get("name")),
                version=str(meta_comp.get("version") or ""),
                ecosystem=_ecosystem_from_purl(str(meta_comp.get("purl") or "")),
                license_expr=root_lic,
                declared_license=root_lic,
                source_file=source,
                is_root=True,
                purl=str(meta_comp.get("purl") or ""),
                copyright_text=_clean_copyright(str(meta_comp.get("copyright") or "")),
                ref_id=str(meta_comp.get("bom-ref") or meta_comp.get("purl") or ""),
            )
        )

    for comp in data.get("components") or []:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        lic = _parse_cdx_licenses(comp.get("licenses"))
        purl = str(comp.get("purl") or "")
        scope = str(comp.get("scope") or "").lower()
        is_dev = scope in {"optional", "excluded"}
        supplier_obj = comp.get("supplier")
        supplier = str(supplier_obj.get("name") or "") if isinstance(supplier_obj, dict) else ""
        components.append(
            Component(
                name=name,
                version=str(comp.get("version") or ""),
                ecosystem=_ecosystem_from_purl(purl),
                license_expr=lic,
                declared_license=lic,
                source_file=source,
                is_dev=is_dev,
                purl=purl,
                copyright_text=_clean_copyright(str(comp.get("copyright") or "")),
                supplier=supplier,
                ref_id=str(comp.get("bom-ref") or purl or ""),
            )
        )
    return components, project_license


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _xml_child_text(elem: ET.Element, child_name: str) -> str:
    for child in elem:
        if _strip_ns(child.tag) == child_name:
            return (child.text or "").strip()
    return ""


def _xml_parse_licenses(elem: ET.Element) -> str:
    parts: list[str] = []
    for child in elem:
        if _strip_ns(child.tag) == "licenses":
            for lic_child in child:
                tag = _strip_ns(lic_child.tag)
                if tag == "expression" and (lic_child.text or "").strip():
                    parts.append((lic_child.text or "").strip())
                elif tag == "license":
                    lid = _xml_child_text(lic_child, "id")
                    lname = _xml_child_text(lic_child, "name")
                    if lid:
                        parts.append(lid)
                    elif lname:
                        parts.append(lname)
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return " AND ".join(f"({p})" if " " in p else p for p in parts)


def _extract_cyclonedx_xml(text: str, source: str) -> tuple[list[Component], str]:
    root = ET.fromstring(text)
    components: list[Component] = []
    project_license = ""

    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "metadata":
            for mchild in child:
                if _strip_ns(mchild.tag) == "component":
                    name = _xml_child_text(mchild, "name")
                    if name:
                        lic = _xml_parse_licenses(mchild)
                        if lic:
                            project_license = lic
                        purl = _xml_child_text(mchild, "purl")
                        components.append(
                            Component(
                                name=name,
                                version=_xml_child_text(mchild, "version"),
                                ecosystem=_ecosystem_from_purl(purl),
                                license_expr=lic,
                                declared_license=lic,
                                source_file=source,
                                is_root=True,
                                purl=purl,
                                copyright_text=_clean_copyright(_xml_child_text(mchild, "copyright")),
                            )
                        )
        elif tag == "components":
            for comp in child:
                if _strip_ns(comp.tag) != "component":
                    continue
                name = _xml_child_text(comp, "name")
                if not name:
                    continue
                lic = _xml_parse_licenses(comp)
                purl = _xml_child_text(comp, "purl")
                scope = _xml_child_text(comp, "scope").lower()
                components.append(
                    Component(
                        name=name,
                        version=_xml_child_text(comp, "version"),
                        ecosystem=_ecosystem_from_purl(purl),
                        license_expr=lic,
                        declared_license=lic,
                        source_file=source,
                        is_dev=scope in {"optional", "excluded"},
                        purl=purl,
                        copyright_text=_clean_copyright(_xml_child_text(comp, "copyright")),
                    )
                )
    return components, project_license


def _extract_package_lock(text: str, source: str) -> tuple[list[Component], str]:
    data = json.loads(text)
    components: list[Component] = []
    project_license = ""

    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for pkg_path, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            lic = _normalize_npm_license(meta.get("license"))
            if pkg_path == "":
                if lic:
                    project_license = lic
                name = str(meta.get("name") or data.get("name") or "root")
                components.append(
                    Component(
                        name=name,
                        version=str(meta.get("version") or data.get("version") or ""),
                        ecosystem="npm",
                        license_expr=lic,
                        declared_license=lic,
                        source_file=source,
                        is_root=True,
                    )
                )
                continue
            name = str(meta.get("name") or pkg_path.split("node_modules/")[-1])
            version = str(meta.get("version") or "")
            is_dev = bool(meta.get("dev") or meta.get("devOptional"))
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    license_expr=lic,
                    declared_license=lic,
                    source_file=source,
                    is_dev=is_dev,
                    purl=f"pkg:npm/{name}@{version}" if version else f"pkg:npm/{name}",
                )
            )
    elif isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if not isinstance(meta, dict):
                continue
            version = str(meta.get("version") or "")
            lic = _normalize_npm_license(meta.get("license"))
            components.append(
                Component(
                    name=str(name),
                    version=version,
                    ecosystem="npm",
                    license_expr=lic,
                    declared_license=lic,
                    source_file=source,
                    is_dev=bool(meta.get("dev")),
                    purl=f"pkg:npm/{name}@{version}" if version else f"pkg:npm/{name}",
                )
            )
    return components, project_license


def _normalize_npm_license(raw: Any) -> str:
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        return str(raw.get("type") or raw.get("name") or "").strip()
    if isinstance(raw, list):
        parts = [_normalize_npm_license(item) for item in raw]
        parts = [p for p in parts if p]
        return " OR ".join(parts)
    return ""


def _extract_package_json(text: str, source: str) -> tuple[list[Component], str]:
    data = json.loads(text)
    components: list[Component] = []
    root_lic = _normalize_npm_license(data.get("license") or data.get("licenses"))
    root_name = str(data.get("name") or Path(source).parent.name or "package")
    components.append(
        Component(
            name=root_name,
            version=str(data.get("version") or ""),
            ecosystem="npm",
            license_expr=root_lic,
            declared_license=root_lic,
            source_file=source,
            is_root=True,
        )
    )
    return components, root_lic


def _extract_pyproject(text: str, source: str) -> tuple[list[Component], str]:
    data = _parse_toml(text)
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    poetry = (data.get("tool") or {}).get("poetry") if isinstance(data.get("tool"), dict) else {}
    if not isinstance(poetry, dict):
        poetry = {}

    name = str(project.get("name") or poetry.get("name") or Path(source).parent.name or "project")
    version = str(project.get("version") or poetry.get("version") or "")
    lic_raw = project.get("license") or poetry.get("license")
    lic = ""
    if isinstance(lic_raw, str):
        lic = lic_raw.strip()
    elif isinstance(lic_raw, dict):
        lic = str(lic_raw.get("text") or "").strip()

    if not lic:
        classifiers = project.get("classifiers") or poetry.get("classifiers") or []
        if isinstance(classifiers, list):
            for c in classifiers:
                if isinstance(c, str) and "License :: OSI Approved ::" in c:
                    suffix = c.split("::")[-1].strip().lower()
                    if suffix in _TROVE_LICENSE_MAP:
                        lic = _TROVE_LICENSE_MAP[suffix]
                        break

    components = [
        Component(
            name=name,
            version=version,
            ecosystem="pypi",
            license_expr=lic,
            declared_license=lic,
            source_file=source,
            is_root=True,
            purl=f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}",
        )
    ]
    return components, lic


def _extract_requirements(text: str, source: str) -> tuple[list[Component], str]:
    components: list[Component] = []
    req_re = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:([=<>!~]=?)\s*([A-Za-z0-9_.\-+*]+))?")
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        lic = ""
        comment_idx = stripped.find("#")
        spec = stripped
        if comment_idx != -1:
            comment = stripped[comment_idx + 1 :].strip()
            spec = stripped[:comment_idx].strip()
            m_lic = re.search(r"license\s*:\s*([A-Za-z0-9.\-+ ()]+)", comment, re.IGNORECASE)
            if m_lic:
                lic = m_lic.group(1).strip()
        m = req_re.match(spec)
        if not m:
            continue
        name = m.group(1)
        version = m.group(3) or ""
        components.append(
            Component(
                name=name,
                version=version,
                ecosystem="pypi",
                license_expr=lic,
                declared_license=lic,
                source_file=source,
                line=idx,
                purl=f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}",
            )
        )
    return components, ""


def _extract_cargo_lock(text: str, source: str) -> tuple[list[Component], str]:
    data = _parse_toml(text)
    components: list[Component] = []
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        if not name:
            continue
        version = str(pkg.get("version") or "").strip()
        lic = str(pkg.get("license") or "").strip()
        components.append(
            Component(
                name=name,
                version=version,
                ecosystem="cargo",
                license_expr=lic,
                declared_license=lic,
                source_file=source,
                purl=f"pkg:cargo/{name}@{version}" if version else f"pkg:cargo/{name}",
            )
        )
    return components, ""


def _extract_go_mod(text: str, source: str) -> tuple[list[Component], str]:
    components: list[Component] = []
    in_require = False
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        entry = ""
        if in_require:
            entry = line
        elif line.startswith("require "):
            entry = line[len("require ") :].strip()
        if not entry:
            continue
        lic = ""
        if "//" in entry:
            code_part, comment_part = entry.split("//", 1)
            m_lic = re.search(r"license\s*:\s*([A-Za-z0-9.\-+ ()]+)", comment_part, re.IGNORECASE)
            if m_lic:
                lic = m_lic.group(1).strip()
            entry = code_part.strip()
        parts = entry.split()
        if len(parts) >= 2:
            mod, ver = parts[0], parts[1]
            components.append(
                Component(
                    name=mod,
                    version=ver,
                    ecosystem="golang",
                    license_expr=lic,
                    declared_license=lic,
                    source_file=source,
                    line=idx,
                    purl=f"pkg:golang/{mod}@{ver}",
                )
            )
    return components, ""


_MANIFEST_LICENSE_RE = re.compile(
    r'''(?mi)^\s*(?:license|license-expression)\s*[:=]\s*["']?([A-Za-z0-9][A-Za-z0-9.+\-]*(?:\s+(?:AND|OR|WITH)\s+[A-Za-z0-9.+\-]+)*)'''
)


def _extract_license_file(text: str, source: str) -> tuple[list[Component], str]:
    detected = identify_license_text(text)
    if not detected:
        # Vendored LICENSE files sometimes carry a manifest-style 'license = "GPL-3.0-only"' line.
        m = _MANIFEST_LICENSE_RE.search(text[:8192])
        if m:
            detected = m.group(1).strip()
    project_lic = detected
    comp = Component(
        name=Path(source).parent.name or "project",
        version="",
        ecosystem="project",
        license_expr=detected,
        declared_license=detected,
        source_file=source,
        line=1,
        is_root=True,
    )
    return [comp], project_lic


def _ecosystem_from_purl(purl: str) -> str:
    if purl.startswith("pkg:"):
        rest = purl[4:]
        if "/" in rest:
            return rest.split("/", 1)[0]
    return "generic"


def _clean_copyright(val: str) -> str:
    cleaned = val.strip()
    if cleaned.upper() in {"NOASSERTION", "NONE"}:
        return ""
    return cleaned


def extract_text(text: str, source: str = "<input>", fmt: str = "auto") -> tuple[str, list[Component], str]:
    """Extract components and optional root project license from text."""
    detected = fmt if fmt != "auto" else detect_format(Path(source), text)
    if not detected:
        return "unknown", [], ""
    handlers = {
        "spdx-json": _extract_spdx_json,
        "spdx-tv": _extract_spdx_tv,
        "cyclonedx-json": _extract_cyclonedx_json,
        "cyclonedx-xml": _extract_cyclonedx_xml,
        "package-lock": _extract_package_lock,
        "package-json": _extract_package_json,
        "pyproject": _extract_pyproject,
        "requirements": _extract_requirements,
        "cargo-lock": _extract_cargo_lock,
        "go-mod": _extract_go_mod,
        "license-file": _extract_license_file,
        "spdx3-jsonld": _extract_spdx3,
        "pnpm-lock": _extract_pnpm,
        "poetry-lock": _extract_poetry,
        "yarn-lock": _extract_yarn,
        "source-header": _extract_source_header,
    }
    handler = handlers.get(detected)
    if handler is None:
        return detected, [], ""
    components, project_lic = handler(text, source)
    return detected, components, project_lic


def extract_file(path: Path, fmt: str = "auto") -> tuple[str, list[Component], str]:
    """Read and extract components from a single file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return extract_text(text, str(path), fmt)


SOURCE_EXTENSIONS = {
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".c", ".h",
    ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".java", ".kt", ".kts", ".scala", ".sh", ".bash",
    ".zsh", ".rb", ".php", ".cs", ".swift", ".m", ".mm", ".pl", ".pm", ".lua", ".r", ".sql",
    ".dart", ".ex", ".exs", ".erl", ".hs", ".clj", ".vue", ".svelte",
}

SPDX_HEADER_RE = re.compile(r"SPDX-License-Identifier:[ \t]*([^\r\n]+)", re.IGNORECASE)


def _clean_header_expr(raw: str) -> str:
    expr = raw.strip()
    # Drop trailing comment terminators and trailing comment text markers.
    expr = re.sub(r"\s*(?:\*/|-->|\*\)|#\}|%>)\s*$", "", expr).strip()
    expr = expr.strip(chr(39) + chr(34)).strip()
    return expr


def find_spdx_header(text: str) -> tuple[str, int] | None:
    """Return (license expression, line number) of the first SPDX header, if any."""
    for idx, line in enumerate(text[:65536].splitlines(), start=1):
        m = SPDX_HEADER_RE.search(line)
        if m:
            expr = _clean_header_expr(m.group(1))
            if expr:
                return expr, idx
    return None


def _extract_source_header(text: str, source: str) -> tuple[list[Component], str]:
    found = find_spdx_header(text)
    if not found:
        return [], ""
    expr, line = found
    return [
        Component(
            name=source.replace("\\", "/"),
            version="",
            ecosystem="source",
            license_expr=expr,
            declared_license=expr,
            source_file=source,
            line=line,
            ref_id=source,
        )
    ], ""


def _extract_spdx3(text: str, source: str) -> tuple[list[Component], str]:
    from .graph import parse_spdx3

    components, project_license, _edges = parse_spdx3(json.loads(text), source)
    return components, project_license


def _extract_pnpm(text: str, source: str) -> tuple[list[Component], str]:
    from .lockfiles import parse_pnpm_lock

    return parse_pnpm_lock(text, source)


def _extract_poetry(text: str, source: str) -> tuple[list[Component], str]:
    from .lockfiles import parse_poetry_lock

    return parse_poetry_lock(text, source)


def _extract_yarn(text: str, source: str) -> tuple[list[Component], str]:
    from .lockfiles import parse_yarn_lock

    return parse_yarn_lock(text, source)
