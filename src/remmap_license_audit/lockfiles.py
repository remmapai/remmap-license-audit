"""Pure-stdlib parsers for pnpm-lock.yaml, poetry.lock, and yarn.lock (v1 + Berry)."""

from __future__ import annotations

import re
from typing import Any

from .graph import _indent, _strip_yaml_key, _yarn_names, pnpm_key_parts
from .model import Component

try:
    import tomllib as _tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    _tomllib = None  # type: ignore[assignment]


def _npm_purl(name: str, version: str) -> str:
    return f"pkg:npm/{name}@{version}" if version else f"pkg:npm/{name}"


def _clean_license(raw: Any) -> str:
    if isinstance(raw, dict):
        raw = raw.get("type") or raw.get("id") or ""
    if isinstance(raw, list):
        parts = [_clean_license(x) for x in raw]
        parts = [p for p in parts if p]
        return parts[0] if len(parts) == 1 else " OR ".join(f"({p})" for p in parts)
    s = str(raw or "").strip()
    if s.startswith("(") and s.endswith(")") and s.count("(") == 1:
        s = s[1:-1].strip()
    return s


def parse_pnpm_lock(text: str, source: str) -> tuple[list[Component], str]:
    components: list[Component] = []
    section = ""
    current: dict[str, Any] | None = None
    dev_names: set[str] = set()
    importer_group = ""
    seen: set[tuple[str, str]] = set()

    def flush() -> None:
        nonlocal current
        if current and current.get("name"):
            key = (current["name"], current["version"])
            if key not in seen:
                seen.add(key)
                lic = current.get("license", "")
                components.append(
                    Component(
                        name=current["name"],
                        version=current["version"],
                        ecosystem="npm",
                        license_expr=lic,
                        declared_license=lic,
                        source_file=source,
                        line=current.get("line"),
                        is_dev=bool(current.get("dev")),
                        purl=_npm_purl(current["name"], current["version"]),
                        ref_id=f"{current['name']}@{current['version']}" if current["version"] else current["name"],
                    )
                )
        current = None

    for idx, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = _indent(raw)
        stripped = raw.strip()
        if ind == 0:
            flush()
            section = _strip_yaml_key(stripped.split(":", 1)[0])
            importer_group = ""
            continue
        if section == "devDependencies" and ind == 2:
            dev_names.add(_strip_yaml_key(stripped.split(":", 1)[0]))
            continue
        if section == "importers":
            if ind == 2:
                importer_group = ""
            elif ind == 4:
                importer_group = _strip_yaml_key(stripped.split(":", 1)[0])
            elif ind == 6 and importer_group == "devDependencies":
                dev_names.add(_strip_yaml_key(stripped.split(":", 1)[0]))
            continue
        if section != "packages":
            continue
        if ind == 2 and stripped.endswith(":"):
            flush()
            name, version = pnpm_key_parts(_strip_yaml_key(stripped))
            current = {"name": name, "version": version, "line": idx, "license": "", "dev": False}
            continue
        if current is not None and ind >= 4 and ":" in stripped:
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = val.strip()
            if key == "license":
                current["license"] = _clean_license(val.strip("'\""))
            elif key == "version" and not current["version"]:
                current["version"] = val.strip("'\"")
            elif key == "dev" and val.lower() == "true":
                current["dev"] = True
    flush()

    if dev_names:
        from dataclasses import replace

        components = [replace(c, is_dev=True) if c.name in dev_names else c for c in components]
    return components, ""


def parse_poetry_packages(text: str) -> list[dict[str, Any]]:
    """Parse poetry.lock [[package]] entries with a dedicated line scanner (works on Python 3.10+)."""
    packages: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    subsection = ""
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[[package]]":
            current = {"line": idx, "dependencies": []}
            packages.append(current)
            subsection = ""
            continue
        if line.startswith("["):
            header = line.strip("[]").strip()
            if header.startswith("package.") and current is not None:
                subsection = header[len("package."):]
            else:
                current = None
                subsection = ""
            continue
        if current is None or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip().strip('"').strip("'")
        val = val.strip()
        if subsection == "dependencies":
            current["dependencies"].append(key)
            continue
        if subsection:
            continue
        if key in {"name", "version", "category"}:
            current[key] = val.strip('"').strip("'")
        elif key == "license":
            current[key] = val.strip('"').strip("'")
        elif key == "optional":
            current[key] = val.lower() == "true"
        elif key == "groups":
            current[key] = re.findall(r'''["']([^"']+)["']''', val)
    return packages


def parse_poetry_lock(text: str, source: str) -> tuple[list[Component], str]:
    packages = parse_poetry_packages(text)
    components: list[Component] = []
    for pkg in packages:
        name = str(pkg.get("name") or "").strip()
        if not name:
            continue
        version = str(pkg.get("version") or "").strip()
        lic = _clean_license(pkg.get("license"))
        groups = pkg.get("groups")
        category = str(pkg.get("category") or "").lower()
        is_dev = False
        if isinstance(groups, list) and groups:
            is_dev = "main" not in [str(g) for g in groups]
        elif category:
            is_dev = category != "main"
        components.append(
            Component(
                name=name,
                version=version,
                ecosystem="pypi",
                license_expr=lic,
                declared_license=lic,
                source_file=source,
                line=pkg.get("line"),
                is_dev=is_dev,
                purl=f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}",
                ref_id=f"{name}@{version}" if version else name,
            )
        )
    return components, ""


def parse_yarn_lock(text: str, source: str) -> tuple[list[Component], str]:
    components: list[Component] = []
    seen: set[tuple[str, str]] = set()
    names: list[str] = []
    start_line = 0
    version = ""
    lic = ""

    def flush() -> None:
        nonlocal names, version, lic
        for name in names:
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            components.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    license_expr=lic,
                    declared_license=lic,
                    source_file=source,
                    line=start_line or None,
                    purl=_npm_purl(name, version),
                    ref_id=f"{name}@{version}" if version else name,
                )
            )
        names = []
        version = ""
        lic = ""

    for idx, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = _indent(raw)
        stripped = raw.strip()
        if ind == 0 and stripped.endswith(":"):
            flush()
            if _strip_yaml_key(stripped) == "__metadata":
                names = []
                continue
            names = _yarn_names(stripped)
            start_line = idx
            continue
        if not names or ind != 2:
            continue
        m = re.match(r'version:?\s+"?([^"\s]+)"?$', stripped)
        if m:
            version = m.group(1)
            continue
        m = re.match(r'license:?\s+"?([^"]+)"?$', stripped)
        if m:
            lic = _clean_license(m.group(1))
    flush()
    return components, ""
