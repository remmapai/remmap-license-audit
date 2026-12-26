"""SPDX 3.0 JSON-LD, lockfile dependency graphs, and CycloneDX VEX sidecars (stdlib only)."""

from __future__ import annotations

import json
import re
from typing import Any

# ---------------------------------------------------------------------------
# SPDX 3.0 JSON-LD
# ---------------------------------------------------------------------------

_SPDX3_LICENSE_REL = {"hasdeclaredlicense": "declared", "hasconcludedlicense": "concluded"}


def _local(value: Any) -> str:
    """Return the local name of a possibly prefixed/IRI JSON-LD term."""
    s = str(value or "")
    if "/" in s:
        s = s.rstrip("/").rsplit("/", 1)[-1]
    if "#" in s:
        s = s.rsplit("#", 1)[-1]
    if ":" in s and not s.startswith("http"):
        s = s.split(":", 1)[-1]
    return s


def _types(node: dict[str, Any]) -> set[str]:
    raw = node.get("type", node.get("@type"))
    if raw is None:
        return set()
    items = raw if isinstance(raw, list) else [raw]
    return {_local(t) for t in items}


def _ids_of(value: Any) -> list[str]:
    """Normalize a JSON-LD reference (string, {'@id':..}, {'spdxId':..}, or list) to id strings."""
    out: list[str] = []
    if value is None:
        return out
    if isinstance(value, list):
        for v in value:
            out.extend(_ids_of(v))
        return out
    if isinstance(value, dict):
        for key in ("spdxId", "@id", "id"):
            if key in value and isinstance(value[key], str):
                out.append(value[key])
                return out
        return out
    return [str(value)]


def is_spdx3(data: Any) -> bool:
    if isinstance(data, list):
        return any(isinstance(n, dict) and ("spdxId" in n or "type" in n) for n in data) and any(
            isinstance(n, dict) and _local(n.get("type", "")) in {"SpdxDocument", "software_Package", "software_Sbom"}
            for n in data
        )
    if not isinstance(data, dict):
        return False
    if "spdxVersion" in data:
        return False
    graph = data.get("@graph")
    ctx = data.get("@context")
    ctx_text = json.dumps(ctx) if ctx is not None else ""
    if isinstance(graph, list):
        if "spdx" in ctx_text.lower():
            return True
        return any(
            isinstance(n, dict)
            and (_types(n) & {"SpdxDocument", "software_Package", "software_Sbom", "software_File", "Relationship"})
            for n in graph
        )
    if "spdx" in ctx_text.lower() and ("spdxId" in data or "type" in data):
        return True
    return False


def _license_from_node(node_id: str, index: dict[str, dict[str, Any]], depth: int = 0) -> str:
    node = index.get(node_id)
    if node is None:
        # Listed licenses are commonly referenced by URI without being serialized.
        m = re.search(r"spdx\.org/licenses/([A-Za-z0-9.\-+]+)$", node_id)
        if m:
            return m.group(1)
        if node_id.startswith("LicenseRef-") or "LicenseRef-" in node_id:
            return node_id[node_id.index("LicenseRef-"):]
        return ""
    types = _types(node)
    if "NoAssertionLicense" in types or node_id.endswith("NoAssertionLicense"):
        return "NOASSERTION"
    if "NoneLicense" in types or node_id.endswith("NoneLicense"):
        return "NONE"
    expr = node.get("simplelicensing_licenseExpression")
    if isinstance(expr, str) and expr.strip():
        return expr.strip()
    if "ListedLicense" in " ".join(types) or "expandedlicensing_ListedLicense" in types:
        m = re.search(r"spdx\.org/licenses/([A-Za-z0-9.\-+]+)$", str(node.get("spdxId") or node_id))
        if m:
            return m.group(1)
    # Expanded licensing: License / conjunction / disjunction / with-exception
    joined = " ".join(types)
    if depth < 12:
        if "ConjunctiveLicenseSet" in joined or "DisjunctiveLicenseSet" in joined:
            op = " AND " if "ConjunctiveLicenseSet" in joined else " OR "
            members = _ids_of(node.get("expandedlicensing_member"))
            parts = [_license_from_node(m, index, depth + 1) for m in members]
            parts = [p for p in parts if p]
            if parts:
                return op.join(f"({p})" if " " in p else p for p in parts)
        if "WithAdditionOperator" in joined:
            subject = _ids_of(node.get("expandedlicensing_subjectLicense"))
            addition = _ids_of(node.get("expandedlicensing_subjectAddition"))
            base = _license_from_node(subject[0], index, depth + 1) if subject else ""
            add = ""
            if addition:
                add_node = index.get(addition[0], {})
                m = re.search(r"spdx\.org/exceptions/([A-Za-z0-9.\-+]+)$", addition[0])
                add = m.group(1) if m else str(add_node.get("name") or "")
            if base and add:
                return f"{base} WITH {add}"
            return base
        if "OrLaterOperator" in joined:
            subject = _ids_of(node.get("expandedlicensing_subjectLicense"))
            base = _license_from_node(subject[0], index, depth + 1) if subject else ""
            return f"{base}+" if base and not base.endswith("+") else base
    name = node.get("name")
    sid = str(node.get("spdxId") or node_id)
    m = re.search(r"spdx\.org/licenses/([A-Za-z0-9.\-+]+)$", sid)
    if m:
        return m.group(1)
    if "CustomLicense" in joined and isinstance(name, str) and name:
        return name if name.startswith("LicenseRef-") else "LicenseRef-" + re.sub(r"[^A-Za-z0-9.\-]+", "-", name)
    if isinstance(name, str) and name and ("License" in joined):
        return name
    return ""


def parse_spdx3(data: Any, source: str) -> tuple[list[Any], str, list[tuple[str, str]]]:
    """Parse an SPDX 3.0 JSON-LD document.

    Returns (components, project_license, depends_on_edges). Edges are (from_ref, to_ref).
    """
    from .model import Component

    if isinstance(data, list):
        graph = [n for n in data if isinstance(n, dict)]
    elif isinstance(data, dict) and isinstance(data.get("@graph"), list):
        graph = [n for n in data["@graph"] if isinstance(n, dict)]
    elif isinstance(data, dict):
        graph = [data]
    else:
        graph = []

    index: dict[str, dict[str, Any]] = {}
    for node in graph:
        for key in ("spdxId", "@id"):
            val = node.get(key)
            if isinstance(val, str) and val:
                index.setdefault(val, node)

    roots: set[str] = set()
    for node in graph:
        if _types(node) & {"SpdxDocument", "software_Sbom", "Bom"}:
            roots.update(_ids_of(node.get("rootElement")))

    declared: dict[str, str] = {}
    concluded: dict[str, str] = {}
    edges: list[tuple[str, str]] = []
    for node in graph:
        if "Relationship" not in _types(node):
            continue
        rtype = _local(node.get("relationshipType")).lower()
        froms = _ids_of(node.get("from"))
        tos = _ids_of(node.get("to"))
        if rtype in _SPDX3_LICENSE_REL:
            parts = [_license_from_node(t, index) for t in tos]
            parts = [p for p in parts if p]
            if not parts:
                continue
            expr = parts[0] if len(parts) == 1 else " AND ".join(f"({p})" if " " in p else p for p in parts)
            target = declared if _SPDX3_LICENSE_REL[rtype] == "declared" else concluded
            for f in froms:
                target[f] = expr
        elif rtype in {"dependson", "contains"}:
            for f in froms:
                for t in tos:
                    edges.append((f, t))
        elif rtype == "dependencyof":
            for f in froms:
                for t in tos:
                    edges.append((t, f))
        elif rtype == "describes":
            roots.update(tos)

    def _inline_license(node: dict[str, Any], key: str) -> str:
        if key not in node:
            return ""
        val = node[key]
        if isinstance(val, str):
            if val in index or "spdx.org/licenses/" in val:
                return _license_from_node(val, index) or val
            return val.strip()
        ids = _ids_of(val)
        if ids:
            return _license_from_node(ids[0], index)
        if isinstance(val, dict):
            expr = val.get("simplelicensing_licenseExpression")
            if isinstance(expr, str):
                return expr.strip()
        return ""

    components: list[Any] = []
    project_license = ""
    pkg_types = {"software_Package", "Package", "software_File", "File", "software_Snippet", "AI_AIPackage", "Dataset_DatasetPackage"}
    for node in graph:
        types = _types(node)
        if not (types & pkg_types):
            continue
        sid = str(node.get("spdxId") or node.get("@id") or "")
        name = str(node.get("name") or "").strip()
        if not name:
            name = sid.rsplit("/", 1)[-1] if sid else ""
        if not name:
            continue
        version = str(node.get("software_packageVersion") or node.get("packageVersion") or "").strip()
        dec = declared.get(sid) or _inline_license(node, "software_declaredLicense")
        con = concluded.get(sid) or _inline_license(node, "software_concludedLicense")
        lic = con if con and con.upper() not in {"NOASSERTION", "NONE"} else dec
        purl = str(node.get("software_packageUrl") or "")
        ecosystem = "generic"
        if purl.startswith("pkg:") and "/" in purl[4:]:
            ecosystem = purl[4:].split("/", 1)[0]
        is_root = sid in roots
        if is_root and lic and lic.upper() not in {"NOASSERTION", "NONE"} and not project_license:
            project_license = lic
        copyright_text = str(node.get("software_copyrightText") or "")
        if copyright_text.upper() in {"NOASSERTION", "NONE"}:
            copyright_text = ""
        components.append(
            Component(
                name=name,
                version=version,
                ecosystem=ecosystem,
                license_expr=lic,
                declared_license=dec,
                concluded_license=con,
                source_file=source,
                is_root=is_root,
                purl=purl,
                copyright_text=copyright_text,
                ref_id=sid,
            )
        )
    # Only keep edges whose endpoints are packages we extracted.
    known = {c.ref_id for c in components if c.ref_id}
    edges = [(a, b) for a, b in edges if a in known and b in known]
    return components, project_license, edges


# ---------------------------------------------------------------------------
# Dependency graphs from SPDX 2.x / CycloneDX / lockfiles
# ---------------------------------------------------------------------------


def spdx2_edges(data: dict[str, Any]) -> tuple[list[tuple[str, str]], dict[str, str], set[str]]:
    """Return (edges, ref->component key, root refs) for SPDX 2.x JSON."""
    edges: list[tuple[str, str]] = []
    roots = set(str(x) for x in (data.get("documentDescribes") or []))
    for rel in data.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        a = str(rel.get("spdxElementId") or "")
        b = str(rel.get("relatedSpdxElement") or "")
        rtype = str(rel.get("relationshipType") or "").upper()
        if not a or not b:
            continue
        if rtype == "DEPENDS_ON":
            edges.append((a, b))
        elif rtype == "DEPENDENCY_OF":
            edges.append((b, a))
        elif rtype == "DESCRIBES" and a in {"SPDXRef-DOCUMENT", ""} or (rtype == "DESCRIBES"):
            roots.add(b)
    return edges, {}, roots


def cyclonedx_edges(data: dict[str, Any]) -> tuple[list[tuple[str, str]], set[str]]:
    edges: list[tuple[str, str]] = []
    roots: set[str] = set()
    meta = (data.get("metadata") or {}).get("component") if isinstance(data.get("metadata"), dict) else None
    if isinstance(meta, dict):
        ref = str(meta.get("bom-ref") or meta.get("purl") or "")
        if ref:
            roots.add(ref)
    for dep in data.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        ref = str(dep.get("ref") or "")
        for child in dep.get("dependsOn") or []:
            if ref and child:
                edges.append((ref, str(child)))
    return edges, roots


def cyclonedx_vex(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Summarize CycloneDX vulnerabilities / VEX analysis annotations."""
    out: list[dict[str, Any]] = []
    for vuln in data.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        analysis = vuln.get("analysis") if isinstance(vuln.get("analysis"), dict) else {}
        affects = []
        for aff in vuln.get("affects") or []:
            if isinstance(aff, dict) and aff.get("ref"):
                affects.append(str(aff["ref"]))
            elif isinstance(aff, str):
                affects.append(aff)
        ratings = []
        for rating in vuln.get("ratings") or []:
            if isinstance(rating, dict) and rating.get("severity"):
                ratings.append(str(rating["severity"]))
        out.append(
            {
                "id": str(vuln.get("id") or ""),
                "state": str(analysis.get("state") or "unspecified"),
                "justification": str(analysis.get("justification") or ""),
                "affects": affects,
                "severity": ratings,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Minimal lockfile dependency-edge extraction
# ---------------------------------------------------------------------------


def _strip_yaml_key(raw: str) -> str:
    s = raw.strip()
    if s.endswith(":"):
        s = s[:-1].strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    return s


def pnpm_key_parts(key: str) -> tuple[str, str]:
    """Split a pnpm package key into (name, version) across lockfile v5-v9 styles."""
    k = key.strip().strip("'\"").split("(", 1)[0]
    if k.startswith("/"):
        k = k[1:]
        if k.startswith("@"):
            parts = k.split("/")
            if len(parts) >= 3:
                return "/".join(parts[:2]), parts[2].split("_", 1)[0]
            return k, ""
        name, _, version = k.partition("/")
        return name, version.split("_", 1)[0]
    if k.startswith("@"):
        at = k.find("@", 1)
    else:
        at = k.find("@")
    if at <= 0:
        # v5 style without leading slash: name/version
        if "/" in k:
            name, _, version = k.rpartition("/")
            return name, version.split("_", 1)[0]
        return k, ""
    return k[:at], k[at + 1:]


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def pnpm_graph(text: str) -> tuple[list[tuple[str, str, str, str]], set[str], set[str]]:
    """Return (edges, direct names, dev names) from pnpm-lock.yaml.

    Edges are (parent_name, parent_version, child_name, child_version).
    """
    edges: list[tuple[str, str, str, str]] = []
    direct: set[str] = set()
    dev: set[str] = set()
    section = ""
    current_pkg: tuple[str, str] | None = None
    in_deps = False
    importer_group = ""
    in_importer = False
    lines = text.splitlines()
    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = _indent(raw)
        stripped = raw.strip()
        if ind == 0:
            section = _strip_yaml_key(stripped.split(":", 1)[0])
            current_pkg = None
            in_deps = False
            in_importer = False
            importer_group = ""
            # top-level dependencies (single-project lockfiles v5/v6)
            continue
        if section in {"dependencies", "devDependencies", "optionalDependencies"}:
            if ind == 2 and ":" in stripped:
                name = _strip_yaml_key(stripped.split(":", 1)[0])
                direct.add(name)
                if section == "devDependencies":
                    dev.add(name)
            continue
        if section == "importers":
            if ind == 2:
                in_importer = True
                importer_group = ""
                continue
            if ind == 4:
                importer_group = _strip_yaml_key(stripped.split(":", 1)[0])
                continue
            if ind == 6 and importer_group in {"dependencies", "devDependencies", "optionalDependencies"}:
                name = _strip_yaml_key(stripped.split(":", 1)[0])
                direct.add(name)
                if importer_group == "devDependencies":
                    dev.add(name)
            continue
        if section in {"packages", "snapshots"}:
            if ind == 2:
                current_pkg = pnpm_key_parts(_strip_yaml_key(stripped))
                in_deps = False
                continue
            if ind == 4:
                key = _strip_yaml_key(stripped.split(":", 1)[0])
                in_deps = key in {"dependencies", "optionalDependencies"}
                continue
            if ind >= 6 and in_deps and current_pkg and ":" in stripped:
                cname = _strip_yaml_key(stripped.split(":", 1)[0])
                cver = stripped.split(":", 1)[1].strip().strip("'\"")
                cver = cver.split("(", 1)[0]
                if cver.startswith("npm:"):
                    # alias: npm:realname@version
                    alias = cver[4:]
                    cname, cver = pnpm_key_parts(alias) if "@" in alias[1:] else (alias, "")
                edges.append((current_pkg[0], current_pkg[1], cname, cver))
    return edges, direct, dev


def _yarn_names(header: str) -> list[str]:
    names = []
    for part in header.split(","):
        spec = _strip_yaml_key(part)
        if not spec or spec == "__metadata":
            continue
        if spec.startswith("@"):
            at = spec.find("@", 1)
        else:
            at = spec.find("@")
        names.append(spec[:at] if at > 0 else spec)
    return names


def yarn_graph(text: str) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """Return (edges of (parent_name, child_name), name->version) from yarn.lock v1/berry."""
    edges: list[tuple[str, str]] = []
    versions: dict[str, str] = {}
    parents: list[str] = []
    in_deps = False
    deps_indent = 0
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = _indent(raw)
        stripped = raw.strip()
        if ind == 0:
            parents = _yarn_names(stripped)
            in_deps = False
            continue
        if not parents:
            continue
        if ind == 2:
            in_deps = False
            m = re.match(r'version:?\s+"?([^"\s]+)"?$', stripped)
            if m:
                for p in parents:
                    versions[p] = m.group(1)
            key = stripped.split(":", 1)[0].strip() if ":" in stripped else stripped.rstrip(":")
            if key in {"dependencies", "optionalDependencies"} and stripped.endswith(":"):
                in_deps = True
                deps_indent = ind
            continue
        if in_deps and ind > deps_indent:
            m = re.match(r'"?(@?[^"\s:]+)"?\s*:?\s+"?([^"]*)"?$', stripped)
            if m:
                for p in parents:
                    edges.append((p, m.group(1)))
    return edges, versions
