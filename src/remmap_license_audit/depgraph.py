"""Dependency-scope annotation and copyleft propagation analysis."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import deque
from dataclasses import replace
from pathlib import Path
from typing import Any

from .model import Component
from .spdx_data import check_pair_incompatibility, lookup_license
from .spdx_expr import SpdxParseError, extract_license_nodes, normalize_license_string, parse_spdx


def _norm_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def file_graph(text: str, fmt: str, source: str) -> dict[str, Any]:
    """Extract dependency edges, root refs, explicit direct names, and VEX entries for one file."""
    from . import graph as g

    info: dict[str, Any] = {"edges": [], "roots": set(), "direct": set(), "dev": set(), "vex": [], "by_name": False}
    try:
        if fmt == "spdx3-jsonld":
            _c, _p, edges = g.parse_spdx3(json.loads(text), source)
            data = json.loads(text)
            graph = data.get("@graph", data) if isinstance(data, dict) else data
            roots: set[str] = set()
            if isinstance(graph, list):
                for node in graph:
                    if isinstance(node, dict) and g._types(node) & {"SpdxDocument", "software_Sbom", "Bom"}:
                        roots.update(g._ids_of(node.get("rootElement")))
            info["edges"] = edges
            info["roots"] = roots
        elif fmt == "spdx-json":
            data = json.loads(text)
            edges, _m, roots = g.spdx2_edges(data)
            info["edges"] = edges
            info["roots"] = roots
        elif fmt == "cyclonedx-json":
            data = json.loads(text)
            edges, roots = g.cyclonedx_edges(data)
            info["edges"] = edges
            info["roots"] = roots
            info["vex"] = [dict(v, source_file=source) for v in g.cyclonedx_vex(data)]
        elif fmt == "cyclonedx-xml":
            root = ET.fromstring(text)
            deps: list[dict[str, Any]] = []
            vulns: list[dict[str, Any]] = []
            roots = set()

            def ln(tag: str) -> str:
                return tag.split("}", 1)[1] if "}" in tag else tag

            for child in root:
                if ln(child.tag) == "metadata":
                    for m in child:
                        if ln(m.tag) == "component":
                            ref = m.get("bom-ref") or ""
                            if not ref:
                                for c in m:
                                    if ln(c.tag) == "purl":
                                        ref = (c.text or "").strip()
                            if ref:
                                roots.add(ref)
                elif ln(child.tag) == "dependencies":
                    for d in child:
                        if ln(d.tag) != "dependency":
                            continue
                        ref = d.get("ref") or ""
                        for c in d:
                            if ln(c.tag) == "dependency" and c.get("ref"):
                                deps.append({"ref": ref, "child": c.get("ref")})
                elif ln(child.tag) == "vulnerabilities":
                    for v in child:
                        if ln(v.tag) != "vulnerability":
                            continue
                        item: dict[str, Any] = {"id": "", "state": "unspecified", "justification": "", "affects": [], "severity": []}
                        for c in v:
                            t = ln(c.tag)
                            if t == "id":
                                item["id"] = (c.text or "").strip()
                            elif t == "analysis":
                                for a in c:
                                    if ln(a.tag) == "state":
                                        item["state"] = (a.text or "").strip() or "unspecified"
                                    elif ln(a.tag) == "justification":
                                        item["justification"] = (a.text or "").strip()
                            elif t == "affects":
                                for a in c:
                                    if ln(a.tag) == "target" and a.get("ref"):
                                        item["affects"].append(a.get("ref"))
                            elif t == "ratings":
                                for a in c:
                                    for s in a:
                                        if ln(s.tag) == "severity" and (s.text or "").strip():
                                            item["severity"].append((s.text or "").strip())
                        vulns.append(dict(item, source_file=source))
            info["edges"] = [(d["ref"], d["child"]) for d in deps if d["ref"]]
            info["roots"] = roots
            info["vex"] = vulns
        elif fmt == "pnpm-lock":
            edges4, direct, dev = g.pnpm_graph(text)
            info["by_name"] = True
            info["direct"] = {_norm_name(n) for n in direct}
            info["dev"] = dev
            info["edges"] = [(f"{a}@{b}" if b else a, f"{c}@{d}" if d else c) for a, b, c, d in edges4]
            info["name_edges"] = [(_norm_name(a), _norm_name(c)) for a, _b, c, _d in edges4]
        elif fmt == "yarn-lock":
            edges2, _versions = g.yarn_graph(text)
            info["by_name"] = True
            info["name_edges"] = [(_norm_name(a), _norm_name(b)) for a, b in edges2]
        elif fmt == "poetry-lock":
            info["by_name"] = True
            info["name_edges"] = _poetry_edges(text)
        elif fmt == "cargo-lock":
            info["by_name"] = True
            info["name_edges"] = _cargo_edges(text)
        elif fmt == "package-lock":
            data = json.loads(text)
            info["by_name"] = True
            info["name_edges"], info["direct"] = _package_lock_edges(data)
    except (ValueError, ET.ParseError, KeyError, TypeError, AttributeError):
        return {"edges": [], "roots": set(), "direct": set(), "dev": set(), "vex": [], "by_name": False}
    return info


def _poetry_edges(text: str) -> list[tuple[str, str]]:
    from .lockfiles import parse_poetry_packages

    edges: list[tuple[str, str]] = []
    for pkg in parse_poetry_packages(text):
        parent = _norm_name(str(pkg.get("name") or ""))
        for child in pkg.get("dependencies") or []:
            edges.append((parent, _norm_name(str(child))))
    return edges


def _cargo_edges(text: str) -> list[tuple[str, str]]:
    from .extractors import _parse_toml

    data = _parse_toml(text)
    edges: list[tuple[str, str]] = []
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        parent = _norm_name(str(pkg.get("name") or ""))
        for dep in pkg.get("dependencies") or []:
            child = str(dep).split(" ", 1)[0]
            edges.append((parent, _norm_name(child)))
    return edges


def _package_lock_edges(data: dict[str, Any]) -> tuple[list[tuple[str, str]], set[str]]:
    edges: list[tuple[str, str]] = []
    direct: set[str] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        root = packages.get("")
        if isinstance(root, dict):
            for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                if isinstance(root.get(group), dict):
                    direct.update(_norm_name(str(n)) for n in root[group])
        for path, meta in packages.items():
            if not isinstance(meta, dict) or path == "":
                continue
            parent = _norm_name(str(meta.get("name") or path.split("node_modules/")[-1]))
            for group in ("dependencies", "optionalDependencies"):
                if isinstance(meta.get(group), dict):
                    for child in meta[group]:
                        edges.append((parent, _norm_name(str(child))))
    return edges, direct


def _sibling_direct(lock_path: Path, fmt: str) -> set[str]:
    """Read direct dependency names from a manifest next to a lockfile, when present."""
    direct: set[str] = set()
    parent = lock_path.parent
    try:
        if fmt in {"yarn-lock", "pnpm-lock", "package-lock"}:
            pj = parent / "package.json"
            if pj.is_file():
                data = json.loads(pj.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                        if isinstance(data.get(group), dict):
                            direct.update(_norm_name(str(n)) for n in data[group])
        elif fmt == "poetry-lock":
            pp = parent / "pyproject.toml"
            if pp.is_file():
                from .extractors import _parse_toml

                data = _parse_toml(pp.read_text(encoding="utf-8"))
                project = data.get("project") if isinstance(data.get("project"), dict) else {}
                for dep in project.get("dependencies") or []:
                    m = re.match(r"\s*([A-Za-z0-9._\-]+)", str(dep))
                    if m:
                        direct.add(_norm_name(m.group(1)))
                tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
                poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
                if isinstance(poetry.get("dependencies"), dict):
                    direct.update(_norm_name(str(n)) for n in poetry["dependencies"] if str(n).lower() != "python")
    except (OSError, ValueError):
        return direct
    return direct


def annotate_file(
    path: Path,
    fmt: str,
    comps: list[Component],
    project_label: str,
) -> tuple[list[Component], dict[str, Any]]:
    """Label components as direct/transitive and compute dependency paths."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return comps, {}
    info = file_graph(text, fmt, str(path))
    if not comps:
        return comps, info

    # Map graph node identifiers to component indexes.
    index: dict[str, int] = {}
    name_index: dict[str, list[int]] = {}
    for i, c in enumerate(comps):
        for key in (c.ref_id, c.purl, f"{c.name}@{c.version}" if c.version else "", c.name):
            if key:
                index.setdefault(key, i)
        name_index.setdefault(_norm_name(c.name), []).append(i)

    adj: dict[int, set[int]] = {}
    if info.get("by_name"):
        for a, b in info.get("name_edges") or []:
            for i in name_index.get(a, []):
                for j in name_index.get(b, []):
                    if i != j:
                        adj.setdefault(i, set()).add(j)
    else:
        for a, b in info.get("edges") or []:
            i = index.get(a)
            j = index.get(b)
            if i is None and "@" in a:
                i = index.get(a)
            if i is not None and j is not None and i != j:
                adj.setdefault(i, set()).add(j)

    has_graph = bool(adj) or bool(info.get("edges")) or bool(info.get("name_edges"))
    direct_names = set(info.get("direct") or set())
    if fmt in {"yarn-lock", "pnpm-lock", "poetry-lock", "package-lock"}:
        direct_names |= _sibling_direct(path, fmt)

    roots = {i for i, c in enumerate(comps) if c.is_root}
    for r in info.get("roots") or set():
        if r in index:
            roots.add(index[r])

    if not has_graph and not direct_names:
        return comps, info

    scope: dict[int, str] = {}
    paths: dict[int, list[int]] = {}
    depended = {j for kids in adj.values() for j in kids}

    direct: set[int] = set()
    if roots and any(r in adj for r in roots):
        for r in roots:
            direct |= adj.get(r, set())
    if direct_names:
        for n in direct_names:
            direct.update(name_index.get(n, []))
    if not direct:
        # No explicit roots: packages nobody else depends on are treated as direct.
        direct = {i for i in range(len(comps)) if i not in depended and i not in roots}

    for i in roots:
        scope[i] = "root"
    for i in direct:
        if i not in roots:
            scope[i] = "direct"
            paths[i] = [i]

    queue = deque(sorted(i for i in direct if i not in roots))
    seen = set(queue) | roots
    while queue:
        i = queue.popleft()
        for j in sorted(adj.get(i, ())):
            if j in seen:
                continue
            seen.add(j)
            if j in direct:
                continue
            scope[j] = "transitive"
            paths[j] = paths.get(i, [i]) + [j]
            queue.append(j)

    rev: dict[int, set[int]] = {}
    for a, kids in adj.items():
        for b in kids:
            rev.setdefault(b, set()).add(a)
    for i in range(len(comps)):
        if i in paths or i in roots or i in direct or i not in depended:
            continue
        # Transitive node not reached from known directs: rebuild a path backwards.
        chain = [i]
        cur = i
        guard = 0
        while guard < len(comps) + 1:
            guard += 1
            preds = sorted(x for x in rev.get(cur, ()) if x not in chain)
            if not preds:
                break
            cur = preds[0]
            chain.append(cur)
            if cur in direct or cur in roots:
                break
        chain.reverse()
        if chain and chain[0] in roots:
            chain = chain[1:]
        paths[i] = chain
        scope.setdefault(i, "transitive")

    out: list[Component] = []
    for i, c in enumerate(comps):
        s = scope.get(i, "")
        if not s and has_graph and i not in roots:
            s = "transitive" if i in depended else "direct"
        p = paths.get(i)
        path_str = ""
        root_label = ""
        if roots:
            rc = comps[sorted(roots)[0]]
            root_label = rc.name + (f"@{rc.version}" if rc.version else "")
        if p:
            labels = [project_label] + ([root_label] if root_label else []) + [
                comps[k].name + (f"@{comps[k].version}" if comps[k].version else "") for k in p
            ]
            path_str = " -> ".join(labels)
        elif s == "direct":
            path_str = " -> ".join([project_label] + ([root_label] if root_label else []) + [c.name + (f"@{c.version}" if c.version else "")])
        out.append(replace(c, dependency_scope=s, dependency_path=path_str))
    return out, info


_STRONG = {"strong-copyleft", "network-copyleft"}


def _categories(expr: str) -> set[str]:
    if not expr or expr.upper() in {"NOASSERTION", "NONE"}:
        return set()
    norm, _ = normalize_license_string(expr)
    try:
        ast = parse_spdx(norm)
    except SpdxParseError:
        return set()
    cats: set[str] = set()
    for leaf in extract_license_nodes(ast):
        info = lookup_license(leaf.license_id)
        if info:
            cats.add(info.effective_category)
    return cats


def _leaf_ids(expr: str) -> list[str]:
    norm, _ = normalize_license_string(expr)
    try:
        ast = parse_spdx(norm)
    except SpdxParseError:
        return []
    return [leaf.license_id for leaf in extract_license_nodes(ast)]


def propagation_conflicts(child_expr: str, parent_expr: str) -> str | None:
    """Return a reason if a strong/network-copyleft child propagates into an incompatible parent."""
    child_cats = _categories(child_expr)
    if not (child_cats & _STRONG):
        return None
    parent_cats = _categories(parent_expr)
    if not parent_cats:
        return None
    for cl in _leaf_ids(child_expr):
        for pl in _leaf_ids(parent_expr):
            msg = check_pair_incompatibility(pl, cl)
            if msg:
                return msg
    if parent_cats & _STRONG:
        # Same family of strong copyleft without a listed conflict: obligations align.
        if "network-copyleft" in child_cats and "network-copyleft" not in parent_cats:
            return (
                f"network-copyleft dependency '{child_expr}' imposes source-disclosure obligations "
                f"beyond the parent license '{parent_expr}'"
            )
        return None
    return (
        f"strong-copyleft dependency '{child_expr}' propagates into parent licensed '{parent_expr}' "
        f"({', '.join(sorted(parent_cats))}), which does not carry those obligations"
    )
