"""Policy presets, custom policy loader, and SPDX license compliance evaluator."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import Component, Finding
from .rules import RULES
from .spdx_data import (
    SPDX_EXCEPTIONS,
    SPDX_EXCEPTIONS_LOWER,
    check_pair_incompatibility,
    lookup_license,
)
from .spdx_expr import (
    ExprNode,
    LicenseNode,
    SpdxParseError,
    collect_conjunctive_sets,
    evaluate_policy_expr,
    extract_license_nodes,
    normalize_license_string,
    parse_spdx,
)

ALL_CATEGORIES = {
    "permissive",
    "public-domain",
    "weak-copyleft",
    "strong-copyleft",
    "network-copyleft",
    "source-available",
    "proprietary",
}


@dataclass
class Policy:
    """License compliance policy configuration."""

    name: str
    description: str = ""
    allow_categories: set[str] = field(default_factory=set)
    warn_categories: set[str] = field(default_factory=set)
    deny_categories: set[str] = field(default_factory=set)
    allow_licenses: set[str] = field(default_factory=set)
    warn_licenses: set[str] = field(default_factory=set)
    deny_licenses: set[str] = field(default_factory=set)
    allow_exceptions: set[str] | None = None  # None means all known SPDX exceptions allowed
    ignore_dev_dependencies: bool = False
    project_license: str = ""
    require_project_license: bool = True
    waivers: list[dict[str, Any]] = field(default_factory=list)
    source_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "allow_categories": sorted(self.allow_categories),
            "warn_categories": sorted(self.warn_categories),
            "deny_categories": sorted(self.deny_categories),
            "allow_licenses": sorted(self.allow_licenses),
            "warn_licenses": sorted(self.warn_licenses),
            "deny_licenses": sorted(self.deny_licenses),
            "allow_exceptions": sorted(self.allow_exceptions) if self.allow_exceptions is not None else "all-known",
            "ignore_dev_dependencies": self.ignore_dev_dependencies,
            "project_license": self.project_license,
            "require_project_license": self.require_project_license,
        }


def get_builtin_policies() -> dict[str, Policy]:
    """Return the built-in RemMap license compliance policy presets."""
    return {
        "permissive-only": Policy(
            name="permissive-only",
            description="Allow only permissive and public-domain licenses; deny all copyleft, source-available, and proprietary licenses.",
            allow_categories={"permissive", "public-domain"},
            warn_categories=set(),
            deny_categories={"weak-copyleft", "strong-copyleft", "network-copyleft", "source-available", "proprietary"},
        ),
        "commercial-safe": Policy(
            name="commercial-safe",
            description="Allow permissive, public-domain, and weak-copyleft (with review); warn on source-available; deny strong-copyleft, network-copyleft, and proprietary.",
            allow_categories={"permissive", "public-domain", "weak-copyleft"},
            warn_categories={"source-available"},
            deny_categories={"strong-copyleft", "network-copyleft", "proprietary"},
        ),
        "copyleft-review": Policy(
            name="copyleft-review",
            description="Allow permissive and public-domain; warn on weak-copyleft, strong-copyleft, and source-available for legal review; deny network-copyleft and proprietary.",
            allow_categories={"permissive", "public-domain"},
            warn_categories={"weak-copyleft", "strong-copyleft", "source-available"},
            deny_categories={"network-copyleft", "proprietary"},
        ),
        "oss-compatible": Policy(
            name="oss-compatible",
            description="Allow OSI-style permissive and copyleft licenses while checking cross-license compatibility; warn on source-available; deny proprietary.",
            allow_categories={"permissive", "public-domain", "weak-copyleft", "strong-copyleft", "network-copyleft"},
            warn_categories={"source-available"},
            deny_categories={"proprietary"},
        ),
    }


def load_policy(spec: str = "commercial-safe") -> Policy:
    """Load a built-in policy preset by name or a custom JSON policy file."""
    presets = get_builtin_policies()
    if spec in presets:
        return presets[spec]

    p = Path(spec)
    if not p.is_file():
        valid = ", ".join(sorted(presets))
        raise ValueError(f"Unknown policy {spec!r}. Use a built-in preset ({valid}) or a path to a JSON policy file.")

    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Policy file {p} must contain a JSON object.")

    base_name = str(data.get("base") or "commercial-safe")
    if base_name not in presets:
        raise ValueError(f"Unknown base policy {base_name!r} in {p}")
    pol = presets[base_name]
    pol.name = str(data.get("name") or p.stem)
    if data.get("description"):
        pol.description = str(data["description"])

    def _split_ids_and_cats(items: Any) -> tuple[set[str], set[str]]:
        cats: set[str] = set()
        ids: set[str] = set()
        if isinstance(items, list):
            for raw in items:
                s = str(raw).strip()
                if not s:
                    continue
                if s.lower() in ALL_CATEGORIES:
                    cats.add(s.lower())
                else:
                    ids.add(s)
        return cats, ids

    allow_cats, allow_ids = _split_ids_and_cats(data.get("allow"))
    warn_cats, warn_ids = _split_ids_and_cats(data.get("warn"))
    deny_cats, deny_ids = _split_ids_and_cats(data.get("deny"))

    pol.allow_categories = (pol.allow_categories | allow_cats) - deny_cats - warn_cats
    pol.warn_categories = (pol.warn_categories | warn_cats) - allow_cats - deny_cats
    pol.deny_categories = (pol.deny_categories | deny_cats) - allow_cats - warn_cats

    pol.allow_licenses = (pol.allow_licenses | allow_ids) - deny_ids - warn_ids
    pol.warn_licenses = (pol.warn_licenses | warn_ids) - allow_ids - deny_ids
    pol.deny_licenses = (pol.deny_licenses | deny_ids) - allow_ids - warn_ids

    if "allow_exceptions" in data:
        ae = data["allow_exceptions"]
        if isinstance(ae, list):
            pol.allow_exceptions = {str(x).strip() for x in ae if str(x).strip()}
        elif ae is False:
            pol.allow_exceptions = set()
        elif ae is True:
            pol.allow_exceptions = None

    if "ignore_dev_dependencies" in data:
        pol.ignore_dev_dependencies = bool(data["ignore_dev_dependencies"])
    if "project_license" in data:
        pol.project_license = str(data["project_license"] or "").strip()
    if "require_project_license" in data:
        pol.require_project_license = bool(data["require_project_license"])
    if isinstance(data.get("waivers"), list):
        pol.waivers = [w for w in data["waivers"] if isinstance(w, dict)]
    pol.source_path = str(p)

    return pol


def _make_finding(
    rule_id: str,
    *,
    message: str,
    comp: Component,
    license_expr: str = "",
    severity_override: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=severity_override or rule.severity,
        title=rule.title,
        message=message,
        target=comp.source_file,
        line=comp.line,
        component=comp.name,
        version=comp.version,
        license_expr=license_expr or comp.effective_license(),
        remediation=rule.remediation,
        metadata=metadata or {},
    )


def _classify_leaf(node: LicenseNode, policy: Policy) -> tuple[str, str]:
    """Return (verdict, detail_rule_id) for a single LicenseNode.

    verdict is one of: 'allow', 'warn', 'deny', 'unknown', 'custom'.
    """
    lic_id = node.license_id
    full_id = node.full_id

    # Explicit license-level overrides take highest precedence
    if lic_id in policy.deny_licenses or full_id in policy.deny_licenses:
        return "deny", "LIC001"
    if lic_id in policy.allow_licenses or full_id in policy.allow_licenses:
        return "allow", ""
    if lic_id in policy.warn_licenses or full_id in policy.warn_licenses:
        return "warn", "LIC004"

    if node.is_license_ref:
        return "custom", "LIC012"

    info = lookup_license(lic_id)
    if info is None:
        return "unknown", "LIC010"

    cat = info.effective_category
    if cat in policy.allow_categories:
        return "allow", ""
    if cat in policy.deny_categories:
        if cat == "network-copyleft":
            return "deny", "LIC002"
        if cat == "strong-copyleft":
            return "deny", "LIC003"
        if cat == "proprietary":
            return "deny", "LIC006"
        return "deny", "LIC001"
    if cat in policy.warn_categories:
        if cat == "source-available":
            return "warn", "LIC005"
        if cat == "weak-copyleft":
            return "warn", "LIC004"
        if cat == "strong-copyleft":
            return "warn", "LIC003"
        return "warn", "LIC004"
    return "deny", "LIC001"


def evaluate_component(
    comp: Component,
    policy: Policy,
    project_license_node: ExprNode | None = None,
) -> list[Finding]:
    """Evaluate a single component against policy, syntax, deprecation, and compatibility rules."""
    if policy.ignore_dev_dependencies and comp.is_dev:
        return []

    findings: list[Finding] = []
    raw_expr = comp.effective_license()

    # LIC009: Missing / NOASSERTION / NONE
    if not raw_expr or raw_expr.upper() in {"NOASSERTION", "NONE"}:
        findings.append(
            _make_finding(
                "LIC009",
                message=f"Component '{comp.name}' ({comp.version or 'unversioned'}) has missing or asserted-unknown license ({raw_expr or 'empty'}).",
                comp=comp,
                license_expr=raw_expr,
            )
        )
        return findings

    norm_expr, was_aliased = normalize_license_string(raw_expr)
    if was_aliased and raw_expr.lower() != norm_expr.lower():
        findings.append(
            _make_finding(
                "LIC014",
                message=f"Component '{comp.name}' uses non-canonical license string {raw_expr!r} (normalized to {norm_expr!r}).",
                comp=comp,
                license_expr=raw_expr,
                metadata={"normalized": norm_expr},
            )
        )

    # Parse SPDX expression
    try:
        ast = parse_spdx(norm_expr)
    except SpdxParseError as exc:
        findings.append(
            _make_finding(
                "LIC011",
                message=f"Component '{comp.name}' has invalid SPDX license expression {raw_expr!r}: {exc}",
                comp=comp,
                license_expr=raw_expr,
            )
        )
        return findings

    leaves = extract_license_nodes(ast)

    # Per-leaf metadata checks: deprecated IDs (LIC008), exceptions (LIC015)
    seen_deprecated: set[str] = set()
    for leaf in leaves:
        info = lookup_license(leaf.license_id)
        if info and info.deprecated and info.spdx_id not in seen_deprecated:
            seen_deprecated.add(info.spdx_id)
            findings.append(
                _make_finding(
                    "LIC008",
                    message=(
                        f"Component '{comp.name}' uses deprecated SPDX license ID '{info.spdx_id}'"
                        + (f"; use '{info.replacement}' instead." if info.replacement else ".")
                    ),
                    comp=comp,
                    license_expr=norm_expr,
                    metadata={"deprecated_id": info.spdx_id, "replacement": info.replacement},
                )
            )
        if leaf.exception:
            exc_canonical = SPDX_EXCEPTIONS_LOWER.get(leaf.exception.lower())
            if exc_canonical is None:
                findings.append(
                    _make_finding(
                        "LIC015",
                        message=f"Component '{comp.name}' references unrecognized SPDX exception '{leaf.exception}'.",
                        comp=comp,
                        license_expr=norm_expr,
                    )
                )
            elif policy.allow_exceptions is not None and exc_canonical not in policy.allow_exceptions:
                findings.append(
                    _make_finding(
                        "LIC015",
                        message=f"Component '{comp.name}' uses SPDX exception '{exc_canonical}' which is not in policy allow_exceptions.",
                        comp=comp,
                        license_expr=norm_expr,
                        severity_override="warning",
                    )
                )

    # Skip policy deny/warn on the root project component itself unless proprietary/incompatible
    if not comp.is_root:
        # Step 1: Check strict 'allow' satisfaction via boolean OR/AND semantics
        def _is_allowed(leaf: LicenseNode) -> tuple[bool, list[str]]:
            verdict, rid = _classify_leaf(leaf, policy)
            if verdict == "allow":
                return True, []
            return False, [f"{rid}:{leaf.full_id}:{verdict}"]

        allowed_ok, allow_reasons = evaluate_policy_expr(ast, _is_allowed)
        if not allowed_ok:
            # Step 2: Check if a 'warn'-level branch is available (meaning not outright denied)
            def _is_allowed_or_warn(leaf: LicenseNode) -> tuple[bool, list[str]]:
                verdict, rid = _classify_leaf(leaf, policy)
                if verdict in {"allow", "warn"}:
                    return True, []
                return False, [f"{rid}:{leaf.full_id}:{verdict}"]

            warn_ok, deny_reasons = evaluate_policy_expr(ast, _is_allowed_or_warn)
            if warn_ok:
                # Emit the relevant warning rule(s) from allow_reasons
                emitted: set[tuple[str, str]] = set()
                for reason in allow_reasons:
                    rid, lid, verdict = reason.split(":", 2)
                    if verdict != "warn" or (rid, lid) in emitted:
                        continue
                    emitted.add((rid, lid))
                    sev = "warning" if rid in {"LIC003", "LIC004", "LIC005"} else RULES[rid].severity
                    findings.append(
                        _make_finding(
                            rid,
                            message=f"Component '{comp.name}' ({comp.version or 'unversioned'}) uses '{lid}' which triggers a policy review warning under '{policy.name}'.",
                            comp=comp,
                            license_expr=norm_expr,
                            severity_override=sev,
                            metadata={"policy": policy.name, "license_id": lid},
                        )
                    )
            else:
                # Outright denied, unknown, or custom LicenseRef
                emitted_deny: set[tuple[str, str]] = set()
                for reason in deny_reasons:
                    rid, lid, verdict = reason.split(":", 2)
                    if (rid, lid) in emitted_deny:
                        continue
                    emitted_deny.add((rid, lid))
                    if verdict == "unknown":
                        findings.append(
                            _make_finding(
                                "LIC010",
                                message=f"Component '{comp.name}' ({comp.version or 'unversioned'}) uses unrecognized license identifier '{lid}'.",
                                comp=comp,
                                license_expr=norm_expr,
                            )
                        )
                    elif verdict == "custom":
                        findings.append(
                            _make_finding(
                                "LIC012",
                                message=f"Component '{comp.name}' ({comp.version or 'unversioned'}) uses custom '{lid}' with no policy-approved alternative.",
                                comp=comp,
                                license_expr=norm_expr,
                            )
                        )
                    else:
                        findings.append(
                            _make_finding(
                                rid,
                                message=f"Component '{comp.name}' ({comp.version or 'unversioned'}) uses '{lid}' which is denied by policy '{policy.name}'.",
                                comp=comp,
                                license_expr=norm_expr,
                                metadata={"policy": policy.name, "license_id": lid},
                            )
                        )

    # LIC007: Internal conjunctive incompatibility (e.g. GPL-2.0-only AND Apache-2.0)
    dnf_sets = collect_conjunctive_sets(ast)
    if dnf_sets:
        # An expression has an unavoidable internal conflict only if EVERY DNF branch has a conflict
        branch_conflicts: list[str | None] = []
        for branch in dnf_sets:
            conflict_msg: str | None = None
            for i in range(len(branch)):
                for j in range(i + 1, len(branch)):
                    msg = check_pair_incompatibility(branch[i].license_id, branch[j].license_id)
                    if msg:
                        conflict_msg = f"{branch[i].license_id} + {branch[j].license_id}: {msg}"
                        break
                if conflict_msg:
                    break
            branch_conflicts.append(conflict_msg)
        if all(c is not None for c in branch_conflicts):
            findings.append(
                _make_finding(
                    "LIC007",
                    message=f"Component '{comp.name}' has incompatible conjunctive license terms ({branch_conflicts[0]}).",
                    comp=comp,
                    license_expr=norm_expr,
                )
            )

    # LIC007: Cross-license incompatibility against outbound project license
    if project_license_node is not None and not comp.is_root:
        proj_branches = collect_conjunctive_sets(project_license_node)
        compatible_exists = False
        first_conflict = ""
        for p_branch in proj_branches:
            for c_branch in dnf_sets:
                conflict: str | None = None
                for pl in p_branch:
                    for cl in c_branch:
                        msg = check_pair_incompatibility(pl.license_id, cl.license_id)
                        if msg:
                            conflict = f"project '{pl.license_id}' vs dependency '{cl.license_id}': {msg}"
                            break
                    if conflict:
                        break
                if conflict is None:
                    compatible_exists = True
                    break
                elif not first_conflict:
                    first_conflict = conflict
            if compatible_exists:
                break
        if not compatible_exists and first_conflict:
            findings.append(
                _make_finding(
                    "LIC007",
                    message=f"Component '{comp.name}' ({norm_expr}) is incompatible with project license ({first_conflict}).",
                    comp=comp,
                    license_expr=norm_expr,
                )
            )

    return findings
