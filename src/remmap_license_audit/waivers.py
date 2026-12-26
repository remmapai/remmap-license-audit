"""Expiring policy waivers and PR diff mode (--diff)."""

from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .baseline import finding_fingerprint
from .model import Finding
from .rules import RULES


@dataclass(frozen=True)
class Waiver:
    component: str = ""
    rule_id: str = ""
    version: str = ""
    license_expr: str = ""
    path: str = ""
    expires: str = ""
    reason: str = ""
    source: str = ""

    def label(self) -> str:
        bits = []
        if self.component:
            bits.append(self.component + (f"@{self.version}" if self.version else ""))
        if self.path:
            bits.append(self.path)
        if self.rule_id:
            bits.append(self.rule_id)
        if self.license_expr:
            bits.append(self.license_expr)
        return " ".join(bits) or "<unscoped waiver>"


def _parse_date(value: str) -> _dt.date | None:
    try:
        return _dt.date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def parse_waivers(data: Any, source: str = "") -> list[Waiver]:
    if isinstance(data, dict):
        items = data.get("waivers")
    else:
        items = data
    if not isinstance(items, list):
        return []
    out: list[Waiver] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append(
            Waiver(
                component=str(item.get("component") or item.get("package") or "").strip(),
                rule_id=str(item.get("rule_id") or item.get("rule") or "").strip().upper(),
                version=str(item.get("version") or "").strip(),
                license_expr=str(item.get("license") or item.get("license_expr") or "").strip(),
                path=str(item.get("path") or item.get("file") or "").strip().replace("\\", "/"),
                expires=str(item.get("expires") or item.get("expires_on") or "").strip(),
                reason=str(item.get("reason") or item.get("justification") or "").strip(),
                source=source,
            )
        )
    return out


def load_waivers_file(path: Path) -> list[Waiver]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "waivers" not in data:
        raise ValueError(f"Waiver file {path} must contain a 'waivers' list.")
    if not isinstance(data, (dict, list)):
        raise ValueError(f"Waiver file {path} must be a JSON object or list.")
    return parse_waivers(data, str(path))


def _matches(w: Waiver, f: Finding) -> bool:
    if not (w.component or w.path or w.rule_id or w.license_expr):
        return False
    if w.rule_id and w.rule_id != f.rule_id:
        return False
    if w.component:
        wc = re.sub(r"[-_.]+", "-", w.component.lower())
        fc = re.sub(r"[-_.]+", "-", f.component.lower())
        target_name = Path(f.component.replace("\\", "/")).name.lower()
        if wc not in {fc, target_name} and not fc.endswith("/" + wc):
            return False
    if w.version and w.version != f.version:
        return False
    if w.license_expr and w.license_expr.lower() != f.license_expr.lower():
        return False
    if w.path and w.path not in f.target.replace("\\", "/"):
        return False
    return True


def apply_waivers(
    findings: list[Finding],
    waivers: list[Waiver],
    *,
    today: _dt.date | None = None,
) -> tuple[list[Finding], int, list[Finding]]:
    """Suppress findings covered by active waivers; report expired/invalid/unused waivers."""
    today = today or _dt.date.today()
    active: list[Waiver] = []
    notes: list[Finding] = []
    for w in waivers:
        target = w.source or "<policy>"
        if not w.expires:
            rule = RULES["LIC018"]
            notes.append(
                Finding(
                    rule_id=rule.id,
                    severity="warning",
                    title=rule.title,
                    message=f"Waiver for {w.label()} has no 'expires' date and was not applied; waivers must be time-bounded.",
                    target=target,
                    component=w.component,
                    remediation=rule.remediation,
                    metadata={"waiver": w.label(), "status": "missing-expiry"},
                )
            )
            continue
        exp = _parse_date(w.expires)
        if exp is None:
            rule = RULES["LIC018"]
            notes.append(
                Finding(
                    rule_id=rule.id,
                    severity="warning",
                    title=rule.title,
                    message=f"Waiver for {w.label()} has an invalid 'expires' value {w.expires!r} (expected YYYY-MM-DD) and was not applied.",
                    target=target,
                    component=w.component,
                    remediation=rule.remediation,
                    metadata={"waiver": w.label(), "status": "invalid-expiry"},
                )
            )
            continue
        if exp < today:
            rule = RULES["LIC018"]
            notes.append(
                Finding(
                    rule_id=rule.id,
                    severity=rule.severity,
                    title=rule.title,
                    message=f"Waiver for {w.label()} expired on {exp.isoformat()}; matching findings are no longer suppressed.",
                    target=target,
                    component=w.component,
                    remediation=rule.remediation,
                    metadata={"waiver": w.label(), "expires": exp.isoformat(), "status": "expired"},
                )
            )
            continue
        active.append(w)

    kept: list[Finding] = []
    suppressed = 0
    used: set[int] = set()
    for f in findings:
        hit = None
        for idx, w in enumerate(active):
            if _matches(w, f):
                hit = idx
                break
        if hit is None:
            kept.append(f)
        else:
            suppressed += 1
            used.add(hit)
    return kept, suppressed, notes


def load_base_report(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return [f for f in data["findings"] if isinstance(f, dict)]
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        return [f for f in data["entries"] if isinstance(f, dict)]
    raise ValueError(f"{path} is not a remmap-license-audit JSON report or baseline.")


def _dict_fingerprint(d: dict[str, Any]) -> str:
    if d.get("fingerprint"):
        return str(d["fingerprint"])
    f = Finding(
        rule_id=str(d.get("rule_id") or ""),
        severity=str(d.get("severity") or ""),
        title=str(d.get("title") or ""),
        message=str(d.get("message") or ""),
        target=str(d.get("target") or ""),
        component=str(d.get("component") or ""),
        version=str(d.get("version") or ""),
        license_expr=str(d.get("license_expr") or ""),
    )
    return finding_fingerprint(f)


def diff_findings(current: list[Finding], base: list[dict[str, Any]]) -> dict[str, Any]:
    base_map: dict[str, dict[str, Any]] = {}
    for d in base:
        base_map.setdefault(_dict_fingerprint(d), d)
    cur_map: dict[str, Finding] = {}
    for f in current:
        cur_map.setdefault(finding_fingerprint(f), f)
    new = [f.to_dict() | {"fingerprint": fp} for fp, f in cur_map.items() if fp not in base_map]
    resolved = [dict(d, fingerprint=fp) for fp, d in base_map.items() if fp not in cur_map]
    unchanged = sum(1 for fp in cur_map if fp in base_map)
    key = lambda d: (str(d.get("rule_id")), str(d.get("target")), str(d.get("component")))
    return {
        "new": sorted(new, key=key),
        "resolved": sorted(resolved, key=key),
        "unchanged": unchanged,
        "summary": {"new": len(new), "resolved": len(resolved), "unchanged": unchanged},
    }


def format_diff_text(diff: dict[str, Any]) -> str:
    s = diff["summary"]
    lines = [f"diff vs base report: new={s['new']}, resolved={s['resolved']}, unchanged={s['unchanged']}"]
    for d in diff["new"]:
        lines.append(f"  NEW       {d.get('severity', '').upper():7s} {d.get('rule_id')} {d.get('target')}: {d.get('message')}")
    for d in diff["resolved"]:
        lines.append(f"  RESOLVED  {str(d.get('severity', '')).upper():7s} {d.get('rule_id')} {d.get('target')}: {d.get('message', '')}")
    if not diff["new"]:
        lines.append("  No new findings introduced.")
    return "\n".join(lines) + "\n"


def new_findings_from_diff(current: list[Finding], diff: dict[str, Any]) -> list[Finding]:
    new_fps = {d["fingerprint"] for d in diff["new"]}
    return [f for f in current if finding_fingerprint(f) in new_fps]
