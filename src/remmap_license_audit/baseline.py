"""Baselines and git diff filtering (--baseline, --write-baseline, --changed-since)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from . import __version__
from .model import Finding


def finding_fingerprint(f: Finding) -> str:
    """Stable finding fingerprint independent of line shifts."""
    norm_target = f.target.replace("\\", "/")
    raw = f"{f.rule_id}|{norm_target}|{f.component}|{f.version}|{f.license_expr}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def write_baseline(path: Path, findings: list[Finding]) -> None:
    entries = []
    seen: set[str] = set()
    for f in findings:
        fp = finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "target": f.target.replace("\\", "/"),
                "component": f.component,
                "version": f.version,
                "license_expr": f.license_expr,
                "message": f.message,
            }
        )
    payload = {
        "tool": "remmap-license-audit",
        "version": __version__,
        "count": len(entries),
        "entries": entries,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"Invalid baseline format in {path}")
    return {str(e["fingerprint"]) for e in data["entries"] if isinstance(e, dict) and "fingerprint" in e}


def filter_baseline(findings: list[Finding], baseline_fps: set[str]) -> tuple[list[Finding], int]:
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if finding_fingerprint(f) in baseline_fps:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def git_changed_files(git_ref: str, repo_dir: Path) -> set[Path]:
    """Return resolved paths of files changed since git_ref plus working-tree changes."""
    root_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    if root_proc.returncode != 0:
        raise ValueError(f"Not a git repository: {repo_dir}")
    git_root = Path(root_proc.stdout.strip()).resolve()

    changed: set[Path] = set()
    cmds = [
        ["git", "-C", str(git_root), "diff", "--name-only", f"{git_ref}...HEAD"],
        ["git", "-C", str(git_root), "diff", "--name-only"],
        ["git", "-C", str(git_root), "diff", "--name-only", "--cached"],
        ["git", "-C", str(git_root), "ls-files", "--others", "--exclude-standard"],
    ]
    for cmd in cmds:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                rel = line.strip()
                if rel:
                    changed.add((git_root / rel).resolve())
    return changed


def filter_changed_since(findings: list[Finding], changed_paths: set[Path]) -> list[Finding]:
    """Keep only findings whose target path is in changed_paths."""
    kept: list[Finding] = []
    for f in findings:
        try:
            resolved = Path(f.target).resolve()
        except OSError:
            continue
        if resolved in changed_paths:
            kept.append(f)
    return kept
