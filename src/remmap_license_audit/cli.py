"""Command-line interface for remmap-license-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .baseline import (
    filter_baseline,
    filter_changed_since,
    git_changed_files,
    load_baseline,
    write_baseline,
)
from .engine import audit_path
from .mcp_server import run_stdio_server
from .notice import generate_notice
from .policy import get_builtin_policies, load_policy
from .report import format_report
from .waivers import (
    apply_waivers,
    diff_findings,
    format_diff_text,
    load_base_report,
    load_waivers_file,
    new_findings_from_diff,
    parse_waivers,
)
from .rules import RULES
from .spdx_data import lookup_license
from .spdx_expr import SpdxParseError, extract_license_nodes, normalize_license_string, parse_spdx

_SEV_RANK = {"info": 1, "warning": 2, "error": 3}


def _should_fail(findings_severities: list[str], fail_on: str) -> bool:
    if fail_on in {"none", "never"}:
        return False
    threshold = _SEV_RANK.get(fail_on, 3)
    return any(_SEV_RANK.get(sev, 0) >= threshold for sev in findings_severities)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-license-audit",
        description="Zero-dependency offline OSS license compliance, SPDX policy engine, and NOTICE generator.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-license-audit {__version__}")
    parser.add_argument("--mcp", action="store_true", help="Run the offline MCP stdio server")

    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit an SBOM, lockfile, manifest, or project directory")
    p_audit.add_argument("path", help="File or directory to audit")
    p_audit.add_argument("--policy", default="commercial-safe", help="Policy preset name or path to custom JSON policy file")
    p_audit.add_argument("--input-format", default="auto", help="Force input format instead of auto-detection")
    p_audit.add_argument("--format", dest="output_format", choices=["text", "json", "markdown", "csv", "sarif"], default="text")
    p_audit.add_argument("--output", help="Write report output to a file path instead of stdout")
    p_audit.add_argument("--write-notice", help="Write deterministic third-party NOTICE attribution file")
    p_audit.add_argument("--baseline", help="Suppress findings present in an existing baseline JSON file")
    p_audit.add_argument("--write-baseline", help="Write current findings to a baseline JSON file")
    p_audit.add_argument("--changed-since", help="Only report findings in files modified since the given git ref")
    p_audit.add_argument("--fail-on", choices=["error", "warning", "info", "none", "never"], default="error")
    p_audit.add_argument("--project-license", default="", help="Override outbound project SPDX license for compatibility checks")
    p_audit.add_argument("--ignore-dev", action="store_true", help="Ignore development/optional dependencies")
    p_audit.add_argument("--waivers", help="JSON file of policy waivers with 'expires' dates (YYYY-MM-DD)")
    p_audit.add_argument("--diff", dest="diff_base", help="Compare findings against a previous JSON report (PR gate: exit status uses only new findings)")

    p_notice = sub.add_parser("notice", help="Generate deterministic third-party NOTICE attribution text")
    p_notice.add_argument("path", help="File or directory to extract third-party components from")
    p_notice.add_argument("--output", help="Write NOTICE output to file path instead of stdout")
    p_notice.add_argument("--project-name", default="", help="Project name for the NOTICE header")
    p_notice.add_argument("--ignore-dev", action="store_true", help="Exclude dev dependencies from NOTICE")

    p_parse = sub.add_parser("parse-expr", help="Parse and inspect an SPDX license expression")
    p_parse.add_argument("expression", help="SPDX license expression string")

    sub.add_parser("list-rules", help="List all compliance rules (LIC001-LIC019)")
    sub.add_parser("list-policies", help="List built-in compliance policy presets")
    sub.add_parser("mcp", help="Run the offline MCP stdio server")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.mcp or args.command == "mcp":
        run_stdio_server()
        return 0

    if args.command == "list-rules":
        for rule in RULES.values():
            print(f"{rule.id}  {rule.severity.upper():7s}  {rule.category:16s}  {rule.title}")
        return 0

    if args.command == "list-policies":
        for name, pol in get_builtin_policies().items():
            print(f"{name:18s}  {pol.description}")
        return 0

    if args.command == "parse-expr":
        norm, was_aliased = normalize_license_string(args.expression)
        try:
            ast = parse_spdx(norm)
        except SpdxParseError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        leaves = []
        for leaf in extract_license_nodes(ast):
            info = lookup_license(leaf.license_id)
            leaves.append(
                {
                    "id": leaf.full_id,
                    "known": info is not None,
                    "category": info.effective_category if info else ("custom" if leaf.is_license_ref else "unknown"),
                    "deprecated": bool(info and info.deprecated),
                    "replacement": info.replacement if info else "",
                }
            )
        print(json.dumps({"input": args.expression, "normalized": norm, "aliased": was_aliased, "ast": ast.to_dict(), "licenses": leaves}, indent=2))
        return 0

    if args.command == "notice":
        target = Path(args.path)
        if not target.exists():
            print(f"error: path not found: {target}", file=sys.stderr)
            return 2
        result = audit_path(target, ignore_dev=args.ignore_dev)
        notice_txt = generate_notice(result.components, project_name=args.project_name, ignore_dev=args.ignore_dev)
        if args.output:
            Path(args.output).write_text(notice_txt, encoding="utf-8")
        else:
            sys.stdout.write(notice_txt)
        return 0

    if args.command == "audit":
        target = Path(args.path)
        if not target.exists():
            print(f"error: path not found: {target}", file=sys.stderr)
            return 2
        try:
            pol = load_policy(args.policy)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        result = audit_path(
            target,
            input_format=args.input_format,
            policy=pol,
            project_license=args.project_license,
            ignore_dev=args.ignore_dev,
        )

        if args.changed_since:
            try:
                repo_dir = target if target.is_dir() else target.parent
                changed = git_changed_files(args.changed_since, repo_dir)
                result.findings = filter_changed_since(result.findings, changed)
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

        if args.write_baseline:
            write_baseline(Path(args.write_baseline), result.findings)

        if args.baseline:
            try:
                fps = load_baseline(Path(args.baseline))
            except (OSError, ValueError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            result.findings, result.baseline_suppressed = filter_baseline(result.findings, fps)

        waivers = parse_waivers({"waivers": list(pol.waivers)}, pol.source_path or "<policy>")
        if args.waivers:
            try:
                waivers.extend(load_waivers_file(Path(args.waivers)))
            except (OSError, ValueError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
        if waivers:
            result.findings, result.waivers_applied, waiver_notes = apply_waivers(result.findings, waivers)
            result.findings = sorted(
                result.findings + waiver_notes,
                key=lambda f: ({"error": 0, "warning": 1, "info": 2}.get(f.severity, 9), f.target, f.rule_id, f.component.lower()),
            )

        gate_findings = list(result.findings)
        if args.diff_base:
            try:
                base = load_base_report(Path(args.diff_base))
            except (OSError, ValueError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            result.diff = diff_findings(result.findings, base)
            gate_findings = new_findings_from_diff(result.findings, result.diff)

        if args.write_notice:
            notice_txt = generate_notice(result.components, ignore_dev=args.ignore_dev or pol.ignore_dev_dependencies)
            Path(args.write_notice).write_text(notice_txt, encoding="utf-8")

        report_txt = format_report(result, args.output_format)
        if result.diff is not None and args.output_format != "json":
            report_txt += format_diff_text(result.diff)
        if args.output:
            Path(args.output).write_text(report_txt, encoding="utf-8")
        else:
            sys.stdout.write(report_txt)

        if _should_fail([f.severity for f in gate_findings], args.fail_on):
            return 1
        return 0

    parser.print_help()
    return 0
