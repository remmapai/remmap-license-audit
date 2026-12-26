"""Offline stdio MCP server (JSON-RPC 2.0, newline-delimited) for remmap-license-audit."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .engine import audit_path, audit_text
from .notice import generate_notice
from .policy import get_builtin_policies, load_policy
from .rules import RULES
from .spdx_data import lookup_license
from .spdx_expr import SpdxParseError, extract_license_nodes, normalize_license_string, parse_spdx

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_licenses",
        "description": "Audit a local SBOM, lockfile, manifest, or project directory against an OSS license compliance policy offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to file or directory to audit"},
                "policy": {"type": "string", "default": "commercial-safe", "description": "Policy preset or JSON file path"},
                "project_license": {"type": "string", "default": "", "description": "Optional outbound project SPDX license"},
                "ignore_dev": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_sbom_text",
        "description": "Audit raw SPDX JSON/tag-value, CycloneDX JSON/XML, or lockfile text inline offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw SBOM or lockfile text"},
                "source": {"type": "string", "default": "<input>"},
                "format": {"type": "string", "default": "auto"},
                "policy": {"type": "string", "default": "commercial-safe"},
                "project_license": {"type": "string", "default": ""},
                "ignore_dev": {"type": "boolean", "default": False},
            },
            "required": ["content"],
        },
    },
    {
        "name": "parse_spdx_expression",
        "description": "Parse an SPDX license expression into an AST with license metadata categories and deprecation info.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "expression": {"type": "string", "description": "SPDX license expression"},
            },
            "required": ["expression"],
        },
    },
    {
        "name": "generate_notice",
        "description": "Generate deterministic third-party NOTICE attribution text for a local SBOM, lockfile, or project directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to file or directory"},
                "project_name": {"type": "string", "default": ""},
                "ignore_dev": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": "List all remmap-license-audit compliance rules (LIC001-LIC015).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_policies",
        "description": "List built-in license compliance policy presets.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "audit_licenses":
        p = Path(str(args.get("path", "")))
        if not p.exists():
            raise ValueError(f"path not found: {p}")
        pol = load_policy(str(args.get("policy") or "commercial-safe"))
        res = audit_path(
            p,
            policy=pol,
            project_license=str(args.get("project_license") or ""),
            ignore_dev=bool(args.get("ignore_dev", False)),
        )
        return {
            "policy": res.policy_name,
            "project_license": res.project_license,
            "components": len(res.components),
            "findings": [f.to_dict() for f in res.findings],
        }
    if name == "audit_sbom_text":
        pol = load_policy(str(args.get("policy") or "commercial-safe"))
        res = audit_text(
            str(args.get("content", "")),
            source=str(args.get("source") or "<input>"),
            input_format=str(args.get("format") or "auto"),
            policy=pol,
            project_license=str(args.get("project_license") or ""),
            ignore_dev=bool(args.get("ignore_dev", False)),
        )
        return {
            "policy": res.policy_name,
            "project_license": res.project_license,
            "components": len(res.components),
            "findings": [f.to_dict() for f in res.findings],
        }
    if name == "parse_spdx_expression":
        raw = str(args.get("expression", ""))
        norm, aliased = normalize_license_string(raw)
        try:
            ast = parse_spdx(norm)
        except SpdxParseError as exc:
            return {"valid": False, "error": str(exc), "input": raw}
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
        return {"valid": True, "input": raw, "normalized": norm, "aliased": aliased, "ast": ast.to_dict(), "licenses": leaves}
    if name == "generate_notice":
        p = Path(str(args.get("path", "")))
        if not p.exists():
            raise ValueError(f"path not found: {p}")
        ignore_dev = bool(args.get("ignore_dev", False))
        res = audit_path(p, ignore_dev=ignore_dev)
        txt = generate_notice(res.components, project_name=str(args.get("project_name") or ""), ignore_dev=ignore_dev)
        return {"notice": txt, "components": len(res.components)}
    if name == "list_rules":
        return {
            "rules": [
                {
                    "id": r.id,
                    "severity": r.severity,
                    "category": r.category,
                    "title": r.title,
                    "description": r.description,
                    "remediation": r.remediation,
                }
                for r in RULES.values()
            ]
        }
    if name == "list_policies":
        return {"policies": [p.to_dict() for p in get_builtin_policies().values()]}
    raise ValueError(f"unknown tool: {name}")


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP request and return the response dict (or None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-license-audit", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params") or {}
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        try:
            out = _call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_stdio_server() -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP server on stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def main() -> int:
    run_stdio_server()
    return 0
