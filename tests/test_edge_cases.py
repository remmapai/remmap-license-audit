"""Additional edge-case unit tests for remmap-license-audit."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from remmap_license_audit.cli import main as cli_main
from remmap_license_audit.engine import audit_text
from remmap_license_audit.extractors import extract_text
from remmap_license_audit.mcp_server import handle_request
from remmap_license_audit.model import Component
from remmap_license_audit.notice import generate_notice
from remmap_license_audit.policy import evaluate_component, load_policy
from remmap_license_audit.spdx_expr import format_expr, parse_spdx


class TestEdgeCases(unittest.TestCase):
    def test_deep_nested_spdx_expression_roundtrip(self) -> None:
        expr = "((MIT OR Apache-2.0) AND (BSD-2-Clause OR ISC)) OR Zlib"
        ast = parse_spdx(expr)
        self.assertEqual(format_expr(ast), "(MIT OR Apache-2.0) AND (BSD-2-Clause OR ISC) OR Zlib")

    def test_custom_policy_allows_specific_license_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol_path = Path(tmp) / "pol.json"
            pol_path.write_text(json.dumps({"base": "commercial-safe", "allow": ["LicenseRef-Approved-Corp"]}), encoding="utf-8")
            pol = load_policy(str(pol_path))
            comp = Component(name="internal-sdk", version="1.0", license_expr="LicenseRef-Approved-Corp")
            self.assertEqual(evaluate_component(comp, pol), [])

    def test_cyclonedx_multiple_licenses_joined_with_and(self) -> None:
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "name": "multi-lic",
                    "version": "1.0.0",
                    "licenses": [{"license": {"id": "MIT"}}, {"license": {"id": "Apache-2.0"}}],
                }
            ],
        }
        _, comps, _ = extract_text(json.dumps(bom), "bom.cdx.json")
        self.assertEqual(comps[0].effective_license(), "MIT AND Apache-2.0")

    def test_package_lock_v1_dependencies_format(self) -> None:
        lock = {
            "name": "legacy-app",
            "lockfileVersion": 1,
            "dependencies": {
                "chalk": {"version": "4.1.2", "license": "MIT"},
                "jest": {"version": "29.0.0", "license": "MIT", "dev": True},
            },
        }
        fmt, comps, _ = extract_text(json.dumps(lock), "package-lock.json")
        self.assertEqual(fmt, "package-lock")
        self.assertEqual(len(comps), 2)
        self.assertTrue(any(c.name == "jest" and c.is_dev for c in comps))

    def test_pyproject_poetry_license(self) -> None:
        toml_txt = """[tool.poetry]
name = "poetry-pkg"
version = "0.3.0"
license = "MPL-2.0"
"""
        fmt, comps, proj = extract_text(toml_txt, "pyproject.toml")
        self.assertEqual(fmt, "pyproject")
        self.assertEqual(proj, "MPL-2.0")
        self.assertEqual(comps[0].name, "poetry-pkg")

    def test_notice_unknown_group_sorted_last_and_deduplicated(self) -> None:
        c1 = Component(name="a-pkg", version="1.0", ecosystem="npm", license_expr="NOASSERTION")
        c2 = Component(name="a-pkg", version="1.0", ecosystem="npm", license_expr="NOASSERTION")
        c3 = Component(name="z-pkg", version="1.0", ecosystem="npm", license_expr="MIT")
        notice = generate_notice([c1, c2, c3])
        self.assertIn("Total third-party components: 2", notice)
        self.assertLess(notice.index("License: MIT"), notice.index("License: UNKNOWN"))

    def test_copyleft_review_warns_on_gpl_instead_of_error(self) -> None:
        comp = Component(name="gpl-lib", version="1.0", license_expr="GPL-3.0-only")
        findings = evaluate_component(comp, load_policy("copyleft-review"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "LIC003")
        self.assertEqual(findings[0].severity, "warning")

    def test_oss_compatible_allows_gpl3_with_gpl3_project(self) -> None:
        comp = Component(name="gpl-lib", version="1.0", license_expr="GPL-3.0-only")
        findings = evaluate_component(comp, load_policy("oss-compatible"), project_license_node=parse_spdx("GPL-3.0-only"))
        self.assertEqual(findings, [])

    def test_bsd4_clause_and_gpl3_incompatibility(self) -> None:
        comp = Component(name="old-bsd", version="1.0", license_expr="BSD-4-Clause")
        findings = evaluate_component(comp, load_policy("oss-compatible"), project_license_node=parse_spdx("GPL-3.0-only"))
        self.assertIn("LIC007", [f.rule_id for f in findings])

    def test_openssl_and_gpl2_incompatibility(self) -> None:
        comp = Component(name="ssl-mix", version="1.0", license_expr="OpenSSL AND GPL-2.0-only")
        findings = evaluate_component(comp, load_policy("oss-compatible"))
        self.assertIn("LIC007", [f.rule_id for f in findings])

    def test_deprecated_agpl_triggers_both_lic008_and_lic002(self) -> None:
        comp = Component(name="old-agpl", version="1.0", license_expr="AGPL-3.0")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        rids = {f.rule_id for f in findings}
        self.assertEqual(rids, {"LIC008", "LIC002"})

    def test_mcp_generate_notice_audit_licenses_policies_and_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            bom = td / "sample.spdx.json"
            bom.write_text(
                json.dumps(
                    {
                        "spdxVersion": "SPDX-2.3",
                        "SPDXID": "SPDXRef-DOCUMENT",
                        "packages": [{"SPDXID": "SPDXRef-1", "name": "zlib", "versionInfo": "1.3", "licenseConcluded": "Zlib"}],
                    }
                ),
                encoding="utf-8",
            )
            r_audit = handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "audit_licenses", "arguments": {"path": str(bom)}}})
            self.assertEqual(json.loads(r_audit["result"]["content"][0]["text"])["findings"], [])

            r_notice = handle_request({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "generate_notice", "arguments": {"path": str(bom)}}})
            self.assertIn("zlib 1.3", json.loads(r_notice["result"]["content"][0]["text"])["notice"])

            r_pol = handle_request({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "list_policies", "arguments": {}}})
            self.assertEqual(len(json.loads(r_pol["result"]["content"][0]["text"])["policies"]), 4)

            r_bad = handle_request({"jsonrpc": "2.0", "id": 13, "method": "unknown/method"})
            self.assertEqual(r_bad["error"]["code"], -32601)

    def test_cli_notice_subcommand(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            bom = td / "bom.spdx.json"
            bom.write_text(
                json.dumps(
                    {
                        "spdxVersion": "SPDX-2.3",
                        "SPDXID": "SPDXRef-DOCUMENT",
                        "packages": [{"SPDXID": "SPDXRef-1", "name": "httpx", "versionInfo": "0.27.0", "licenseConcluded": "BSD-3-Clause"}],
                    }
                ),
                encoding="utf-8",
            )
            out = td / "NOTICE.txt"
            rc = cli_main(["notice", str(bom), "--output", str(out), "--project-name", "MyApp"])
            self.assertEqual(rc, 0)
            txt = out.read_text(encoding="utf-8")
            self.assertIn("MyApp", txt)
            self.assertIn("httpx 0.27.0", txt)

    def test_audit_text_with_project_license_override(self) -> None:
        doc = json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "SPDXID": "SPDXRef-DOCUMENT",
                "packages": [{"SPDXID": "SPDXRef-1", "name": "dep", "versionInfo": "1.0", "licenseConcluded": "Apache-2.0"}],
            }
        )
        res = audit_text(doc, source="bom.spdx.json", policy="oss-compatible", project_license="GPL-2.0-only")
        self.assertIn("LIC007", [f.rule_id for f in res.findings])


if __name__ == "__main__":
    unittest.main()
