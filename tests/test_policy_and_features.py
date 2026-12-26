"""Unit tests for policy engine, rules LIC001-LIC015, NOTICE, SARIF, baselines, CLI, and MCP."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from remmap_license_audit.baseline import filter_baseline, load_baseline, write_baseline
from remmap_license_audit.cli import main as cli_main
from remmap_license_audit.engine import audit_path, audit_text
from remmap_license_audit.mcp_server import handle_request
from remmap_license_audit.model import Component
from remmap_license_audit.notice import generate_notice
from remmap_license_audit.policy import evaluate_component, load_policy
from remmap_license_audit.report import format_report
from remmap_license_audit.rules import RULES
from remmap_license_audit.spdx_expr import parse_spdx


def _spdx_doc(packages: list[dict]) -> str:
    return json.dumps(
        {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": packages,
        }
    )


class TestPolicyEngineAndFeatures(unittest.TestCase):
    def test_rule_catalog_has_15_rules(self) -> None:
        self.assertEqual(len(RULES), 19)
        for idx in range(1, 16):
            self.assertIn(f"LIC{idx:03d}", RULES)

    def test_dual_license_or_passes_permissive_only(self) -> None:
        comp = Component(name="dual", version="1.0", license_expr="GPL-3.0-only OR MIT", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("permissive-only"))
        self.assertEqual(findings, [])

    def test_conjunctive_and_fails_permissive_only(self) -> None:
        comp = Component(name="conj", version="1.0", license_expr="GPL-3.0-only AND MIT", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("permissive-only"))
        self.assertEqual([f.rule_id for f in findings], ["LIC003"])

    def test_nested_dual_license_passes(self) -> None:
        comp = Component(
            name="nested",
            version="2.0",
            license_expr="(AGPL-3.0-only OR Apache-2.0) AND (GPL-2.0-only OR BSD-3-Clause)",
            source_file="bom.json",
        )
        findings = evaluate_component(comp, load_policy("permissive-only"))
        self.assertEqual(findings, [])

    def test_lic002_network_copyleft(self) -> None:
        comp = Component(name="agpl-pkg", version="1.0", license_expr="AGPL-3.0-only", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        self.assertIn("LIC002", [f.rule_id for f in findings])

    def test_lic003_strong_copyleft(self) -> None:
        comp = Component(name="gpl-pkg", version="1.0", license_expr="GPL-3.0-only", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        self.assertIn("LIC003", [f.rule_id for f in findings])

    def test_lic004_weak_copyleft_warning_in_copyleft_review(self) -> None:
        comp = Component(name="mpl-pkg", version="1.0", license_expr="MPL-2.0", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("copyleft-review"))
        self.assertEqual([f.rule_id for f in findings], ["LIC004"])
        self.assertEqual(findings[0].severity, "warning")

    def test_lic005_source_available_warning(self) -> None:
        comp = Component(name="busl-pkg", version="1.0", license_expr="BUSL-1.1", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        self.assertEqual([f.rule_id for f in findings], ["LIC005"])
        self.assertEqual(findings[0].severity, "warning")

    def test_lic006_proprietary_error(self) -> None:
        comp = Component(name="closed-pkg", version="1.0", license_expr="UNLICENSED", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("oss-compatible"))
        self.assertEqual([f.rule_id for f in findings], ["LIC006"])
        self.assertEqual(findings[0].severity, "error")

    def test_lic007_internal_incompatibility(self) -> None:
        comp = Component(name="bad-mix", version="1.0", license_expr="GPL-2.0-only AND Apache-2.0", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("oss-compatible"))
        self.assertIn("LIC007", [f.rule_id for f in findings])

    def test_lic007_no_false_positive_when_compatible_or_branch_exists(self) -> None:
        comp = Component(
            name="safe-mix",
            version="1.0",
            license_expr="(GPL-2.0-only OR MIT) AND Apache-2.0",
            source_file="bom.json",
        )
        findings = evaluate_component(comp, load_policy("oss-compatible"))
        self.assertNotIn("LIC007", [f.rule_id for f in findings])

    def test_lic007_project_outbound_incompatibility(self) -> None:
        comp = Component(name="apache-dep", version="1.0", license_expr="Apache-2.0", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("oss-compatible"), project_license_node=parse_spdx("GPL-2.0-only"))
        self.assertIn("LIC007", [f.rule_id for f in findings])

    def test_lic008_deprecated_spdx_id(self) -> None:
        comp = Component(name="old-gpl", version="1.0", license_expr="GPL-2.0", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("oss-compatible"))
        self.assertIn("LIC008", [f.rule_id for f in findings])

    def test_lic009_missing_or_noassertion(self) -> None:
        for lic in ("", "NOASSERTION", "NONE"):
            comp = Component(name="mystery", version="1.0", license_expr=lic, source_file="bom.json")
            findings = evaluate_component(comp, load_policy("commercial-safe"))
            self.assertEqual([f.rule_id for f in findings], ["LIC009"])

    def test_lic010_unknown_license(self) -> None:
        comp = Component(name="weird", version="1.0", license_expr="MadeUp-License-9.9", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        self.assertEqual([f.rule_id for f in findings], ["LIC010"])

    def test_lic011_invalid_spdx_syntax(self) -> None:
        comp = Component(name="broken", version="1.0", license_expr="(MIT AND", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        self.assertEqual([f.rule_id for f in findings], ["LIC011"])

    def test_lic012_custom_license_ref(self) -> None:
        comp = Component(name="custom", version="1.0", license_expr="LicenseRef-Internal", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        self.assertEqual([f.rule_id for f in findings], ["LIC012"])

    def test_lic013_missing_root_license_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            (td / "package.json").write_text(json.dumps({"name": "app", "version": "1.0.0", "license": "MIT"}), encoding="utf-8")
            res1 = audit_path(td)
            self.assertIn("LIC013", [f.rule_id for f in res1.findings])

            (td / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy without restriction.", encoding="utf-8")
            res2 = audit_path(td)
            self.assertNotIn("LIC013", [f.rule_id for f in res2.findings])

    def test_lic014_non_canonical_alias(self) -> None:
        comp = Component(name="alias-pkg", version="1.0", license_expr="MIT License", source_file="bom.json")
        findings = evaluate_component(comp, load_policy("commercial-safe"))
        self.assertEqual([f.rule_id for f in findings], ["LIC014"])

    def test_lic015_unknown_and_disallowed_exception(self) -> None:
        comp_unk = Component(name="exc1", version="1.0", license_expr="Apache-2.0 WITH Fake-Exception", source_file="bom.json")
        f1 = evaluate_component(comp_unk, load_policy("commercial-safe"))
        self.assertIn("LIC015", [f.rule_id for f in f1])

        with tempfile.TemporaryDirectory() as tmp:
            pol_path = Path(tmp) / "pol.json"
            pol_path.write_text(json.dumps({"base": "commercial-safe", "allow_exceptions": ["Classpath-exception-2.0"]}), encoding="utf-8")
            pol = load_policy(str(pol_path))
            comp_dis = Component(name="exc2", version="1.0", license_expr="Apache-2.0 WITH LLVM-exception", source_file="bom.json")
            f2 = evaluate_component(comp_dis, pol)
            self.assertIn("LIC015", [f.rule_id for f in f2])

    def test_custom_policy_json_overrides_and_ignore_dev(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol_path = Path(tmp) / "custom.json"
            pol_path.write_text(
                json.dumps(
                    {
                        "name": "corp",
                        "base": "permissive-only",
                        "allow": ["MPL-2.0"],
                        "deny": ["ISC"],
                        "ignore_dev_dependencies": True,
                    }
                ),
                encoding="utf-8",
            )
            pol = load_policy(str(pol_path))
            self.assertEqual(evaluate_component(Component(name="a", license_expr="MPL-2.0"), pol), [])
            f_isc = evaluate_component(Component(name="b", license_expr="ISC"), pol)
            self.assertEqual([f.rule_id for f in f_isc], ["LIC001"])
            f_dev = evaluate_component(Component(name="c", license_expr="AGPL-3.0-only", is_dev=True), pol)
            self.assertEqual(f_dev, [])

    def test_deterministic_notice_generation(self) -> None:
        c1 = Component(name="zeta", version="1.0.0", ecosystem="npm", license_expr="MIT", copyright_text="Copyright Zeta")
        c2 = Component(name="alpha", version="2.0.0", ecosystem="pypi", license_expr="Apache-2.0", purl="pkg:pypi/alpha@2.0.0")
        c3 = Component(name="beta", version="0.1.0", ecosystem="npm", license_expr="MIT", is_dev=True)
        n1 = generate_notice([c1, c2, c3], project_name="Demo")
        n2 = generate_notice([c3, c2, c1], project_name="Demo")
        self.assertEqual(n1, n2)
        self.assertIn("License: Apache-2.0", n1)
        self.assertIn("License: MIT", n1)
        self.assertLess(n1.index("Apache-2.0"), n1.index("License: MIT"))
        self.assertIn("Copyright: Copyright Zeta", n1)

        n_no_dev = generate_notice([c1, c2, c3], ignore_dev=True)
        self.assertNotIn("beta", n_no_dev)

    def test_all_report_formats_including_sarif(self) -> None:
        doc = _spdx_doc([
            {"SPDXID": "SPDXRef-1", "name": "bad-agpl", "versionInfo": "1.0", "licenseConcluded": "AGPL-3.0-only"},
            {"SPDXID": "SPDXRef-2", "name": "ok-mit", "versionInfo": "2.0", "licenseConcluded": "MIT"},
        ])
        res = audit_text(doc, source="test.spdx.json", policy="commercial-safe")
        for fmt in ("text", "json", "markdown", "csv", "sarif"):
            with self.subTest(fmt=fmt):
                out = format_report(res, fmt)
                self.assertTrue(out.strip())
        sarif = json.loads(format_report(res, "sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "remmap-license-audit")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "LIC002")
        self.assertIn("fixes", sarif["runs"][0]["results"][0])

    def test_baseline_write_load_and_suppress(self) -> None:
        doc = _spdx_doc([{"SPDXID": "SPDXRef-1", "name": "gpl", "versionInfo": "1.0", "licenseConcluded": "GPL-3.0-only"}])
        res = audit_text(doc, source="bom.spdx.json")
        self.assertEqual(len(res.findings), 1)
        with tempfile.TemporaryDirectory() as tmp:
            bp = Path(tmp) / "baseline.json"
            write_baseline(bp, res.findings)
            fps = load_baseline(bp)
            kept, suppressed = filter_baseline(res.findings, fps)
            self.assertEqual(kept, [])
            self.assertEqual(suppressed, 1)

    def test_changed_since_git_diff_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
            (repo / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy without restriction.", encoding="utf-8")
            (repo / "old.spdx.json").write_text(
                _spdx_doc([{"SPDXID": "SPDXRef-1", "name": "old-gpl", "versionInfo": "1.0", "licenseConcluded": "GPL-3.0-only"}]),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            # Add a new file with AGPL after initial commit
            (repo / "new.spdx.json").write_text(
                _spdx_doc([{"SPDXID": "SPDXRef-2", "name": "new-agpl", "versionInfo": "1.0", "licenseConcluded": "AGPL-3.0-only"}]),
                encoding="utf-8",
            )
            out_json = repo / "report.json"
            rc = cli_main(["audit", str(repo), "--changed-since", "HEAD", "--format", "json", "--output", str(out_json), "--fail-on", "none"])
            self.assertEqual(rc, 0)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["findings"]), 1)
            self.assertEqual(payload["findings"][0]["component"], "new-agpl")

    def test_cli_exit_codes_and_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            bom = td / "bom.spdx.json"
            bom.write_text(_spdx_doc([{"SPDXID": "SPDXRef-1", "name": "agpl", "versionInfo": "1.0", "licenseConcluded": "AGPL-3.0-only"}]), encoding="utf-8")
            notice_out = td / "NOTICE"
            self.assertEqual(cli_main(["audit", str(bom), "--fail-on", "error", "--write-notice", str(notice_out)]), 1)
            self.assertTrue(notice_out.is_file())
            self.assertEqual(cli_main(["audit", str(bom), "--fail-on", "none"]), 0)
            self.assertEqual(cli_main(["parse-expr", "(MIT OR Apache-2.0) AND Zlib"]), 0)
            self.assertEqual(cli_main(["parse-expr", "(MIT AND"]), 2)
            self.assertEqual(cli_main(["list-rules"]), 0)
            self.assertEqual(cli_main(["list-policies"]), 0)

    def test_mcp_server_protocol_and_tools(self) -> None:
        init_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "remmap-license-audit")

        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        list_resp = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {"audit_licenses", "audit_sbom_text", "parse_spdx_expression", "generate_notice", "list_rules", "list_policies"},
        )

        parse_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "parse_spdx_expression", "arguments": {"expression": "Apache-2.0 WITH LLVM-exception"}},
            }
        )
        parsed = json.loads(parse_resp["result"]["content"][0]["text"])
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["licenses"][0]["id"], "Apache-2.0 WITH LLVM-exception")

        sbom_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "audit_sbom_text",
                    "arguments": {
                        "content": _spdx_doc([{"SPDXID": "SPDXRef-1", "name": "gpl", "versionInfo": "1.0", "licenseConcluded": "GPL-3.0-only"}]),
                        "policy": "commercial-safe",
                    },
                },
            }
        )
        sbom_data = json.loads(sbom_resp["result"]["content"][0]["text"])
        self.assertEqual(len(sbom_data["findings"]), 1)
        self.assertEqual(sbom_data["findings"][0]["rule_id"], "LIC003")

        rules_resp = handle_request({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list_rules", "arguments": {}}})
        self.assertEqual(len(json.loads(rules_resp["result"]["content"][0]["text"])["rules"]), 19)


if __name__ == "__main__":
    unittest.main()
