"""Unit tests for SPDX expression parser and bundled SPDX metadata."""

from __future__ import annotations

import unittest

from remmap_license_audit.spdx_data import SPDX_EXCEPTIONS, SPDX_LICENSES, check_pair_incompatibility, lookup_license
from remmap_license_audit.spdx_expr import (
    AndNode,
    LicenseNode,
    OrNode,
    SpdxParseError,
    collect_conjunctive_sets,
    evaluate_policy_expr,
    extract_license_nodes,
    format_expr,
    normalize_license_string,
    parse_spdx,
)


class TestSpdxDataAndParser(unittest.TestCase):
    def test_bundled_license_table_size_and_categories(self) -> None:
        self.assertGreaterEqual(len(SPDX_LICENSES), 65)
        self.assertGreaterEqual(len(SPDX_EXCEPTIONS), 20)
        self.assertEqual(lookup_license("MIT").category, "permissive")
        self.assertEqual(lookup_license("AGPL-3.0-only").category, "network-copyleft")
        self.assertEqual(lookup_license("GPL-3.0-only").category, "strong-copyleft")
        self.assertEqual(lookup_license("MPL-2.0").category, "weak-copyleft")
        self.assertEqual(lookup_license("BUSL-1.1").category, "source-available")
        self.assertEqual(lookup_license("CC0-1.0").category, "public-domain")
        self.assertTrue(lookup_license("GPL-2.0").deprecated)
        self.assertEqual(lookup_license("GPL-2.0").effective_category, "strong-copyleft")

    def test_parse_simple_license(self) -> None:
        node = parse_spdx("MIT")
        self.assertIsInstance(node, LicenseNode)
        self.assertEqual(node.license_id, "MIT")
        self.assertFalse(node.plus)
        self.assertIsNone(node.exception)

    def test_parse_plus_and_with_exception(self) -> None:
        node = parse_spdx("Apache-2.0 WITH LLVM-exception")
        self.assertIsInstance(node, LicenseNode)
        self.assertEqual(node.license_id, "Apache-2.0")
        self.assertEqual(node.exception, "LLVM-exception")
        self.assertEqual(format_expr(node), "Apache-2.0 WITH LLVM-exception")

        node_plus = parse_spdx("GPL-2.0+ WITH Classpath-exception-2.0")
        self.assertIsInstance(node_plus, LicenseNode)
        self.assertTrue(node_plus.plus)
        self.assertEqual(node_plus.exception, "Classpath-exception-2.0")

    def test_parse_license_ref_and_document_ref(self) -> None:
        n1 = parse_spdx("LicenseRef-Acme-Proprietary")
        self.assertIsInstance(n1, LicenseNode)
        self.assertTrue(n1.is_license_ref)
        self.assertEqual(n1.license_id, "LicenseRef-Acme-Proprietary")

        n2 = parse_spdx("DocumentRef-spdx-tool-1.2:LicenseRef-Custom-1")
        self.assertIsInstance(n2, LicenseNode)
        self.assertEqual(n2.document_ref, "DocumentRef-spdx-tool-1.2")
        self.assertEqual(n2.license_id, "LicenseRef-Custom-1")

    def test_parse_compound_precedence_and_parentheses(self) -> None:
        # AND binds tighter than OR: A OR B AND C => A OR (B AND C)
        ast = parse_spdx("MIT OR Apache-2.0 AND BSD-3-Clause")
        self.assertIsInstance(ast, OrNode)
        self.assertIsInstance(ast.left, LicenseNode)
        self.assertIsInstance(ast.right, AndNode)

        # Explicit parens override precedence
        ast2 = parse_spdx("(MIT OR Apache-2.0) AND BSD-3-Clause")
        self.assertIsInstance(ast2, AndNode)
        self.assertIsInstance(ast2.left, OrNode)
        self.assertIsInstance(ast2.right, LicenseNode)
        self.assertEqual(format_expr(ast2), "(MIT OR Apache-2.0) AND BSD-3-Clause")

    def test_dnf_expansion(self) -> None:
        ast = parse_spdx("(MIT OR Apache-2.0) AND (BSD-2-Clause OR ISC)")
        sets = collect_conjunctive_sets(ast)
        self.assertEqual(len(sets), 4)
        ids = [{n.license_id for n in s} for s in sets]
        self.assertIn({"MIT", "BSD-2-Clause"}, ids)
        self.assertIn({"Apache-2.0", "ISC"}, ids)

    def test_extract_license_nodes(self) -> None:
        ast = parse_spdx("(MIT OR Apache-2.0 WITH LLVM-exception) AND Zlib")
        leaves = extract_license_nodes(ast)
        self.assertEqual([l.license_id for l in leaves], ["MIT", "Apache-2.0", "Zlib"])

    def test_boolean_policy_evaluation_or_and(self) -> None:
        allowed = {"MIT", "Apache-2.0"}
        check = lambda leaf: (leaf.license_id in allowed, [] if leaf.license_id in allowed else [leaf.license_id])

        ok1, _ = evaluate_policy_expr(parse_spdx("GPL-3.0-only OR MIT"), check)
        self.assertTrue(ok1)

        ok2, reasons2 = evaluate_policy_expr(parse_spdx("GPL-3.0-only AND MIT"), check)
        self.assertFalse(ok2)
        self.assertEqual(reasons2, ["GPL-3.0-only"])

        ok3, _ = evaluate_policy_expr(parse_spdx("(GPL-3.0-only OR MIT) AND (AGPL-3.0-only OR Apache-2.0)"), check)
        self.assertTrue(ok3)

    def test_invalid_syntax_errors(self) -> None:
        bad_exprs = [
            "",
            "   ",
            "()",
            "(MIT",
            "MIT)",
            "MIT AND",
            "OR MIT",
            "MIT and Apache-2.0",
            "MIT or Apache-2.0",
            "Apache-2.0 WITH",
            "(MIT OR Apache-2.0) WITH LLVM-exception",
            "LicenseRef-Custom+",
            "MIT @ Apache-2.0",
        ]
        for expr in bad_exprs:
            with self.subTest(expr=expr):
                with self.assertRaises(SpdxParseError):
                    parse_spdx(expr)

    def test_alias_normalization(self) -> None:
        self.assertEqual(normalize_license_string("MIT License"), ("MIT", True))
        self.assertEqual(normalize_license_string("Apache 2.0"), ("Apache-2.0", True))
        self.assertEqual(normalize_license_string("MIT / Apache-2.0"), ("MIT OR Apache-2.0", True))
        self.assertEqual(normalize_license_string("SEE LICENSE IN LICENSE.txt"), ("LicenseRef-See-License-File", True))
        self.assertEqual(normalize_license_string("Apache-2.0"), ("Apache-2.0", False))

    def test_incompatibility_matrix(self) -> None:
        self.assertIsNotNone(check_pair_incompatibility("GPL-2.0-only", "Apache-2.0"))
        self.assertIsNotNone(check_pair_incompatibility("GPL-2.0", "Apache-2.0"))  # deprecated maps to GPL-2.0-only
        self.assertIsNone(check_pair_incompatibility("GPL-3.0-only", "Apache-2.0"))
        self.assertIsNone(check_pair_incompatibility("MIT", "Apache-2.0"))
        self.assertIsNotNone(check_pair_incompatibility("CDDL-1.0", "GPL-3.0-only"))


if __name__ == "__main__":
    unittest.main()
