"""Unit tests for multi-source SBOM, lockfile, manifest, and LICENSE extractors."""

from __future__ import annotations

import json
import unittest

from remmap_license_audit.extractors import _parse_toml_fallback, extract_text, identify_license_text


class TestExtractors(unittest.TestCase):
    def test_spdx_json_extractor(self) -> None:
        sbom = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentDescribes": ["SPDXRef-App"],
            "packages": [
                {
                    "SPDXID": "SPDXRef-App",
                    "name": "my-app",
                    "versionInfo": "1.0.0",
                    "licenseConcluded": "MIT",
                    "licenseDeclared": "MIT",
                },
                {
                    "SPDXID": "SPDXRef-Dep",
                    "name": "requests",
                    "versionInfo": "2.32.3",
                    "licenseConcluded": "Apache-2.0",
                    "licenseDeclared": "Apache-2.0",
                    "copyrightText": "Copyright Kenneth Reitz",
                    "externalRefs": [
                        {"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.32.3"}
                    ],
                },
            ],
        }
        fmt, comps, proj = extract_text(json.dumps(sbom), "bom.spdx.json")
        self.assertEqual(fmt, "spdx-json")
        self.assertEqual(proj, "MIT")
        self.assertEqual(len(comps), 2)
        self.assertEqual(comps[1].ecosystem, "pypi")
        self.assertEqual(comps[1].copyright_text, "Copyright Kenneth Reitz")

    def test_spdx_tag_value_extractor(self) -> None:
        tv = """SPDXVersion: SPDX-2.2
DataLicense: CC0-1.0
PackageName: zlib-ng
PackageVersion: 2.1.6
PackageLicenseConcluded: Zlib
PackageLicenseDeclared: Zlib
PackageCopyrightText: <text>Copyright (c) zlib-ng contributors</text>
ExternalRef: PACKAGE-MANAGER purl pkg:generic/zlib-ng@2.1.6
"""
        fmt, comps, _ = extract_text(tv, "project.spdx")
        self.assertEqual(fmt, "spdx-tv")
        self.assertEqual(len(comps), 1)
        self.assertEqual(comps[0].name, "zlib-ng")
        self.assertEqual(comps[0].effective_license(), "Zlib")
        self.assertEqual(comps[0].purl, "pkg:generic/zlib-ng@2.1.6")

    def test_cyclonedx_json_extractor(self) -> None:
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "name": "api-server",
                    "version": "2.0.0",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                }
            },
            "components": [
                {
                    "name": "serde",
                    "version": "1.0.210",
                    "purl": "pkg:cargo/serde@1.0.210",
                    "licenses": [{"expression": "MIT OR Apache-2.0"}],
                },
                {
                    "name": "pytest",
                    "version": "8.3.0",
                    "scope": "optional",
                    "purl": "pkg:pypi/pytest@8.3.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                },
            ],
        }
        fmt, comps, proj = extract_text(json.dumps(bom), "bom.cdx.json")
        self.assertEqual(fmt, "cyclonedx-json")
        self.assertEqual(proj, "Apache-2.0")
        self.assertEqual(len(comps), 3)
        self.assertEqual(comps[1].ecosystem, "cargo")
        self.assertTrue(comps[2].is_dev)

    def test_cyclonedx_xml_extractor(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <metadata>
    <component type="application">
      <name>xml-app</name>
      <version>0.1.0</version>
      <licenses><license><id>MIT</id></license></licenses>
    </component>
  </metadata>
  <components>
    <component type="library">
      <name>openssl-wrapper</name>
      <version>1.1.0</version>
      <purl>pkg:cargo/openssl-wrapper@1.1.0</purl>
      <licenses><expression>Apache-2.0 WITH LLVM-exception</expression></licenses>
    </component>
  </components>
</bom>
"""
        fmt, comps, proj = extract_text(xml, "bom.cdx.xml")
        self.assertEqual(fmt, "cyclonedx-xml")
        self.assertEqual(proj, "MIT")
        self.assertEqual(len(comps), 2)
        self.assertEqual(comps[1].effective_license(), "Apache-2.0 WITH LLVM-exception")

    def test_package_lock_v3_extractor(self) -> None:
        lock = {
            "name": "frontend",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "frontend", "version": "1.0.0", "license": "MIT"},
                "node_modules/lodash": {"version": "4.17.21", "license": "MIT"},
                "node_modules/eslint": {"version": "9.0.0", "license": "MIT", "dev": True},
            },
        }
        fmt, comps, proj = extract_text(json.dumps(lock), "package-lock.json")
        self.assertEqual(fmt, "package-lock")
        self.assertEqual(proj, "MIT")
        self.assertEqual(len(comps), 3)
        dev_comps = [c for c in comps if c.is_dev]
        self.assertEqual(len(dev_comps), 1)
        self.assertEqual(dev_comps[0].name, "eslint")

    def test_package_json_extractor(self) -> None:
        pkg = {"name": "web-ui", "version": "0.5.0", "license": "ISC"}
        fmt, comps, proj = extract_text(json.dumps(pkg), "package.json")
        self.assertEqual(fmt, "package-json")
        self.assertEqual(proj, "ISC")
        self.assertEqual(comps[0].name, "web-ui")

    def test_pyproject_toml_and_fallback_parser(self) -> None:
        toml_txt = """[project]
name = "sample-py"
version = "0.2.0"
license = { text = "BSD-3-Clause" }
classifiers = [
  "License :: OSI Approved :: BSD License",
]
"""
        fmt, comps, proj = extract_text(toml_txt, "pyproject.toml")
        self.assertEqual(fmt, "pyproject")
        self.assertEqual(proj, "BSD-3-Clause")
        self.assertEqual(comps[0].name, "sample-py")

        # Verify Python 3.10 fallback TOML parser directly
        parsed = _parse_toml_fallback(toml_txt)
        self.assertEqual(parsed["project"]["name"], "sample-py")
        self.assertEqual(parsed["project"]["license"]["text"], "BSD-3-Clause")

    def test_pyproject_classifier_fallback(self) -> None:
        toml_txt = """[project]
name = "cls-py"
version = "1.0.0"
classifiers = ["License :: OSI Approved :: Apache Software License"]
"""
        _, _, proj = extract_text(toml_txt, "pyproject.toml")
        self.assertEqual(proj, "Apache-2.0")

    def test_requirements_txt_extractor(self) -> None:
        req = """# Comment line
requests==2.32.3  # license: Apache-2.0
pydantic>=2.0.0
-r other.txt
"""
        fmt, comps, _ = extract_text(req, "requirements.txt")
        self.assertEqual(fmt, "requirements")
        self.assertEqual(len(comps), 2)
        self.assertEqual(comps[0].effective_license(), "Apache-2.0")
        self.assertEqual(comps[1].effective_license(), "")

    def test_cargo_lock_extractor(self) -> None:
        cargo = """version = 3

[[package]]
name = "anyhow"
version = "1.0.89"
license = "MIT OR Apache-2.0"

[[package]]
name = "libc"
version = "0.2.159"
"""
        fmt, comps, _ = extract_text(cargo, "Cargo.lock")
        self.assertEqual(fmt, "cargo-lock")
        self.assertEqual(len(comps), 2)
        self.assertEqual(comps[0].effective_license(), "MIT OR Apache-2.0")
        self.assertEqual(comps[1].ecosystem, "cargo")

    def test_go_mod_extractor(self) -> None:
        gomod = """module example.com/app

go 1.22

require (
    github.com/pkg/errors v0.9.1 // license: BSD-2-Clause
    golang.org/x/sys v0.25.0 // indirect
)
require github.com/google/uuid v1.6.0 // license: BSD-3-Clause
"""
        fmt, comps, _ = extract_text(gomod, "go.mod")
        self.assertEqual(fmt, "go-mod")
        self.assertEqual(len(comps), 3)
        self.assertEqual(comps[0].effective_license(), "BSD-2-Clause")
        self.assertEqual(comps[2].effective_license(), "BSD-3-Clause")

    def test_identify_license_text_common_licenses(self) -> None:
        cases = [
            ("SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"),
            ("Permission is hereby granted, free of charge, to any person obtaining a copy of this software without restriction", "MIT"),
            ("Apache License\nVersion 2.0, January 2004", "Apache-2.0"),
            ("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007", "GPL-3.0-only"),
            ("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007", "AGPL-3.0-only"),
            ("Mozilla Public License Version 2.0", "MPL-2.0"),
            ("Redistribution and use in source and binary forms, with or without modification, are permitted provided that neither the name of the copyright holder", "BSD-3-Clause"),
            ("Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:", "BSD-2-Clause"),
            ("Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice", "ISC"),
            ("This is free and unencumbered software released into the public domain.", "Unlicense"),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(identify_license_text(text), expected)


if __name__ == "__main__":
    unittest.main()
