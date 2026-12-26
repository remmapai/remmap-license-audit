"""Rule catalog for remmap-license-audit (LIC001-LIC019)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # error, warning, info
    category: str
    description: str
    remediation: str


_RULE_LIST: tuple[Rule, ...] = (
    Rule(
        id="LIC001",
        title="License denied by policy",
        severity="error",
        category="policy",
        description="Component license expression does not satisfy the active compliance policy.",
        remediation="Replace the dependency with a policy-compliant alternative, select an allowed dual-license branch, or add a reviewed policy exception.",
    ),
    Rule(
        id="LIC002",
        title="Network copyleft (AGPL/SSPL) license detected",
        severity="error",
        category="copyleft",
        description="Component is licensed under a network-copyleft license (such as AGPL-3.0 or SSPL-1.0) without a permissible OR alternative.",
        remediation="Replace with a permissive or policy-approved component, obtain a commercial license, or ensure full network source disclosure compliance.",
    ),
    Rule(
        id="LIC003",
        title="Strong copyleft (GPL) license disallowed by policy",
        severity="error",
        category="copyleft",
        description="Component uses a strong-copyleft license (such as GPL-2.0/GPL-3.0) with no compliant OR branch under the active policy.",
        remediation="Substitute a permissive/weak-copyleft dependency or review whether your distribution model permits strong copyleft obligations.",
    ),
    Rule(
        id="LIC004",
        title="Weak copyleft license requires compliance review",
        severity="warning",
        category="copyleft",
        description="Component uses a weak-copyleft license (such as LGPL, MPL-2.0, or EPL-2.0) that requires dynamic linking or file-level source notice review.",
        remediation="Verify linking boundaries, include required attribution/source notices in NOTICE, or switch to a permissive dependency.",
    ),
    Rule(
        id="LIC005",
        title="Source-available or non-OSI license detected",
        severity="warning",
        category="source-available",
        description="Component uses a source-available or non-OSI license (such as BUSL-1.1, Elastic-2.0, PolyForm, or FSL) with production or commercial restrictions.",
        remediation="Review the license's commercial/production use restrictions with legal counsel before shipping.",
    ),
    Rule(
        id="LIC006",
        title="Proprietary or UNLICENSED dependency",
        severity="error",
        category="proprietary",
        description="Component declares a proprietary, commercial, or UNLICENSED license.",
        remediation="Verify commercial license entitlement or remove the unlicensed dependency.",
    ),
    Rule(
        id="LIC007",
        title="Incompatible license combination detected",
        severity="error",
        category="compatibility",
        description="Two licenses combined in a conjunctive expression or between a dependency and the project outbound license are legally incompatible (e.g., GPL-2.0-only with Apache-2.0).",
        remediation="Resolve the conflict by replacing one of the incompatible components, upgrading to a compatible license version (e.g., GPL-3.0-or-later), or selecting a compatible dual-license branch.",
    ),
    Rule(
        id="LIC008",
        title="Deprecated SPDX license identifier",
        severity="warning",
        category="spdx",
        description="Component uses a deprecated SPDX license identifier (such as GPL-2.0, GPL-3.0, LGPL-2.1, or AGPL-3.0).",
        remediation="Update the identifier to its current SPDX equivalent (e.g., GPL-2.0-only, GPL-3.0-or-later, LGPL-2.1-only, AGPL-3.0-only).",
    ),
    Rule(
        id="LIC009",
        title="Missing, NOASSERTION, or NONE license",
        severity="warning",
        category="metadata",
        description="Component has no declared/concluded license or explicitly reports NOASSERTION/NONE.",
        remediation="Inspect the upstream package repository to confirm its license and record a valid SPDX expression in your SBOM or manifest.",
    ),
    Rule(
        id="LIC010",
        title="Unknown or unrecognized license identifier",
        severity="warning",
        category="spdx",
        description="License identifier is not recognized in the bundled SPDX license list and is not a LicenseRef-* identifier.",
        remediation="Verify the exact SPDX identifier (https://spdx.org/licenses/) or use a valid LicenseRef-<id> for custom licenses.",
    ),
    Rule(
        id="LIC011",
        title="Invalid SPDX license expression syntax",
        severity="error",
        category="spdx",
        description="License expression could not be parsed according to the SPDX License Expression grammar.",
        remediation="Fix the syntax using uppercase AND/OR/WITH operators, balanced parentheses, and valid SPDX identifiers.",
    ),
    Rule(
        id="LIC012",
        title="Custom LicenseRef requires manual legal review",
        severity="warning",
        category="custom",
        description="Component relies on a custom LicenseRef-* identifier with no policy-approved OR alternative.",
        remediation="Inspect the referenced custom license text and explicitly allow or deny the LicenseRef in your policy file.",
    ),
    Rule(
        id="LIC013",
        title="Missing root project LICENSE file",
        severity="warning",
        category="project",
        description="No root LICENSE or COPYING file was found in the audited project directory.",
        remediation="Add a root LICENSE file containing the project's outbound open-source or commercial license text.",
    ),
    Rule(
        id="LIC014",
        title="Non-canonical license alias or ambiguous name",
        severity="info",
        category="spdx",
        description="License field uses a non-canonical alias (such as 'MIT License', 'Apache 2.0', or 'BSD') instead of a standard SPDX identifier.",
        remediation="Replace the alias with the canonical SPDX license identifier (e.g., MIT, Apache-2.0, BSD-3-Clause).",
    ),
    Rule(
        id="LIC015",
        title="Unrecognized or disallowed SPDX license exception",
        severity="info",
        category="spdx",
        description="A WITH clause references an unrecognized SPDX exception identifier or an exception not permitted by policy.",
        remediation="Verify the exception ID against the SPDX Exceptions List or add it to policy allow_exceptions.",
    ),
    Rule(
        id="LIC016",
        title="Transitive strong-copyleft dependency propagates into an incompatible parent",
        severity="error",
        category="copyleft",
        description="A transitive dependency under a strong or network copyleft license (GPL/AGPL) is pulled in through a dependency path whose parent or project license does not carry compatible obligations.",
        remediation="Trace the reported dependency path, replace or isolate the copyleft transitive dependency, or confirm the outbound license and distribution model satisfy its source-disclosure obligations.",
    ),
    Rule(
        id="LIC017",
        title="Input not inspected (unrecognized or unparsable format)",
        severity="warning",
        category="coverage",
        description="A file passed explicitly for auditing was not recognized as a supported SBOM, lockfile, manifest, license file, or source file with an SPDX header, or could not be parsed, so it was not inspected.",
        remediation="Convert the input to a supported format (SPDX 2.x/3.0, CycloneDX, package-lock.json, pnpm-lock.yaml, poetry.lock, yarn.lock, Cargo.lock, go.mod, requirements.txt, pyproject.toml) or pass --input-format explicitly.",
    ),
    Rule(
        id="LIC018",
        title="Expired, undated, or invalid policy waiver",
        severity="warning",
        category="policy",
        description="A policy waiver has passed its expires date, has no expires date, or has an invalid expires value, so it no longer suppresses findings.",
        remediation="Re-review the waived component, then renew the waiver with a new expires date (YYYY-MM-DD) or remove it and remediate the finding.",
    ),
    Rule(
        id="LIC019",
        title="CycloneDX VEX vulnerability affecting a component",
        severity="info",
        category="vex",
        description="The CycloneDX SBOM carries a vulnerability / VEX statement for a component; the analysis state is reported alongside license findings for review.",
        remediation="Review the VEX analysis state and upgrade or mitigate affected components that are exploitable or still under investigation.",
    ),
)

RULES: dict[str, Rule] = {r.id: r for r in _RULE_LIST}
