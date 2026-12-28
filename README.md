> **Consolidated into flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.10.0+`).**
>
> All rules and capabilities from `remmap-license-audit` (LIC001-LIC019, 19 rules) now live in the unified modular flagship CLI (`pip install remmap` / `uvx remmap`) under `remmap license <path>` (module: `supply-chain`).
> This standalone repository is archived for historical reference. Please open issues and pull requests in [`remmapai/remmap`](https://github.com/remmapai/remmap).

---

# remmap-license-audit

Zero-dependency offline OSS license compliance engine, recursive-descent SPDX expression evaluator, SBOM/lockfile auditor, and deterministic `NOTICE` attribution generator.

## Features

- **Pure Python 3.10+ stdlib** — zero runtime dependencies, completely offline.
- **Multi-source extractor**:
  - SPDX 2.2 / 2.3 JSON (`*.spdx.json`) and tag-value (`*.spdx`)
  - CycloneDX 1.4 / 1.5 / 1.6 JSON (`*.cdx.json`) and XML (`*.cdx.xml`)
  - SPDX 3.0 JSON-LD (`@context` / `@graph`, `software_Package`, license expressions, listed licenses, and `hasDeclaredLicense` / `hasConcludedLicense` / `dependsOn` relationships)
  - Lockfiles & manifests: `package-lock.json`, `package.json`, `pnpm-lock.yaml`, `poetry.lock`, `yarn.lock` (Classic v1 and Berry v2+), `pyproject.toml`, `requirements.txt`, `Cargo.lock`, `go.mod`
  - Root/vendored `LICENSE`, `COPYING`, and `NOTICE` text fingerprinting
  - Source-file `SPDX-License-Identifier:` header scanning (vendored copyleft files are caught even without a separate `LICENSE`)
- **Dependency graph**: reads CycloneDX `dependencies`, SPDX 2.x `relationships`, SPDX 3.0 `dependsOn`, and lockfile dependency edges to label components as direct or transitive, report dependency paths (`project -> pkgA -> pkgB`), and flag transitive strong/network-copyleft propagation into incompatible parents (`LIC016`).
- **CycloneDX VEX**: summarizes `vulnerabilities` / VEX analysis states alongside license findings (`LIC019`).
- **Expiring waivers**: policy `waivers` (or `--waivers waivers.json`) with `expires: YYYY-MM-DD`; expired, undated, or invalid waivers are reported (`LIC018`) and never suppress findings.
- **PR diff mode**: `--diff base_report.json` compares against a previous JSON report and bases the exit status on newly introduced findings only.
- **Coverage guard**: explicitly supplied files that cannot be recognized or parsed produce `LIC017` instead of a silent clean result.
- **Real SPDX License Expression Parser**:
  - Recursive-descent grammar with full operator precedence (`()` > `WITH` > `AND` > `OR`), `+`, `WITH` exceptions, and `LicenseRef-*` / `DocumentRef-*`.
  - Bundled SPDX license metadata table (80+ OSI, FSF, weak/strong/network copyleft, source-available, public-domain, and deprecated licenses) plus 25+ SPDX exceptions.
- **Policy & Compatibility Engine (`LIC001`–`LIC019`)**:
  - Built-in presets: `permissive-only`, `commercial-safe`, `copyleft-review`, `oss-compatible`
  - Custom JSON policies (`--policy policy.json`) supporting `allow`, `deny`, `warn`, `allow_exceptions`, `ignore_dev_dependencies`, and `project_license`
  - True boolean evaluation for dual-licenses (`OR` passes if any branch satisfies policy; `AND` requires every branch)
  - Pairwise incompatibility checks (e.g., `GPL-2.0-only` + `Apache-2.0`, `CDDL-1.0` + `GPL-*`, `BSD-4-Clause` + `GPL-*`)
- **Deterministic `NOTICE` Generator** (`--write-notice NOTICE`): sorted, grouped by license, reproducible byte-for-byte.
- **Outputs & Workflows**: `text`, `json`, `markdown`, `csv`, and **SARIF 2.1.0**, plus `--baseline`, `--write-baseline`, `--changed-since <git-ref>`, `--fail-on`, GitHub Action (`action.yml`), and **MCP stdio server** (`remmap-license-audit-mcp` / `--mcp`).

## Installation

```bash
pip install remmap-license-audit
```

Or run directly from source:

```bash
PYTHONPATH=src python3 -m remmap_license_audit --version
```

## Quick Start

```bash
# Audit an SBOM or project directory with the commercial-safe preset
remmap-license-audit audit examples/sample.spdx.json --policy commercial-safe

# Audit with a custom policy, write SARIF 2.1.0 and deterministic NOTICE
remmap-license-audit audit . \
  --policy examples/custom-policy.json \
  --format sarif --output license.sarif \
  --write-notice THIRD_PARTY_NOTICE.txt

# Inspect an SPDX expression AST and license categories
remmap-license-audit parse-expr "(MIT OR Apache-2.0) AND BSD-3-Clause"

# Generate NOTICE directly
remmap-license-audit notice examples/sample.cdx.json --output NOTICE

# Compare against a base-branch JSON report for pull-request gates
remmap-license-audit audit . --format json --output current.json --diff base_report.json

# Apply time-bounded waivers
remmap-license-audit audit . --waivers waivers.json

# List rules and built-in policy presets
remmap-license-audit list-rules
remmap-license-audit list-policies
```

## GitHub Action

```yaml
- uses: remmapai/remmap-license-audit@v0.2.0
  with:
    path: .
    policy: commercial-safe
    fail-on: error
    sarif-file: license.sarif
    write-notice: THIRD_PARTY_NOTICE.txt
```

## MCP Server

Run as an offline stdio MCP server:

```bash
remmap-license-audit-mcp
# or
remmap-license-audit --mcp
```

Exposed tools: `audit_licenses`, `audit_sbom_text`, `parse_spdx_expression`, `generate_notice`, `list_rules`, `list_policies`.

## License

MIT License — see [LICENSE](LICENSE).
