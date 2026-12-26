# remmap-license-audit

Offline OSS license compliance auditing, SPDX expression parsing, and deterministic `NOTICE` generation.

## CLI Usage

- `remmap-license-audit audit <path> --policy commercial-safe --format json`
- `remmap-license-audit audit <path> --format sarif --output license.sarif --write-notice NOTICE`
- `remmap-license-audit parse-expr "(MIT OR Apache-2.0) AND BSD-3-Clause"`
- `remmap-license-audit audit <path> --diff base_report.json` (pull-request delta; exit status uses new findings only)
- `remmap-license-audit audit <path> --waivers waivers.json` (time-bounded waivers with `expires: YYYY-MM-DD`)
- `remmap-license-audit list-rules`
- `remmap-license-audit list-policies`

## MCP Tools

Start with `remmap-license-audit-mcp` or `remmap-license-audit --mcp`:
- `audit_licenses`
- `audit_sbom_text`
- `parse_spdx_expression`
- `generate_notice`
- `list_rules`
- `list_policies`
