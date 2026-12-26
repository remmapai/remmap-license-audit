# Changelog

## 0.2.0 - 2026-12-26

- Added SPDX 3.0 JSON-LD support (`@graph` packages, `simplelicensing_LicenseExpression`, listed/expanded licenses, and license/dependency relationships).
- Added pure-stdlib parsers for `pnpm-lock.yaml` (v5-v9), `poetry.lock`, and `yarn.lock` (Classic v1 and Berry v2+).
- Added source-file `SPDX-License-Identifier:` header scanning so vendored copyleft/AGPL sources are detected without a separate `LICENSE` file.
- Nested vendored `LICENSE` files are now evaluated as third-party components, and manifest-style `license = "..."` lines inside them are recognized.
- Added dependency-graph analysis: direct vs. transitive scope, dependency paths, and `LIC016` for transitive strong/network-copyleft propagation into incompatible parents.
- Added CycloneDX VEX / `vulnerabilities` summaries (`LIC019`).
- Added expiring policy waivers (`waivers` in policy JSON or `--waivers`) with `LIC018` for expired, undated, or invalid waivers.
- Added `--diff <base_report.json>` PR-gate delta summaries (new / resolved / unchanged).
- Added `LIC017` so unrecognized or unparsable explicit inputs are reported instead of silently passing.
- Rule catalog now contains 19 rules (`LIC001`-`LIC019`).

## 0.1.0 - 2026-12-26

- Initial release of `remmap-license-audit`.
- Added multi-source extractors for SPDX 2.2/2.3 (JSON & tag-value), CycloneDX 1.4–1.6 (JSON & XML), `package-lock.json`, `package.json`, `pyproject.toml`, `requirements.txt`, `Cargo.lock`, `go.mod`, and `LICENSE`/`COPYING` text files.
- Added recursive-descent SPDX license expression parser with `AND`, `OR`, `WITH`, parentheses, `+`, and `LicenseRef-*` support.
- Added 15 compliance and compatibility rules (`LIC001`–`LIC015`), four built-in policy presets, and custom JSON policy support.
- Added deterministic `NOTICE` attribution generator, SARIF 2.1.0 / JSON / Markdown / CSV / text formatters, baselines, `--changed-since`, GitHub Action, and MCP stdio server.
