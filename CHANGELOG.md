# Changelog

## 0.1.0 - 2026-12-26

- Initial release of `remmap-license-audit`.
- Added multi-source extractors for SPDX 2.2/2.3 (JSON & tag-value), CycloneDX 1.4–1.6 (JSON & XML), `package-lock.json`, `package.json`, `pyproject.toml`, `requirements.txt`, `Cargo.lock`, `go.mod`, and `LICENSE`/`COPYING` text files.
- Added recursive-descent SPDX license expression parser with `AND`, `OR`, `WITH`, parentheses, `+`, and `LicenseRef-*` support.
- Added 15 compliance and compatibility rules (`LIC001`–`LIC015`), four built-in policy presets, and custom JSON policy support.
- Added deterministic `NOTICE` attribution generator, SARIF 2.1.0 / JSON / Markdown / CSV / text formatters, baselines, `--changed-since`, GitHub Action, and MCP stdio server.
