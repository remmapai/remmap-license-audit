#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"

TARGET="${INPUT_PATH:?path input is required}"
POLICY="${INPUT_POLICY:-commercial-safe}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
if [[ "${FAIL_ON}" == "never" ]]; then
  FAIL_ON="none"
fi
SARIF_FILE="${INPUT_SARIF_FILE:-}"
WRITE_NOTICE="${INPUT_WRITE_NOTICE:-}"
IGNORE_DEV="${INPUT_IGNORE_DEV:-false}"

ARGS=(audit "${TARGET}" --policy "${POLICY}" --fail-on "${FAIL_ON}")
if [[ "${IGNORE_DEV}" == "true" ]]; then
  ARGS+=(--ignore-dev)
fi
if [[ -n "${WRITE_NOTICE}" ]]; then
  ARGS+=(--write-notice "${WRITE_NOTICE}")
fi

if [[ -n "${SARIF_FILE}" ]]; then
  python3 -m remmap_license_audit "${ARGS[@]}" --format sarif --output "${SARIF_FILE}" --fail-on none
  python3 -m remmap_license_audit "${ARGS[@]}"
else
  python3 -m remmap_license_audit "${ARGS[@]}"
fi
