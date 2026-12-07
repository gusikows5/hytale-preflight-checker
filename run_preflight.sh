#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="${1:-.}"
python3 "${SCRIPT_DIR}/hytale_preflight.py" check --server-dir "${TARGET_DIR}"
