#!/usr/bin/env bash
set -euo pipefail
CLANG_TRIPLE=aarch64-linux-gnu-
echo "clang_target=$(clang --target="$CLANG_TRIPLE" -print-target-triple)"
