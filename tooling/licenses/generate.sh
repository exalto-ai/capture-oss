#!/usr/bin/env bash
set -euo pipefail

tooling="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
manifest="${1:?usage: generate.sh MANIFEST OUTPUT}"
output="${2:?usage: generate.sh MANIFEST OUTPUT}"

# Fetch all target sources before the offline license scan. No package is built.
cargo fetch --locked --manifest-path "$manifest"
cargo about generate --locked --offline --manifest-path "$manifest" \
  --config "$tooling/about.toml" "$tooling/notice.hbs" --output-file "$output"
