#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ui_dir="${EMAIL_FORENSICS_UI_BUILD:-$repo_dir/../email-forensics-ui/dist/email-forensics-ui/browser}"
out_dir="${1:-$repo_dir/target/email-forensics-runtime}"

if [[ ! -f "$ui_dir/index.html" ]]; then
  echo "Missing compiled Angular assets at $ui_dir (build email-forensics-ui first)" >&2
  exit 2
fi
if [[ -e "$out_dir" ]]; then
  echo "Output already exists; choose a fresh destination: $out_dir" >&2
  exit 2
fi

export CARGO_HOME="${CARGO_HOME:-$repo_dir/target/cargo-home}"
cargo build --release --locked --offline --manifest-path "$repo_dir/Cargo.toml" -p email-forensics-server

mkdir -p "$(dirname -- "$out_dir")"
stage="$(mktemp -d "$(dirname -- "$out_dir")/.email-forensics-runtime.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/ui"
cp -- "$repo_dir/target/release/email-forensics-server" "$stage/email-forensics-server"
cp -a -- "$ui_dir/." "$stage/ui/"
chmod 755 "$stage/email-forensics-server"
mv -- "$stage" "$out_dir"
trap - EXIT
printf 'Packaged local runtime at %s\n' "$out_dir"
