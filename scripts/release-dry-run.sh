#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
case ${1:-} in
  beta)
    suffix=-beta.1
    expected_tag=next
    expected_prerelease=true
    ;;
  stable)
    suffix=
    expected_tag=latest
    expected_prerelease=false
    ;;
  *)
    echo "Usage: bash scripts/release-dry-run.sh {beta|stable}" >&2
    exit 2
    ;;
esac

# Give each dry run aligned manifests and lockfiles in a disposable copy of the commit.
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
git archive HEAD | tar -x -C "$workspace"
cd "$workspace"
version="$(cat scripts/release-target.txt)$suffix"

awk -v version="$version" '
  /^\[/ { package = ($0 == "[package]") }
  package && /^version[[:space:]]*=/ { $0 = "version = \"" version "\"" }
  { print }
' Cargo.toml > Cargo.toml.tmp
mv Cargo.toml.tmp Cargo.toml
cargo update --workspace
npm --prefix js version --no-git-tag-version --ignore-scripts --allow-same-version "$version"

expected=$(printf 'version=%s\nnpm_tag=%s\nprerelease=%s' "$version" "$expected_tag" "$expected_prerelease")
crate_release=$(python3 scripts/release_version.py crates-io --tag "v$version")
npm_release=$(python3 scripts/release_version.py npm --tag "js-v$version")
diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$crate_release")
diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$npm_release")
dist_tag=$(sed -n 's/^npm_tag=//p' <<< "$npm_release")

cargo publish --locked --package one-auth --dry-run
cd js
npm ci
archive=$(npm pack --silent)
# Registry availability is checked separately. Keep the packaging test valid after publication.
npm publish "./$archive" --dry-run --provenance --access public --tag "$dist_tag" \
  --registry https://registry.npmjs.org --offline --cache "$workspace/npm-dry-run-cache"
