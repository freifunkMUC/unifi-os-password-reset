#!/usr/bin/env bash
# Vendors Bootstrap's minified CSS into templates/, verified against the npm registry integrity.
set -euo pipefail

# renovate: datasource=npm depName=bootstrap
BOOTSTRAP_VERSION=5.3.9

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL "https://registry.npmjs.org/bootstrap/${BOOTSTRAP_VERSION}" -o "$tmp/meta.json"
tarball="$(sed -n 's/.*"tarball":"\([^"]*\)".*/\1/p' "$tmp/meta.json")"
integrity="$(sed -n 's/.*"integrity":"\(sha512-[^"]*\)".*/\1/p' "$tmp/meta.json")"
[ -n "$tarball" ] && [ -n "$integrity" ] || { echo "registry metadata incomplete" >&2; exit 1; }

curl -fsSL "$tarball" -o "$tmp/pkg.tgz"
actual="sha512-$(openssl dgst -sha512 -binary "$tmp/pkg.tgz" | base64 -w0)"
[ "$actual" = "$integrity" ] || { echo "integrity mismatch" >&2; exit 1; }

tar -xzf "$tmp/pkg.tgz" -C "$tmp" package/dist/css/bootstrap.min.css
grep -v '^/\*# sourceMappingURL=' "$tmp/package/dist/css/bootstrap.min.css" > "$root/templates/bootstrap.min.css"
