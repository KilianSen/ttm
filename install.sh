#!/bin/sh
# Install TTM on Linux/macOS:  curl -fsSL https://github.com/KilianSen/ttm/releases/latest/download/install.sh | sh -s -- --trust ~/code
set -eu
REPO="${TTM_REPO:-KilianSen/ttm}"
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) echo "unsupported arch $(uname -m)"; exit 1 ;; esac
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
base="https://github.com/$REPO/releases/latest/download"
curl -fsSL "$base/ttm-$os-$arch" -o "$tmp/ttm"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
want=$(grep " ttm-$os-$arch\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
got=$( (sha256sum "$tmp/ttm" 2>/dev/null || shasum -a 256 "$tmp/ttm") | cut -d' ' -f1)
[ "$want" = "$got" ] || { echo "checksum mismatch"; exit 1; }
chmod +x "$tmp/ttm"
"$tmp/ttm" install "$@"
