#!/bin/sh
# Install TTM on Linux/macOS:  curl -fsSL https://github.com/KilianSen/ttm/releases/latest/download/install.sh | sh -s -- --trust ~/code
set -eu
REPO="${TTM_REPO:-KilianSen/ttm}"
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in linux|darwin) ;; *) echo "unsupported OS $os (on Windows use install.ps1)" >&2; exit 1 ;; esac
case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;; esac
name="ttm-$os-$arch"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; trap 'exit 130' INT TERM
base="https://github.com/$REPO/releases/latest/download"
curl --proto =https --tlsv1.2 -fsSL "$base/$name" -o "$tmp/ttm"
curl --proto =https --tlsv1.2 -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/ttm" | cut -d' ' -f1)
elif command -v shasum >/dev/null 2>&1; then got=$(shasum -a 256 "$tmp/ttm" | cut -d' ' -f1)
else echo "need sha256sum or shasum to verify the download" >&2; exit 1; fi
want=$(tr -d '\r' < "$tmp/SHA256SUMS" | awk -v n="$name" '{f=$2; sub(/^\*/, "", f)} f==n {print $1; exit}')
if [ -z "$want" ] || [ -z "$got" ] || [ "$want" != "$got" ]; then
  echo "checksum verification failed for $name (expected '${want:-none}', got '${got:-none}')" >&2; exit 1
fi
chmod +x "$tmp/ttm"
"$tmp/ttm" install "$@"
