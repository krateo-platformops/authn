#!/usr/bin/env bash
# Cross-builds kubectl-krateo-pam for darwin and linux (amd64, arm64) and packages
# one tar.gz per platform plus a sha256 checksums file, into <outdir>.
# Used by the PR job and by release-tag, so both run the same code.
#
#   hack/package.sh <version> <outdir>
set -euo pipefail

version="${1:?usage: package.sh <version> <outdir>}"
out="${2:?usage: package.sh <version> <outdir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root="$(cd "$here/../.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for os in darwin linux; do
  for arch in amd64 arm64; do
    name="kubectl-krateo-pam_${version}_${os}_${arch}"
    dir="$work/$name"
    mkdir -p "$dir"
    (cd "$here" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
      go build -trimpath -ldflags "-s -w -X main.version=${version}" -o "$dir/kubectl-krateo-pam" .)
    cp "$root/LICENSE" "$here/README.md" "$dir/"
    # Fixed owner, order and mtime, so the same inputs give the same archive.
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2000-01-01 00:00:00Z' \
      -C "$work" -cf - "$name" 2>/dev/null | gzip -n >"$out/$name.tar.gz" ||
      { tar -C "$work" -cf - "$name" | gzip -n >"$out/$name.tar.gz"; }
  done
done

sums="kubectl-krateo-pam_${version}_checksums.txt"
(cd "$out" && : >"$sums" && for f in kubectl-krateo-pam_"${version}"_*.tar.gz; do
  if command -v sha256sum >/dev/null; then sha256sum "$f"; else shasum -a 256 "$f"; fi
done >"$sums")
cat "$out/$sums"
