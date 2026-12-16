#!/usr/bin/env bash
# Builds the release binaries into dist/ (or $DIST) with their SHA256SUMS, and prints the command
# that publishes them. It publishes nothing itself.
#
#   scripts/release.sh v0.4.0
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: scripts/release.sh <version>}
dist=${DIST:-dist}
rm -rf "$dist"
mkdir -p "$dist"

build() { # build GOOS/GOARCH PACKAGE NAME
	local os=${1%/*} arch=${1#*/} ext=
	[[ $os == windows ]] && ext=.exe
	CGO_ENABLED=${CGO:-0} GOOS=$os GOARCH=$arch go build -trimpath -ldflags=-s -o "$dist/$3-$os-$arch$ext" "$2"
}

for t in linux/amd64 linux/arm64 android/arm64 windows/amd64 darwin/arm64; do build "$t" ./cmd/palagos palagos; done
for t in linux/amd64 linux/arm64; do build "$t" ./cmd/palagos-server palagos-server; done
for t in windows/amd64 darwin/arm64; do build "$t" ./cmd/palagos-gui palagos-gui; done # open the browser
if [[ $(go env GOOS)/$(go env GOARCH) == linux/amd64 ]] && pkg-config --exists gtk+-3.0 webkit2gtk-4.1 2>/dev/null; then
	CGO=1 build linux/amd64 ./cmd/palagos-gui palagos-gui # native window: GTK 3 and WebKitGTK 4.1
else
	echo "skipping palagos-gui-linux-amd64: needs linux/amd64 with gtk+-3.0 and webkit2gtk-4.1" >&2
fi

(cd "$dist" && sha256sum -- * >SHA256SUMS)
echo "Built $version in $dist/:"
ls -1 "$dist"
echo
echo "To publish it, once the commit is pushed (this tags it as $version):"
echo "  gh release create $version $dist/* --target \$(git rev-parse HEAD) --title $version --notes 'See README.md'"
