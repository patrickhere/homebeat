#!/bin/sh
# homebeat's one-line installer for mac and linux.
#
#   curl -fsSL <repo>/install.sh | sudo sh
#
# downloads the latest release binary for this machine, puts it in
# /usr/local/bin, and registers the os service. then mint an enroll token
# on your homebeat server and run:
#
#   sudo homebeat enroll https://your-server <token>
#
# overrides for testing: HOMEBEAT_RELEASE (a base url), HOMEBEAT_BIN_DIR,
# HOMEBEAT_SKIP_SERVICE=1 (no root needed then).

set -e

RELEASE="${HOMEBEAT_RELEASE:-https://github.com/patrickhere/homebeat/releases/latest/download}"
BIN_DIR="${HOMEBEAT_BIN_DIR:-/usr/local/bin}"
SKIP_SERVICE="${HOMEBEAT_SKIP_SERVICE:-0}"

if [ "$SKIP_SERVICE" != "1" ] && [ "$(id -u)" != 0 ]; then
    echo "install needs root. run: curl -fsSL <repo>/install.sh | sudo sh" >&2
    exit 1
fi

os=$(uname -s)
arch=$(uname -m)
case "$os:$arch" in
    Darwin:arm64)  target=aarch64-apple-darwin ;;
    Darwin:x86_64) target=x86_64-apple-darwin ;;
    Linux:x86_64)  target=x86_64-unknown-linux-musl ;;
    *)
        echo "no release for $os $arch yet" >&2
        exit 1
        ;;
esac

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

echo "downloading homebeat for $target..."
if ! curl -fsSL "$RELEASE/homebeat-$target" -o "$tmp"; then
    echo "could not download $RELEASE/homebeat-$target" >&2
    exit 1
fi
chmod 755 "$tmp"

mkdir -p "$BIN_DIR"
mv "$tmp" "$BIN_DIR/homebeat"

if [ "$SKIP_SERVICE" != "1" ]; then
    "$BIN_DIR/homebeat" install
else
    echo "binary installed at $BIN_DIR/homebeat (service install skipped)"
fi

echo
echo "next: mint an enroll token on your homebeat server, then"
echo "  sudo homebeat enroll https://your-server-url <token>"
echo "and to remove everything later:"
echo "  sudo homebeat uninstall"
