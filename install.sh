#!/bin/sh
# homebeat's one-line installer for mac and linux.
#
#   curl -fsSL https://get.homebeat.dev | sudo sh
#
# downloads the latest release binary for this machine and puts it in
# /usr/local/bin. with a server and an enroll token it also enrolls the
# machine and registers the os service, in that order:
#
#   curl -fsSL https://get.homebeat.dev | sudo HOMEBEAT_SERVER=https://your-server HOMEBEAT_TOKEN=<token> sh
#
# without them it prints the two commands to run next. on a machine that
# is already enrolled, a rerun upgrades it: same identity, new binary,
# service restarted.
#
# overrides for testing: HOMEBEAT_RELEASE (a base url), HOMEBEAT_BIN_DIR,
# HOMEBEAT_SKIP_SERVICE=1 (binary only, no root needed then).

set -e

RELEASE="${HOMEBEAT_RELEASE:-https://github.com/patrickhere/homebeat/releases/latest/download}"
BIN_DIR="${HOMEBEAT_BIN_DIR:-/usr/local/bin}"
SKIP_SERVICE="${HOMEBEAT_SKIP_SERVICE:-0}"

if [ "$SKIP_SERVICE" != "1" ] && [ "$(id -u)" != 0 ]; then
    echo "install needs root. run it with sudo: curl -fsSL https://get.homebeat.dev | sudo sh" >&2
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
manifest=$(mktemp)
trap 'rm -f "$tmp" "$manifest"' EXIT

echo "downloading homebeat for $target..."
if ! curl -fsSL "$RELEASE/homebeat-$target" -o "$tmp"; then
    echo "could not download $RELEASE/homebeat-$target" >&2
    exit 1
fi

# the release's signed manifest lists every agent's sha256. a shell can't
# check the signature, the agent does that for every update after this,
# but a cut-off or swapped download stops here
if ! curl -fsSL "$RELEASE/manifest.json" -o "$manifest"; then
    echo "could not download $RELEASE/manifest.json to check the download" >&2
    exit 1
fi
want=$(grep -o "\"sha256\":\"[0-9a-f]\{64\}\",\"target\":\"$target\"" "$manifest" | cut -d'"' -f4)
if command -v sha256sum >/dev/null; then
    have=$(sha256sum "$tmp" | cut -d' ' -f1)
else
    have=$(shasum -a 256 "$tmp" | cut -d' ' -f1)
fi
if [ -z "$want" ] || [ "$have" != "$want" ]; then
    echo "the download does not match the release's manifest (sha256 $have), so nothing was installed. try again in a minute" >&2
    exit 1
fi

# a copy, not a mv: a new file takes the label of its folder, while a mv
# out of /tmp keeps the temp label and selinux then refuses to run it
mkdir -p "$BIN_DIR"
install -m 755 "$tmp" "$BIN_DIR/homebeat"

echo "binary installed at $BIN_DIR/homebeat"

# install refuses a machine that isn't enrolled, so enroll comes first.
# grep reads to the end, not -q: an early close made 0.2.5's status panic
if [ "$SKIP_SERVICE" != "1" ] && "$BIN_DIR/homebeat" status | grep '^enrolled as' >/dev/null; then
    # a rerun is an upgrade: enrolling again would make this a new device
    # and leave the old one looking offline
    if [ -n "${HOMEBEAT_SERVER:-}${HOMEBEAT_TOKEN:-}" ]; then
        echo "already enrolled, keeping this machine's identity. HOMEBEAT_SERVER and HOMEBEAT_TOKEN went unused, and the token is not spent"
    else
        echo "already enrolled, keeping this machine's identity"
    fi
    "$BIN_DIR/homebeat" install
elif [ "$SKIP_SERVICE" != "1" ] && [ -n "${HOMEBEAT_SERVER:-}" ] && [ -n "${HOMEBEAT_TOKEN:-}" ]; then
    # enroll's "next: sudo homebeat install" hint is the very next line here
    enrolled=$("$BIN_DIR/homebeat" enroll "$HOMEBEAT_SERVER" "$HOMEBEAT_TOKEN")
    printf '%s\n' "$enrolled" | sed -e '/^next: /d' -e '/^$/d'
    "$BIN_DIR/homebeat" install
else
    echo
    echo "next: mint an enroll token on your homebeat server, then"
    echo "  sudo homebeat enroll https://your-server-url <token>"
    echo "  sudo homebeat install"
fi
echo
echo "to remove everything later:"
echo "  sudo homebeat uninstall"
