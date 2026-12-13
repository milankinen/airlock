#!/bin/bash
# Install the sandbox build tooling: the mold linker and the kache rustc
# cache. Runs inside the sandbox with an open network:
#
#   mise sandbox-setup
#
# Safe to run again (e.g. after a KACHE_VERSION bump).
set -euo pipefail

KACHE_VERSION="2.5.1"
CACHE_DIR=/cache

SUDO=
[[ "$(id -u)" == 0 ]] || SUDO=sudo

case "$(uname -m)" in
  x86_64)        ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

$SUDO mkdir -p "$CACHE_DIR/kache" "$CACHE_DIR/project"
$SUDO chown "$(id -u):$(id -g)" "$CACHE_DIR/kache" "$CACHE_DIR/project"

# mold, plus the system packages of the project build (capnp schemas,
# the musl build of airlockd)
PACKAGES=(mold capnproto libcapnp-dev musl-tools)
if dpkg -s "${PACKAGES[@]}" >/dev/null 2>&1; then
  echo "System packages already installed: ${PACKAGES[*]}"
else
  echo "Installing ${PACKAGES[*]}..."
  $SUDO apt-get update -qq
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${PACKAGES[@]}" >/dev/null
fi

# The mise tools, with the project toolchain (rust-toolchain.toml). mise
# selects the toolchain by its exact release, thus add the musl target
# through mise. Also nightly rustfmt for `mise format` / `mise lint`.
echo "Installing the mise tools and Rust toolchains..."
(
  cd "$(dirname "$0")/../.."
  mise install
  mise x -- rustup target add "${ARCH}-unknown-linux-musl"
)
rustup toolchain install nightly --profile minimal --component rustfmt

# kache
if [[ "$(kache --version 2>/dev/null)" == *"$KACHE_VERSION"* ]]; then
  echo "kache already installed: $(kache --version)"
else
  echo "Installing kache ${KACHE_VERSION}..."
  TARBALL="kache-${ARCH}-unknown-linux-musl.tar.gz"
  URL="https://github.com/kunobi-ninja/kache/releases/download/v${KACHE_VERSION}/${TARBALL}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL -o "$TMP/$TARBALL" "$URL"
  curl -fsSL -o "$TMP/$TARBALL.sha256" "$URL.sha256"
  (cd "$TMP" && sha256sum -c "$TARBALL.sha256")
  # kache runs its compile pipelines in the kache-engine companion. Both
  # binaries must come from the same release and sit in the same dir.
  tar -xzf "$TMP/$TARBALL" -C "$TMP" kache kache-engine
  $SUDO install -m 0755 "$TMP/kache" "$TMP/kache-engine" /usr/local/bin/
  # The airlock daemon (airlock.toml) restarts the stopped daemon with the
  # new binaries
  kache daemon stop || true
fi

# Cargo: link with mold, compile through kache. Only the host (gnu)
# targets use mold; the musl target of airlockd keeps its default linker.
CARGO_CONFIG="${CARGO_HOME:-$HOME/.cargo}/config.toml"
echo "Writing $CARGO_CONFIG"
mkdir -p "$(dirname "$CARGO_CONFIG")"
cat >"$CARGO_CONFIG" <<'EOF'
# Managed by .claude/sandbox/setup.sh
[build]
rustc-wrapper = "/usr/local/bin/kache"

[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "link-arg=-fuse-ld=mold"]

[target.aarch64-unknown-linux-gnu]
rustflags = ["-C", "link-arg=-fuse-ld=mold"]
EOF

# kache: store in /cache, fast compression, a quarter of the disk as
# budget. The daemon checks the targets once an hour. It removes units no
# build used for a day and keeps two builds of each test binary. Below
# 10 GiB free, it also removes idle targets. `mise cache:purge` frees
# more space on request.
KACHE_CONFIG_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/kache/config.toml"
echo "Writing $KACHE_CONFIG_FILE"
mkdir -p "$(dirname "$KACHE_CONFIG_FILE")"
cat >"$KACHE_CONFIG_FILE" <<EOF
# Managed by .claude/sandbox/setup.sh
[cache]
local_store = "$CACHE_DIR/kache"
compression_level = 1
local_max_share = 25
auto_clean_unused_units_days = 1
auto_clean_superseded_executables = 2
auto_recover_min_free_bytes = "10GiB"
auto_recover_targets = true
EOF

kache doctor || true

echo "Sandbox setup done"
