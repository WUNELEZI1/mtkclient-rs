#!/usr/bin/env bash
# build.sh - convenience wrapper around cargo build for this workspace.
#
# Usage:
#   ./build.sh [-p <package>] [-t <target>] [-m <mode>] [-n] [extra cargo args...]
#
# Options:
#   -p <package>  crate to build: mtkclient-rs | mtkvdev | all    (default: mtkclient-rs)
#   -t <target>   rust target triple, e.g. x86_64-pc-windows-msvc (default: host)
#   -m <mode>     cargo profile: debug | release                  (default: release)
#   -n            dry run: print the cargo command line and exit
#   -h            show this help
#
# Everything after the options is forwarded to `cargo build` verbatim, so
# flags like `--features vdev` or `--all-features` can be passed through.
#
# Examples:
#   ./build.sh                                      # host release build of mtkclient-rs
#   ./build.sh -p mtkvdev                           # host release build of mtkvdev
#   ./build.sh -p all -m debug                      # debug build of both crates
#   ./build.sh -t x86_64-unknown-linux-gnu          # cross build for linux
#   ./build.sh -p mtkclient-rs -m debug --features vdev

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

PKG="mtkclient-rs"
TARGET=""
MODE="release"
DRY=0
REST=()

usage() {
  cat <<'EOF'
build.sh - convenience wrapper around cargo build for this workspace.

Usage:
  ./build.sh [-p <package>] [-t <target>] [-m <mode>] [-n] [extra cargo args...]

Options:
  -p <package>  crate to build: mtkclient-rs | mtkvdev | all    (default: mtkclient-rs)
  -t <target>   rust target triple, e.g. x86_64-pc-windows-msvc (default: host)
  -m <mode>     cargo profile: debug | release                  (default: release)
  -n            dry run: print the cargo command line and exit
  -h            show this help

Everything after the options is forwarded to `cargo build` verbatim.

Examples:
  ./build.sh
  ./build.sh -p mtkvdev
  ./build.sh -p all -m debug
  ./build.sh -t x86_64-unknown-linux-gnu
  ./build.sh -p mtkclient-rs -m debug --features vdev
EOF
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    -p)
      [ $# -ge 2 ] || { echo "build.sh: option -p requires a value" >&2; exit 2; }
      PKG="$2"; shift 2 ;;
    -t)
      [ $# -ge 2 ] || { echo "build.sh: option -t requires a value" >&2; exit 2; }
      TARGET="$2"; shift 2 ;;
    -m)
      [ $# -ge 2 ] || { echo "build.sh: option -m requires a value" >&2; exit 2; }
      MODE="$2"; shift 2 ;;
    -n) DRY=1; shift ;;
    -h|--help) usage ;;
    *) REST+=("$1"); shift ;;
  esac
done

case "$PKG" in
  mtkclient-rs|mtkvdev|all) ;;
  *) echo "build.sh: unknown package '$PKG' (expected mtkclient-rs, mtkvdev or all)" >&2; exit 2 ;;
esac
case "$MODE" in
  debug|release) ;;
  *) echo "build.sh: unknown mode '$MODE' (expected debug or release)" >&2; exit 2 ;;
esac

if [ "$PKG" = "all" ]; then
  PKGS="mtkclient-rs mtkvdev"
else
  PKGS="$PKG"
fi

if [ -n "$TARGET" ] && [ "$DRY" = "0" ]; then
  if command -v rustup >/dev/null 2>&1; then
    echo "==> ensuring rustup target: $TARGET"
    rustup target add "$TARGET" \
      || echo "build.sh: warning: could not install target '$TARGET'; continuing (it may already be installed)" >&2
  else
    echo "build.sh: warning: rustup not found; assuming target '$TARGET' is installed" >&2
  fi
fi

HOST_TRIPLE="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
ART_EXT=""
case "${TARGET:-$HOST_TRIPLE}" in
  *windows*) ART_EXT=".exe" ;;
esac

STATUS=0
for P in $PKGS; do
  CMD=(cargo build -p "$P")
  [ -n "$TARGET" ] && CMD+=(--target "$TARGET")
  [ "$MODE" = "release" ] && CMD+=(--release)
  if [ ${#REST[@]} -gt 0 ]; then
    CMD+=("${REST[@]}")
  fi

  if [ "$DRY" = "1" ]; then
    echo "[dry-run] ${CMD[*]}"
    continue
  fi

  echo "==> ${CMD[*]}"
  "${CMD[@]}" || { STATUS=$?; break; }

  OUT_DIR="target"
  [ -n "$TARGET" ] && OUT_DIR="target/$TARGET"
  echo "    artifact: $OUT_DIR/$MODE/$P$ART_EXT"
done

exit $STATUS
