#!/usr/bin/env bash
# Build spora-ffi for Apple platforms and emit a universal static library plus
# generated Swift bindings, staged into the sibling macOS client repo.
#
# Counterpart to build-ffi.sh (Android). Produces:
#   <OUT>/lib/libspora_ffi.a                 universal (arm64 + x86_64) staticlib
#   <OUT>/Sources/SporaFFI/spora_ffi.swift   generated Swift API
#   <OUT>/include/spora_ffiFFI.h             C header
#   <OUT>/include/module.modulemap           clang modulemap for the header
#
# Usage: ./build-ffi-apple.sh [--debug] [--ios]
#   --ios also builds <OUT>/lib-ios (device) and <OUT>/lib-ios-sim (arm64
#   simulator) for the iPhone app
# Env:   SPORA_MAC_OUT (default: ../spora-mac/rust-out)
set -euo pipefail

cd "$(dirname "$0")"

PROFILE="release"
IOS=0
CARGO_PROFILE_FLAG="--release"
for arg in "$@"; do
  case "$arg" in
    --debug) PROFILE="debug"; CARGO_PROFILE_FLAG="" ;;
    --ios) IOS=1 ;;
    *) echo "unknown arg: $arg" >&2; exit 2 ;;
  esac
done

# The oldest macOS the client supports (spora-mac's project.yml
# deploymentTarget). rustc and the C that cc builds (ring, sqlite) target it
# instead of the SDK's own version, so the library loads wherever the app
# does; without it the C objects require the build machine's macOS.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

OUT="${SPORA_MAC_OUT:-../spora-mac/rust-out}"
MAC_TARGETS=("aarch64-apple-darwin" "x86_64-apple-darwin")
LIB="libspora_ffi.a"

echo "==> Building spora-ffi staticlib for: ${MAC_TARGETS[*]} ($PROFILE)"
for t in "${MAC_TARGETS[@]}"; do
  rustup target add "$t" >/dev/null 2>&1 || true
  cargo build -p spora-ffi --lib $CARGO_PROFILE_FLAG --target "$t"
done

mkdir -p "$OUT/lib" "$OUT/include" "$OUT/Sources/SporaFFI"

echo "==> Creating universal static library"
lipo -create \
  "target/aarch64-apple-darwin/$PROFILE/$LIB" \
  "target/x86_64-apple-darwin/$PROFILE/$LIB" \
  -output "$OUT/lib/$LIB"
lipo -info "$OUT/lib/$LIB"

if [ "$IOS" = 1 ]; then
  # The iPhone app: one library per SDK (a device and a simulator slice of
  # the same architecture cannot share a fat file), beside the Mac's.
  export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"
  echo "==> Building spora-ffi staticlib for iOS ($PROFILE)"
  for pair in "aarch64-apple-ios:lib-ios" "aarch64-apple-ios-sim:lib-ios-sim"; do
    t="${pair%%:*}"; dir="${pair##*:}"
    rustup target add "$t" >/dev/null 2>&1 || true
    cargo build -p spora-ffi --lib $CARGO_PROFILE_FLAG --target "$t"
    mkdir -p "$OUT/$dir"
    cp "target/$t/$PROFILE/$LIB" "$OUT/$dir/$LIB"
  done
fi

echo "==> Generating Swift bindings"
# uniffi-bindgen reads metadata from a built library. Use the host-arch dylib
# (cdylib) which the crate also emits.
HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  arm64) HOST_TARGET="aarch64-apple-darwin" ;;
  x86_64) HOST_TARGET="x86_64-apple-darwin" ;;
  *) echo "unsupported host arch: $HOST_ARCH" >&2; exit 1 ;;
esac
HOST_DYLIB="target/$HOST_TARGET/$PROFILE/libspora_ffi.dylib"

GEN_TMP="$(mktemp -d)"
trap 'rm -rf "$GEN_TMP"' EXIT
cargo run -p spora-ffi --bin uniffi-bindgen $CARGO_PROFILE_FLAG --target "$HOST_TARGET" -- \
  generate --library "$HOST_DYLIB" --language swift --out-dir "$GEN_TMP"

# Stage generated files. UniFFI emits <ns>.swift, <ns>FFI.h, <ns>FFI.modulemap.
cp "$GEN_TMP/spora_ffi.swift" "$OUT/Sources/SporaFFI/spora_ffi.swift"
cp "$GEN_TMP/spora_ffiFFI.h" "$OUT/include/spora_ffiFFI.h"
# Normalize the modulemap name so SwiftPM/Xcode find it as `module.modulemap`.
if [ -f "$GEN_TMP/spora_ffiFFI.modulemap" ]; then
  cp "$GEN_TMP/spora_ffiFFI.modulemap" "$OUT/include/module.modulemap"
elif [ -f "$GEN_TMP/module.modulemap" ]; then
  cp "$GEN_TMP/module.modulemap" "$OUT/include/module.modulemap"
fi

echo "==> Done. Staged into $OUT"
ls -R "$OUT"
