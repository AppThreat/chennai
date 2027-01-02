#!/usr/bin/env bash
# Build the program that `chennai fuzz` runs inside its containers, for both processors that Linux
# containers have. It is static, so it runs in every image, and needs no C compiler: Rust brings the
# linker and the C library. The result goes to fuzz-runner/dist, where the build of tui/ finds it.
set -euo pipefail

cd "$(dirname "$0")/../fuzz-runner"
mkdir -p dist
# Git for Windows has a program of its own named link, which stands before the linker of Visual Studio.
if [ -n "${VCToolsInstallDir:-}" ]; then
  PATH="$(cygpath -u "$VCToolsInstallDir")/bin/Hostx64/x64:$PATH"
fi
for processor in x86_64 aarch64; do
  target="$processor-unknown-linux-musl"
  rustup target add "$target" > /dev/null
  variable="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER"
  env "$variable=rust-lld" cargo build --release --locked --target "$target"
  cp "target/$target/release/chennai-fuzz-runner" "dist/chennai-fuzz-runner-$processor"
done
# The build of tui/ looks for the new files only when its script changed.
touch ../tui/build.rs
ls -l dist
