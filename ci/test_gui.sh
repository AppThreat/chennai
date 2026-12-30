#!/usr/bin/env bash
# Run the tests of the desktop program for TARGET on a machine with a small disk.
#
#   ci/test_gui.sh TARGET
#
# Every file of tests is a program that holds the whole window and takes about 300 MB, and cargo
# builds all of them before it runs the first. Here each is built, run and removed before the next.
set -uo pipefail
cd "$(dirname "$0")/../gui" || exit 1
target=$1
failed=()

run() {
  echo "::group::$*"
  cargo test --no-fail-fast --locked --target "$target" "$@" || failed+=("$*")
  echo "::endgroup::"
}

run --lib --bins
for file in tests/*.rs tests/*/main.rs; do
  case "$file" in
    */main.rs) name=$(basename "$(dirname "$file")") ;;
    *) name=$(basename "$file" .rs) ;;
  esac
  run --test "$name"
  rm -f "target/$target/debug/build/chennai-gui"/*/out/"$name"-*
done
run --doc

df -h .
if [ ${#failed[@]} -gt 0 ]; then
  echo "::error::These tests failed: $(printf '%s; ' "${failed[@]}")"
  exit 1
fi
