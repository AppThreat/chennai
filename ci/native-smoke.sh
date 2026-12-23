#!/usr/bin/env bash
# Compare a native chennai-engine with the JVM stage on the fixtures in ci/smoke.
#
# Both engines get the same requests: every command, query kind, detail kind and algorithm,
# enrichment with a BOM, and the eval, complete and expression flows that a native engine runs on
# a JVM. The script fails when a reply differs, when a request does not succeed or fail as
# expected, or when an engine reports a missing native-image registration.
#
# usage: bash ci/native-smoke.sh <native engine> [<staged engine script>]
#   The stage defaults to engine/target/universal/stage/bin/chennai-engine (sbt stage).
#   A Java 23 or later must be found by the native engine (CHENNAI_JAVA_HOME, JAVA_HOME or PATH).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
NATIVE="${1:?usage: bash ci/native-smoke.sh <native engine> [<staged engine script>]}"
STAGE="${2:-${SCRIPT_DIR}/../engine/target/universal/stage/bin/chennai-engine}"
PYTHON="$(command -v python3 || command -v python)"

exec "${PYTHON}" "${SCRIPT_DIR}/native_smoke.py" compare --native "${NATIVE}" --jvm "${STAGE}"
