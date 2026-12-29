#!/usr/bin/env bash
# The steps of action.yml. Inputs arrive in the environment, so no text from a pull request becomes
# a part of a command.
set -euo pipefail

fail() {
  echo "::error::$1"
  exit 2
}

install() {
  npm install --global --no-fund --no-audit "@appthreat/chennai@$CHENNAI_VERSION" \
    '@appthreat/atom@^4.0.15' '@appthreat/atom-parsetools@^2.0.12'
  bash "$GITHUB_ACTION_PATH/scripts/setup.sh" --no-blint
  echo "$HOME/.local/bin" >> "$GITHUB_PATH"
}

# Print the place of a copy of a file that decides what is left out. In a pull request it comes from
# the target branch, because the pull request could hide its own findings with it.
trusted_copy() {
  local file=$1 copy
  copy="$RUNNER_TEMP/chennai-$(basename "$file")"
  if [ -n "$SCAN_BASE" ]; then
    git show "$SCAN_BASE:$file" > "$copy" 2>/dev/null || fail "$file is not in the target branch"
  else
    cp -- "$file" "$copy" || fail "$file does not exist"
  fi
  echo "$copy"
}

# Print the place of the threat model of the target branch, which decides what is left out as well.
# The file is empty when there is none.
threat_model() {
  local file copy="$RUNNER_TEMP/chennai-threat-model.md"
  for file in .chennai/threat-model.md .oss-scanner/threat_model.md; do
    if git -C "$SCAN_PATH" show "$SCAN_BASE:./$file" > "$copy" 2>/dev/null; then
      echo "$copy"
      return
    fi
  done
  : > "$copy"
  echo "$copy"
}

scan() {
  local chennai=${SCAN_EXECUTABLE:-chennai} out="$RUNNER_TEMP/chennai-scan" status=0 copy
  local args=("$SCAN_PATH" --reports-dir "$out" --export sarif)
  rm -rf "$out"
  if [ -n "$SCAN_BASE" ]; then
    git cat-file -e "$SCAN_BASE^{commit}" 2>/dev/null \
      || fail "The target branch is not in this checkout. Set fetch-depth: 0 for actions/checkout."
    if [ "$SCAN_CHANGED_ONLY" = true ]; then
      args+=(--since "$SCAN_BASE")
    fi
    args+=(--threat-model "$(threat_model)")
  fi
  if [ -n "$SCAN_BASELINE" ]; then
    copy=$(trusted_copy "$SCAN_BASELINE") || { echo "$copy"; exit 2; }
    args+=(--baseline "$copy")
  fi
  if [ -n "$SCAN_RULES" ]; then
    copy=$(trusted_copy "$SCAN_RULES") || { echo "$copy"; exit 2; }
    args+=(--rules "$copy")
  fi
  if [ -n "$SCAN_MIN_SEVERITY" ]; then args+=(--min-severity "$SCAN_MIN_SEVERITY"); fi
  if [ -n "$SCAN_FAIL_ON" ]; then args+=(--fail-on "$SCAN_FAIL_ON"); fi

  "$chennai" scan "${args[@]}" > /dev/null || status=$?
  [ -f "$out/report.sarif" ] || fail "The scan wrote no report. Its messages are above."

  # Code scanning would raise an alert for a finding that somebody has dismissed.
  jq '.runs[].results |= map(select(has("suppressions") | not))' "$out/report.sarif" > "$out/upload.sarif"
  {
    echo "status=$status"
    echo "sarif=$out/upload.sarif"
    echo "report=$out/report.json"
    echo "findings=$(jq '[.findings[] | select(.asserted)] | length' "$out/report.json")"
  } >> "$GITHUB_OUTPUT"
  # A summary holds 1 MiB at most.
  head -c 900000 "$out/report.md" >> "$GITHUB_STEP_SUMMARY"
}

result() {
  case "$SCAN_STATUS" in
    0) ;;
    1) echo "::error::There are findings with the severity $SCAN_FAIL_ON or above. Nobody has reviewed them yet."; exit 1 ;;
    *) fail "The code, or a part of it, was not analyzed. The summary of the job says why." ;;
  esac
}

case "${1:-}" in
  install | scan | result) "$1" ;;
  *) echo "usage: $0 install|scan|result" >&2; exit 2 ;;
esac
