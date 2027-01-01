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

# The official image in which a target of this language is built and run.
image_for() {
  case "$1" in
    go) echo golang:1.27 ;;
    rust) echo rust:1.101 ;;
    c) echo gcc:15 ;;
    javascript) echo node:26 ;;
  esac
}

# Run the fuzz targets that are in the repository. None is written here, because a person has to read
# a harness before it runs. The ones of a pull request run in a container without a network, like all.
fuzz() {
  local chennai=${SCAN_EXECUTABLE:-chennai} out="$RUNNER_TEMP/chennai-fuzz" status=0
  local args=(--no-analysis --all --json) name language image each ran=0 count=0 code found
  [[ "$FUZZ_SECONDS" =~ ^[1-9][0-9]{0,4}$ ]] || fail "fuzz-seconds has to be a number of seconds"
  rm -rf "$out"
  mkdir -p "$out"
  if [ -n "$SCAN_BASE" ] && [ "$SCAN_CHANGED_ONLY" = true ]; then args+=(--since "$SCAN_BASE"); fi
  "$chennai" fuzz targets "$SCAN_PATH" "${args[@]}" > "$out/targets.json" || fail "The fuzz targets could not be listed."
  jq -r '.targets[] | select(.ready and (.cannot == null)) | [.name, .language] | @tsv' "$out/targets.json" > "$out/ready"
  count=$(wc -l < "$out/ready")
  if [ "$count" -eq 0 ]; then
    printf '\n## Fuzzing\n\nNo target was run: none that is in the repository reads code that changed.\n' >> "$GITHUB_STEP_SUMMARY"
    echo "status=0" >> "$GITHUB_OUTPUT"
    return
  fi
  # Less than 20 seconds for a target finds little, so the last ones are left out and named instead.
  each=$((FUZZ_SECONDS / count))
  if [ "$each" -lt 20 ]; then each=$((FUZZ_SECONDS < 20 ? FUZZ_SECONDS : 20)); fi
  while IFS=$'\t' read -r name language; do
    if [ $((ran * each + each)) -gt "$FUZZ_SECONDS" ]; then
      # shellcheck disable=SC2016 # The backticks are Markdown.
      printf '\nThe target `%s` was not run, because fuzz-seconds was used up.\n' "$name" >> "$GITHUB_STEP_SUMMARY"
      continue
    fi
    ran=$((ran + 1))
    image=${FUZZ_IMAGE:-$(image_for "$language")}
    args=(--path "$SCAN_PATH" --allow-fuzz --accept-harness --time "$each" --reports-dir "$out/$name" --export sarif)
    if [ -n "$image" ]; then args+=(--image "$image"); fi
    if [ -n "$SCAN_FAIL_ON" ]; then args+=(--fail-on "$SCAN_FAIL_ON"); fi
    code=0
    "$chennai" fuzz run "$name" "${args[@]}" < /dev/null > "$out/$name.txt" || code=$?
    if [ "$code" -gt "$status" ]; then status=$code; fi
    # shellcheck disable=SC2016 # The backticks are Markdown.
    { printf '\n## Fuzzing %s\n\n```\n' "$name"; head -c 50000 "$out/$name.txt" | sed 's/```/` ` `/g'; printf '\n```\n'; } >> "$GITHUB_STEP_SUMMARY"
    found="$out/$name/report.sarif"
    # Code scanning takes one file for each category, so the results join those of the scan.
    if [ -f "$found" ] && [ -f "$RUNNER_TEMP/chennai-scan/upload.sarif" ]; then
      jq --slurpfile more "$found" '
        $more[0].runs[0] as $run
        | .runs[0].tool.driver.rules = ((.runs[0].tool.driver.rules // []) + ($run.tool.driver.rules // []) | unique_by(.id))
        | .runs[0].results = ([.runs[0].results[], ($run.results[] | select(has("suppressions") | not))] | map(del(.ruleIndex)))
        ' "$RUNNER_TEMP/chennai-scan/upload.sarif" > "$out/joined.sarif"
      mv "$out/joined.sarif" "$RUNNER_TEMP/chennai-scan/upload.sarif"
    fi
  done < "$out/ready"
  echo "status=$status" >> "$GITHUB_OUTPUT"
}

result() {
  case "$SCAN_STATUS" in
    0) ;;
    1) echo "::error::There are findings with the severity $SCAN_FAIL_ON or above. Nobody has reviewed them yet."; exit 1 ;;
    *) fail "The code, or a part of it, was not analyzed. The summary of the job says why." ;;
  esac
  case "${FUZZ_STATUS:-0}" in
    0) ;;
    1) echo "::error::Fuzzing found a failure with the severity $SCAN_FAIL_ON or above. The summary of the job has it."; exit 1 ;;
    *) fail "A fuzz target could not be run or did not read its valid files. The summary and the log say why." ;;
  esac
}

case "${1:-}" in
  install | scan | fuzz | result) "$1" ;;
  *) echo "usage: $0 install|scan|fuzz|result" >&2; exit 2 ;;
esac
