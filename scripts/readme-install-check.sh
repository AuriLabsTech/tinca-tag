#!/usr/bin/env bash
# Types the README's install steps the way a reader would, then checks the command runs.
#
# Usage: bash scripts/readme-install-check.sh README.md
#
# Runs every fenced block that follows a `<!-- install-check -->` line, in README order.
# Each block runs in a fresh interactive shell, as if the reader opened a new terminal,
# so a PATH change made by one step is seen only from the next. Ends with
# `tinca-tag --help` in a fresh shell; any failing line fails the check.
# Meant for a throwaway container: it really installs what the README says.
set -uo pipefail
readme=${1:?usage: readme-install-check.sh README.md}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

# One file per marked block: step-1, step-2, ... with the list indent stripped. Only a
# fence right after the marker (blank lines aside) counts, so text between them is an
# error instead of arming whatever block comes later.
awk -v dir="$dir" '
  /<!-- install-check -->/ { armed = 1; next }
  armed && !inside && /^[[:space:]]*$/ { next }
  armed && /^[[:space:]]*```/ {
    if (inside) { inside = 0; armed = 0; close(file); next }
    inside = 1; file = sprintf("%s/step-%d", dir, ++n); printf "" > file; next
  }
  armed && !inside {
    printf "readme-install-check: line %d: <!-- install-check --> is not followed by a code block\n", NR > "/dev/stderr"
    exit 2
  }
  inside { sub(/^[[:space:]]+/, ""); print > file }
' "$readme" || exit 2

count=$(find "$dir" -name 'step-*' | wc -l | tr -d ' ')
if [ "$count" -eq 0 ]; then
  echo "readme-install-check: no <!-- install-check --> blocks in $readme" >&2
  exit 2
fi

run() {  # run <label> <script>: a fresh interactive shell, stopping at the first failure
  echo "::group::$1"
  printf '%s\n' "$2"
  bash -ic "set -e
$2"
  local status=$?
  echo "::endgroup::"
  if [ "$status" -ne 0 ]; then
    echo "readme-install-check: $1 failed (exit $status)" >&2
    exit 1
  fi
}

for n in $(seq 1 "$count"); do
  run "README install block $n" "$(cat "$dir/step-$n")"
done
run "tinca-tag --help in a new terminal" "tinca-tag --help"
echo "readme-install-check: $count blocks ran, tinca-tag runs"
