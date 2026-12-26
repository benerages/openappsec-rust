#!/bin/bash
# Run the oracles with the recorded steps and cases, and compare the answers with the recorded ones.
#   check.sh <directory with learning-oracle and tuning-oracle> [directory with NN-name.steps.jsonl or .cases.jsonl]...
# Without a directory: small/, written by hand, and texts/, the examples of docs/learnd/behaviour.
# With OUT set, the answers are kept there.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
programs=$1
shift
for program in learning-oracle tuning-oracle; do
  test -x "$programs/$program" || { echo "$programs/$program is missing, see build.sh"; exit 1; }
done
[ $# -gt 0 ] || set -- "$here/small" "$here/texts"
answers=${OUT:-$(mktemp -d)}
failed=0
checked=0
for directory in "$@"; do
  before=$checked
  for file in "$directory"/*.steps.jsonl "$directory"/*.cases.jsonl; do
    [ -e "$file" ] || continue
    name=$(basename "$file" .jsonl)
    case $name in *.steps) program=learning-oracle ;; *) program=tuning-oracle ;; esac
    "$programs/$program" < "$file" > "$answers/${name%.*}.answers.jsonl"
    python3 -I "$here/compare.py" "${file%.*.jsonl}.answers.jsonl" "$answers/${name%.*}.answers.jsonl" || failed=1
    checked=$((checked + 1))
  done
  [ "$checked" -gt "$before" ] || { echo "$directory has no steps and no cases"; failed=1; }
done
exit "$failed"
