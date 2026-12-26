#!/bin/bash
# Let the Go code of SmartSync read the files that oas-learn-core writes. The files come from the recorded
# `read` steps of tools/learnd-oracle/texts and of the golden files, if there are any.
# The oracles are for x86_64 only.
set -euo pipefail
[ "$ARCH" = x86_64 ] || exit 0
oracle=tools/learnd-oracle
programs=$(mktemp -d)
"$oracle/build.sh" "$programs"
failed=0
checked=0
for steps in "$oracle"/texts/05-files.steps.jsonl crates/oas-learnd-eval/tests/golden/*.steps.jsonl.gz; do
  [ -e "$steps" ] || continue
  name=$(basename "$steps")
  name=${name%%.steps.*}
  echo "$name:"
  cargo run --quiet --locked --release -p oas-learn-core --example rewrite -- \
    "$steps" "${steps/.steps./.answers.}" "$OUT/$name"
  # golden files can have no `read` steps
  [ -s "$OUT/$name.steps.jsonl" ] || continue
  "$programs/learning-oracle" < "$OUT/$name.steps.jsonl" > "$OUT/$name.go.jsonl"
  python3 -I "$oracle/compare.py" "$OUT/$name.answers.jsonl" "$OUT/$name.go.jsonl" || failed=1
  checked=$((checked + 1))
done
[ "$checked" -gt 0 ] || { echo "no file was compared"; failed=1; }
exit "$failed"
