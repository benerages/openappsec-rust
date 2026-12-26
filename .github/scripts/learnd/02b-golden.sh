#!/bin/bash
# Make the inputs of the golden files again, and ask the public Go code and the released images of the
# services for the answers. Both have to be the ones in crates/oas-learnd-eval/tests/golden; the README
# there says what is in which file. What is not the same is in $OUT/golden, in the form of the stored files.
# The oracles and the images are for x86_64 only.
set -euo pipefail
[ "$ARCH" = x86_64 ] || exit 0
golden=crates/oas-learnd-eval/tests/golden
oracle=tools/learnd-oracle
work=$(mktemp -d)
mkdir -p "$OUT/golden"
"$oracle/build.sh" "$work/programs"
failed=0

python3 -I "$oracle/golden/operations.py" > "$work/01-operations.steps.jsonl"
"$BIN/oas-learnd-eval" generate --seed 1 --sequences 500 "$work/02-mixed.steps.jsonl"
"$BIN/oas-learnd-eval" generate --seed 2 --sequences 1200 --faults "$work/all.jsonl"
python3 -I "$oracle/golden/faults.py" 100 < "$work/all.jsonl" > "$work/03-faults.steps.jsonl"
rm "$work/all.jsonl"
python3 -I "$oracle/golden/cases.py" > "$work/04-tuning.cases.jsonl"
python3 -I "$oracle/golden/requests.py" > "$work/05-http.requests.jsonl"

keep() { # file, name of the stored file
  gzip -9nc "$1" > "$OUT/golden/$2"
}
same() { # number and name of the files
  local stored=$golden/$1.answers.jsonl.gz new=$work/answers/$1.answers.jsonl
  if [ "$1" = 05-http ]; then
    # the bytes count, as in an answer to an agent
    zcat "$stored" | diff - "$new" && echo "$stored: $(wc -l < "$new") answers, 0 different"
  else
    python3 -I "$oracle/compare.py" "$stored" "$new"
  fi
}

mkdir "$work/answers"
for input in "$work"/*.jsonl; do
  file=$(basename "$input")
  number=${file%%.*}
  answers=$work/answers/$number.answers.jsonl
  case $file in
    *.steps.*) "$work/programs/learning-oracle" < "$input" > "$answers" ;;
    *.cases.*) "$work/programs/tuning-oracle" < "$input" > "$answers" ;;
    *) python3 "$oracle/golden/requests.py" ask "$input" "$answers" ;;
  esac
  if [ "$number" = 01-operations ]; then
    python3 -I "$oracle/golden/operations.py" check "$answers" || failed=1
  fi
  if ! [ -e "$golden/$file.gz" ] || ! zcat "$golden/$file.gz" | cmp - "$input"; then
    echo "$file is not the stored file"
    keep "$input" "$file.gz"
    keep "$answers" "$number.answers.jsonl.gz"
    failed=1
  elif ! same "$number"; then
    keep "$answers" "$number.answers.jsonl.gz"
    failed=1
  fi
done
ls -l "$OUT/golden"
exit "$failed"
