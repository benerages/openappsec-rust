#!/bin/bash
# Generate 1000 sequences of steps, without and with faults, and give them to the Go code. Each step has
# to get its answer, and a sequence that asks for 8 runs has to give the same answer in all of them.
# The numbers and the time of the oracle are in $OUT/generate.txt.
# The oracles are for x86_64 only.
set -euo pipefail
[ "$ARCH" = x86_64 ] || exit 0
work=$(mktemp -d)
tools/learnd-oracle/build.sh "$work/programs"
parts=$(nproc)

for faults in "" --faults; do
  name=steps$faults
  mkdir "$work/$name"
  # shellcheck disable=SC2086 # no argument if there are no faults
  "$BIN/oas-learnd-eval" generate --seed 1 --sequences 1000 $faults "$work/$name.jsonl"
  # no sequence depends on another one, so one oracle for each processor can run
  awk -F '[:,]' -v parts="$parts" -v to="$work/$name/" '{ print > (to $2 % parts ".steps") }' "$work/$name.jsonl"
  begin=$(date +%s)
  running=()
  for steps in "$work/$name"/*.steps; do
    "$work/programs/learning-oracle" < "$steps" > "${steps%.steps}.answers" &
    running+=($!)
  done
  for oracle in "${running[@]}"; do wait "$oracle"; done
  seconds=$(($(date +%s) - begin))
  echo "${name#steps}: $seconds seconds with $parts oracles, $(gzip -9c "$work/$name.jsonl" | wc -c) bytes packed" \
    | tee -a "$OUT/generate.txt"

  python3 -I - "$work/$name" << 'PYTHON' | tee -a "$OUT/generate.txt"
import collections
import json
import pathlib
import sys

ANSWERED = {"sync", "read", "never", "ln", "ln_sum"}
runs, windows, expected, found = {}, 0, set(), collections.Counter()
order = collections.defaultdict(set)
wrong = []
for path in pathlib.Path(sys.argv[1]).glob("*.steps"):
    with open(path, encoding="utf-8") as lines:
        for step in map(json.loads, lines):
            runs.setdefault(step["id"], 8)
            if "start" in step:
                runs[step["id"]] = step["start"].get("runs", 8)
            windows += "sync" in step
            if ANSWERED & step.keys():
                expected.add((step["id"], step["step"]))
for path in pathlib.Path(sys.argv[1]).glob("*.answers"):
    with open(path, encoding="utf-8") as lines:
        for line in map(json.loads, lines):
            place = line["id"], line["step"]
            found[place] += 1
            if line["runs"] != runs.get(line["id"]):
                wrong.append(f"sequence {place[0]} step {place[1]}: {line['runs']} runs")
            if len(line["answers"]) > 1:
                order[runs.get(line["id"])].add(line["id"])
                if line["runs"] == 8:
                    wrong.append(f"sequence {place[0]} step {place[1]}: depends on an order")
wrong += [f"sequence {id} step {step}: no answer" for id, step in sorted(expected - found.keys())]
wrong += [f"sequence {id} step {step}: not one answer line" for (id, step), count in found.items()
          if count != 1 or (id, step) not in expected]
print(f"  {len(runs)} sequences, {windows} windows, {len(expected)} answers")
for count, sequences in sorted(collections.Counter(runs.values()).items()):
    print(f"  {count} runs: {sequences} sequences, {len(order[count])} depend on an order")
print("\n".join(wrong[:50]))
sys.exit(1 if wrong or len(runs) != 1000 else 0)
PYTHON
done
