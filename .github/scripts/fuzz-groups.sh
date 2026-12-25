#!/bin/sh
# Usage: fuzz-groups.sh JOBS
# Prints the matrix for the fuzz jobs: groups=[{"name":"...","targets":"a b"}]. Every file in
# fuzz/fuzz_targets is in one group. With 0 jobs, each target has a group of its own.
set -eu

cd "$(dirname "$0")/../../fuzz/fuzz_targets"
ls -- *.rs | jq -Rsc --argjson jobs "$1" '
  split("\n") | map(select(. != "") | rtrimstr(".rs")) as $targets
  | if $jobs == 0 then $targets | map({name: ., targets: .})
    else [range($jobs) as $job
      | {name: "\($job + 1) of \($jobs)",
         targets: [range($job; $targets | length; $jobs) as $at | $targets[$at]] | join(" ")}
      | select(.targets != "")]
    end
  | if length == 0 then error("there are no targets") else "groups=\(tojson)" end' -r
