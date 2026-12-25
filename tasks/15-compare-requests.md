Task 15: compare whole requests. Branch p2/15-compare-requests.
Files: crates/oas-eval/src/{requests,oracle,compare_requests,judge,policy,learned,main}.rs; crates/oas-eval/src/request_rules.rs and request_rules/{deep,request}.rs, only as said below; new crates/oas-eval/tests/{requests,compare_requests,judge}.rs; README.md, only a new section on the new commands. The other files in request_rules belong to other tasks.
Rules: docs/behaviour/request.md, "Comparison format"; docs/differences/README.md; testdata/README.md for the files request*.

The engine is not complete yet: Model::load gives an error and inspecting gives no result. So keep the comparison apart from the engine: a pure function takes the answer of C++ and a recorded result of Rust and gives a RequestResult. The tests use short lines written by hand. `compare_request` records with a Trace and calls it. A comparison of the golden requests comes with a later task; here only test that every line of request, request_policy, request_learned and of policy.json and learned.json can be read.
Interfaces:
- `enum Level { Values, Scans, Scores, Best, Stage2, Verdict }`
- `enum RequestResult { Equal, Explained(BTreeSet<&'static str>), Differs { first: Level, at: usize }, NearThreshold, OverALimit(LimitKind), Unusable }`
- `compare_request(case: &RequestCase, cpp: &OracleRequest, allowed: &Allowed, model: &Model) -> RequestResult`
- TestPolicy implements FieldExceptions and has `for_request(&RequestHead) -> RequestExceptions`; TestLearned implements Learned.
- request_rules::explain(&RequestDifference, &Allowed) -> BTreeSet<&'static str> calls `explain` of the modules deep and request. These get such a function that gives an empty set, marked `// Stub: task 22` and `// Stub: task 23`. No rule is written here.
Reading: unknown fields and wrong types are an error. The command needs the first line with `"tool"` and refuses another SHA-256 of waap.data. The golden files have no such line, so the library also reads answers without it. `kind` is scanned, cookie-skipped or fixed; `split` is null, sem or pipe; `limits.head` and `limits.body` are drop, inspect, accept or null. `stage2.head` can be null too. `header_errors` is a number that can be missing, which means 0. `notes` are for people and are not compared.
Explained: as in request.md, all three conditions. Only for score-key-nul may a score be higher. RequestResult is never Equal or Explained if a limit was hit.
NearThreshold: the threat or a verdict differs, all levels before it are equal, and the final scores of both sides are within 1e-9 of the same limit 1, 3 or 6, relative to that limit. It is counted on its own and is no error.

Commands, in main.rs with the exit codes of `compare` (0 to 4):
- `request-cases CASES OUT` turns cases of the corpus into request lines: body parts of 65,536 bytes, repeated requests removed and counted, a URI over 32,768 or headers over 102,400 bytes set aside and counted. `--held-out FILE` writes the held-out tenth there and leaves it out of OUT.
- `compare-requests --oracle A --cases C --allow D --model M [--policy P] [--learned L] [--stage all|values|scans|scores|stage2] [--replay scans|scores]`. `--stage` compares up to this level. `--replay` gives the inputs that C++ recorded to that step alone.
- `apply-cases ORACLE OUT` writes the distinct inputs of the scans in the form of the golden cases `apply`.
- `judge --cases C --model M --switch NAME=VALUE --confidence critical|high|medium --state fresh|sequence` runs Rust alone and prints the blocked requests of each class, the ids whose verdict the switch changes, and the CPU time. An unknown name or value of a switch is an error that lists the known ones. The names are the fields of `Switches`, the values the names of their variants, both with `-` between words and in small letters. `overlapping` of long-values takes its number of bytes after a colon, as in `long-values=overlapping:64`.
Step 1, tests:
- the_first_level_that_differs_is_named; keywords_are_compared_without_order_but_with_repeats; scores_within_1e_9_are_equal; a_final_score_next_to_3_is_near_a_threshold.
- an_oracle_error_is_unusable_never_equal; more_than_1_in_10000_unusable_fails_the_run; errors_in_header_checks_do_not_make_a_request_unusable.
- old_blocks_and_a_limit_is_counted_on_its_own; new_blocks_old_passes_is_counted_for_each_class; old_blocks_new_passes_is_counted_for_each_confidence; a_limit_is_never_equal.
- an_explained_difference_with_a_changed_verdict_is_not_explained; different_waap_data_is_refused.
- For judge.rs, the counting is a pure function too: it takes the class, the id and the two verdicts of each request and gives the numbers for each class and the ids that change. tests/judge.rs tests this function with verdicts written by hand, and the reading of `--switch`. The tests above that say "is_counted" use a summary type in compare_requests.rs that takes one result after the other.
- parts_of_a_long_value_are_joined: C++ records a value from 16,384 bytes on in consecutive parts with the same location and name. They count as one value. This needs no entry.
- the_held_out_part_is_the_same_on_every_run: a request is held out if the SHA-256 of its site and id, as a number, divided by 10 leaves 0.
Step 2: see them fail with `cargo test -p oas-eval --test requests --test compare_requests --test judge`, then implement. A run that ends early, or in which more than 1 in 10,000 requests is unusable, is incomplete: exit code 2. "Old" is C++ and "new" is Rust in the names of the tests.
There is no new golden file, no entry in docs/differences and no fuzz target.
Shared lists: add nothing to `KNOWN`, lib.rs or Cargo.toml. In request_rules.rs add only `explain`; `ids()` is complete. Remove `use sha2 as _` and `use oas_learn as _`.
One commit: "Compare whole requests with the C++ agent".
