Task 19: the verdict of a request and the state behind it. Branch p2/19-verdict.
Files: crates/oas-engine/src/{stage2,verdict}.rs; crates/oas-learn/src/{lib,state,reputation,fp,process}.rs; new crates/oas-engine/tests/{stage2,verdict}.rs; new crates/oas-learn/tests/state.rs; new crates/oas-eval/tests/golden_stage2.rs; new docs/differences/verdict.md; crates/oas-eval/src/request_rules/verdict.rs; docs/behaviour/verdict.md.
Rules: docs/behaviour/verdict.md; "Numbers" in score.md; testdata/README.md on `stage2`.
Interfaces, as in the stubs:
- `step(view: &mut ReputationView, event: &StateEvent) -> Standing`, the only place with this arithmetic
- `evaluate(state: &dyn Reputation, evidence: &Evidence<'_>, rules: &Rules, exceptions: &RequestExceptions, phase: Phase) -> (Verdict, Effects)`
- `AssetState::new() -> Self`, `impl Reputation for AssetState` with `view`, `fp_scores` and `seen`, `commit(state: &mut AssetState, effects: &Effects)`
- `process(state, engine, client, head, body, rules, exceptions, commit, trace) -> Processed`, with the types of process.rs
Keep both switch comments: `WhenIncomplete::Block` acts like `Report`, `CommitMode::Once` like `Twice`.

What the text does not say yet; add it to verdict.md:
- An event does not take the mark for the cleanup away. An entry goes at the second cleanup after it was made, also if it was used in between.
- The cleanup is looked at once before an event. The first of the two updates for `Attack` can pass a multiple of 200,000 without one.
- If step 2 of "Decision" is left out, all numbers of the verdict are 0.

Step 1, tests with a relative tolerance of 1e-9:
- All rows of "Examples" and of the examples for `fp_factor` and `cd`, `commit` after each `evaluate`. Among them: a new clean client has 4.37 and 61.992; score 5.0, `url_param`, `a` `b` gives the final score 7.5557664, then 7.749504; 100 clean requests, then 4.0, `url_param`, `a` give 2.51, 32.19264 and 5.52982464; the state after 200 clean ones has the mean 43.804773333333294 and the variance 155.72814436195583.
- A new client with one word in a header: 2.5 blocks only with Medium, 3.0 with High and Medium, 8.0 with all three.
- evaluate_twice_gives_the_same; evaluate_and_commit_have_the_same_numbers: after commit, `view` has the mean and the variance of the verdict, for random sequences.
- effects_of_two_requests_can_be_applied_in_any_order: `legit`, `missed` and the counters are equal for both orders, `attacks` within 1e-9. Mean and variance are within 1e-9 only if the two requests share neither source nor user agent, so test them only then, and without a cleanup in between.
- an_entry_is_removed_at_the_second_cleanup; view_shows_the_state_after_a_cleanup.
- A test for each step of "Decision": reject_wins_over_accept, off_gives_no_events, a_reject_without_a_threat_is_info, log and force_log. LearnScore comes in `Final` or with a block, and learn_score_is_returned_and_not_applied.
- a_request_over_a_limit_is_never_clean (its event is Observed), and it is reported with `complete` false.
- pairs_are_no_joined_texts: `a` and `bc` is another key than `ab` and `c`; any bytes can stand in a key.
- the_maps_hold_at_most_100000_entries (bounded-state): the three maps of clients, the two of counters, and the pairs that were seen. The entry that was made first makes room. A client that was removed is new again.
Step 2: see them fail with `cargo test -p oas-engine --test stage2 --test verdict` and `cargo test -p oas-learn`, then implement. `erf` and `sqrt` come from libm. `evaluate` calls `step` on a copy of the view, `commit` on the state. A changed state between the two is normal: `commit` applies the event to the newer one.
- `view` and `fp_scores` take the same time for a small and a large state. So keep the sum of `legit` over the pairs, and do not compute the mean from all entries.
- "All stored scores are computed again" every 20th time must not visit all keys each time. For example, keep for each key the counters as they were at the last computation and its number. A test counts the visited entries for many events on full maps.
- process: judge after the head with `Inspection::best`, commit, stop if this blocks; else examine the body, judge the report with `Phase::Final`, commit. `complete` is false if a gap has `Reason::Limit`. The URI is `normalise_uri(head.uri)`; task 18 writes that function.
- Inspection is a stub still, and a Model needs task 18. So put the order of these steps into a private function that gets the findings, and test it in `mod tests` of process.rs with findings written by hand: a_block_after_the_head_ends_the_request (`last` is None, the body is not examined), a_clean_request_counts_twice.
Step 3: golden_stage2.rs: 200 sequences with 3,742 events and 510,884 runs of `evaluate` and `commit`, a new state for each sequence. The longest has 399,023 runs and two cleanups. `repeat` says how often an event comes; compare after the last one: `final`, `reputation` (`relative`), `absolute`, `fp_factor`, `class` (0 for Unknown or no `Classified`, 1, 3), `mean` and `variance`. An empty location is a request without a finding. `param` and `uri` are the names as they are. 0 differences.
Entry in verdict.md of docs/differences: bounded-state, no consent needed; add it to IDS in request_rules/verdict.rs. The golden file never fills a map, so only your own test shows this entry. It also never reaches the 20th count of a URI and name, so test that computation with the numbers for `fp_factor` in the text: give `commit` 20 and 40 events `Classified` written by hand, with FalsePositive and `count` true, for one URI and name.
Speed: in place of 1 MiB of input, fill all maps and measure one `evaluate` and one `commit`, also with a cleanup. Keep each below 50 ms and name the slowest.
There is no fuzz target; the random sequences take its place.
Shared lists: none. Do not change compare.rs, request_rules.rs, lib.rs of the engine or Cargo.toml.
One commit: "Judge a request without changing any state".
