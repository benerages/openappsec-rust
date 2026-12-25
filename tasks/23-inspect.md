Task 23: inspect a whole request. Branch p2/23-inspect. Tasks 21 and 22 are merged.
Files:
- crates/oas-engine/src/{inspect,uri,headers,scanner,best,trace}.rs, in src/lib.rs only `pub use uri::uri_parts`, `Evidence` and `learn_score` in src/verdict.rs; tests/{inspect,uri,headers}.rs (new), tests/verdict.rs
- crates/oas-learn/src/process.rs, tests/state.rs
- crates/oas-eval/src/{compare_requests,policy,judge}.rs, the help text in src/main.rs, src/request_rules/{deep,request}.rs, tests/golden_request.rs (new), tests/compare_requests.rs, the constructor in tests/golden_stage2.rs
- docs/behaviour/{request,verdict}.md, new docs/differences/request.md, README.md ("Compare whole requests"), one step in .github/workflows/ci.yml
Rules: docs/behaviour/request.md; for its parts deep.md, scan.md, score.md, base64.md, header.md, verdict.md.
Interfaces, as in the stubs:
- `Inspection::head(engine: &'a Engine<'a>, head: &RequestHead<'_>, trace: &'a mut T) -> Self`, `best(&self) -> Option<&Finding>`, `gaps(&self) -> &[Gap]`, `body(&mut self, part: &[u8])`, `finish(self) -> Report`, and `inspect(engine: &Engine<'_>, head: &RequestHead<'_>, body: &[u8]) -> Report`. All types of types.rs stay.
- `uri_parts(uri: &[u8]) -> (&[u8], Option<(&[u8], u8)>)` in uri.rs: base, rest and separator.
- Call `Deep`, `scan`, `score_field`, `filter_key`, `Signatures::{header_is_clean, name_is_harmless, without_agent_prefix}`, `ContentTypeHeader::parse`, `base64::{align, replace}`. Learned types reach `Deep` through a private adapter from `Learned` to `LearnedTypes`, which makes the key with `filter_key`.
Changes that this task makes:
- `Trace::content(&mut self, location: Location, name: &[u8], what: Skipped, rescan: bool)`, empty by default, for skipped content. The recorder in compare_requests.rs makes a value of it: the name with `PDF`, `BinaryFileSkip` or `SENSOR_DATA` at its end, no bytes, one scan without findings. So it stands in the order of the values, as in C++.
- An exception for the whole request can name a parameter of the body, which is known only after the body was examined. So `process` takes `exceptions: &mut dyn FnMut(Phase) -> RequestExceptions` in place of `&RequestExceptions` and calls it once before each of its judgements. `for_request` in crates/oas-eval/src/policy.rs gets the names and values of the body for the second one, collected through the trace; the first one sees only the head. An exception that accepts because of the head counts at the end too. Say this in verdict.md. Test: a_request_exception_can_name_a_parameter_of_the_body, for reject and for accept.
- `Evidence` gets `any_score: bool`. process.rs sets it from the engine. With it, `LearnScore` has the reputation 10. Correct the sentence in verdict.md that leaves this to the caller.

What request.md does not say yet; add it:
- `uri_parts` looks for `?` and `;` only up to the first NUL byte (id 3058). A rest that begins with a NUL byte is examined like any other: entry `query-nul`.
- The name that step 7 tests and scans is the key of the leaf (deep.md), also for `name_is_harmless`: for `?q=aGVsbG8%3d` it is `q`, which needs no scan, and not `q.#base64`.
- White space before the name of a cookie does not belong to the name: `a=1; b=2` gives `a` and `b`.
- Segments: one `/` at the start begins no segment, so `/a/b` has two and `//a` has an empty one and `a`.
- The text of a finding is `Findings::unescaped`. If the name was merged (step 9), it is `<name>?<value>`, both unescaped, and the score comes from the united lists. The text of the fixed finding has the decoded text in lower case.
- The note XmlEntity gives the trace a value with the text of step 6 and SkipReason::FixedFinding. The element's own values follow.
- `score_field` returns Err at a limit: the score is then the highest that one of the keywords has alone, and the report has a gap. The findings before it stay.
- Name the entry `negotiate-prefix` where the prefix is described.

Step 1, tests. Those of request.md without a number here take their values from its text.
- uri: every row of the table; `/a;b=1&c=2` gives (`/a`, `b=1&c=2`, `&`); `/a;x/b?c=1` gives the whole and None; `/a?` gives (`/a`, None).
- headers: quotes_around_a_cookie_are_removed, newrelic_headers_are_clean_only_as_one_base64_chunk, the_prefix_of_a_known_agent_is_removed_before_the_scan (`pip/21.0.1 x`: scanned is `x`), a_token_without_algorithm_scores_9_and_has_type_jwt, a_short_negotiate_value_ends, the_last_of_equal_headers_counts, ten_thousand_equal_headers_end.
- order and pieces: values_come_in_the_order_of_the_text, every_cut_of_the_body_gives_the_same_report (empty pieces, small random limits), a_trace_does_not_change_the_report, an_empty_request_is_complete_and_clean, a_name_with_nul_or_only_dots_is_kept_whole.
- best finding: of_two_equal_scores_the_first_is_best, a_score_below_1_4_is_no_finding, an_external_entity_scores_10, a_url_in_a_learned_file_path_scores_10, a_find_in_name_and_value_is_merged_only_for_url_parameters, the_segments_of_the_url_can_confirm_or_drop_a_finding (and those of the referer), a_csp_report_below_8_is_no_finding, general_is_dropped_if_there_is_another_attack_type.
- exceptions: an_exception_with_ignore_gives_no_finding_and_is_reported_as_used, two_exceptions_on_one_field_both_count, a_skipped_field_is_scanned_but_gives_no_param_hit.
- limits: a_skipped_file_is_a_gap_but_the_report_is_complete, each_limit_gives_a_gap_and_an_incomplete_report, a_limit_in_the_head_still_examines_what_the_budget_allows, a_limit_while_scoring_keeps_the_highest_single_score.
- verdict: any_score_teaches_with_reputation_10, and the relative reputation without it.
Step 2: see them fail with `cargo test -p oas-engine`, then implement. One Budget for the request. `Deep` gets a sink that scans each leaf at once, so no list of leaves is kept. The learned state is fixed for the request.

Step 3, compare_requests.rs:
- `replay` sets `wbxml` for every value of a body if its type says WBXML. As score.md says, the type counts only at depth 0; a body that is recognised as WBXML counts at every depth. Without this, the scores of 2743, 2744 and 3281 differ in the replay.
- A run that did not compare everything must not end with 0. If no request is equal, explained or different, the run is incomplete: exit code 2. New exit code 5: complete, but some requests were not compared, because they are over a limit, near a threshold or equal but for doubtful joins. The order is 2, 3, 4, 5, 0. Print `not compared: <n>` with the numbers of the three kinds. Change the_exit_code_names_what_is_worst and the other tests that expect 0 here, the help text and the README. `compare` keeps its codes.

Step 4, golden_request, all levels, a new state for each request, with policy.json and learned.json:
| | request | request_policy | request_learned |
|---|---|---|---|
| requests | 5,177 | 700 | 800 |
| Equal | 4,930 | 666 | 792 |
| DoubtfulParts | 7 | 1 | 0 |
| Explained | 138 | 0 | 6 |
| OverALimit(Depth) | 4 | 0 | 0 |
| OverALimit(Layers) | 98 | 33 | 2 |
| Differs | 0 | 0 | 0 |
Unusable and NearThreshold are 0. No request that C++ blocks passes in Rust for any of the three confidences. The replay of all inputs gives equal scans and scores in all three files. The test names the ids of every row but Equal:
- DoubtfulParts: 203 204 205 3082 3645 3650 3674; in request_policy 23. 3655 has a doubtful join too, but is Explained.
- Depth: 213 1875 1876 1877. Layers: 46-48 782-789 798-805 1852 1854-1866 3053 3055 3090 3091 3129 3688 3689 3705 3714 3788 3790 3816 3829 3836 3894 3917 3920 3933 3939 3943 3946 3993 4006 4018 4042 4063 4076 4077 4119 4120 4137 4189 4204 4212 4233 4255 4264 4321 4357 4441 4447 4487 4514 4592 4613 4640 4656 4701 4724 4789 4791 4804 4907 4922 4939 4957 4984 5005 5017 5107 5108 5127 5146 5147 5164; in request_policy 53 72 76 120 121 144 172 227 265 277 290 302 307 356 383 401 420 435 444 448 463 469 493 521 532 547 548 558 561 611 648 658 669; in request_learned 77 554. The summary counts the ones that C++ blocks (critical, high, medium): 60, 70, 74 in request and 12, 16, 18 in request_policy. In the pull request, say for how many of them Rust has a finding all the same.
- request_policy 27 has an exception for the whole request that names a parameter of the body. It is equal only with the change of `process` above.
- Explained, by the main entry:
  - nosql-prefix, 70: 1886 1887 1891 1892 1896 1897 1901 1902 3678 3681 3682 3710 3723 3728 3735 3746 3753 3785 3881 3934 3954 3996 4015 4038 4039 4049 4069 4106 4123 4187 4199 4225 4245 4261 4312 4355 4360 4366 4384 4409 4428 4438 4462 4489 4491 4500 4534 4543 4550 4559 4600 4636 4667 4685 4732 4794 4816 4821 4842 4889 4913 4940 4953 4954 5036 5089 5095 5126 5128 5141. Many of them need name-restored or depth-lost too.
  - url-raw-byte or percent-raw-byte, 26: 1605 3784 3823 3875 4103 4112 4223 4243 4246 4274 4333 4404 4422 4446 4493 4563 4627 4736 4881 4909 4931 4935 4949 4991 4998 5152. In request_learned percent-raw-byte: 387 434 442 607 625 705.
  - name-restored, 16: 1585 1586 1741 2532 2533 2536 2537 3716 3871 3903 4128 4213 4269 4295 5047 5170.
  - long-value-parts, 7, first different in Scans: 3083 3655 3663 3666 3668 3671 3673. value-not-lost: 3115 3116. long-name: 3077-3079. empty-part: 3675. json-empty-name: 3084.
  - xml-reference-kept: 1575 1711-1714 3929. xml-after-error: 268. An entry of xml.md: 4008 4327 4785; find out which. utf16-high-byte: 3138. query-nul: 3059.
Changed after this table was made: a value that only repeats itself in the eighth layer is examined completely (deep.md). So some requests of the row Layers leave it. As bodies alone, these are complete now: request 786-789 802-805 3920 3943 4119 4321 4724 4957 5164 and request_policy 302 435 469, with the entry `percent-cut-escape`; more can follow where the value is in the URI or a header. Such a request becomes Equal, Explained or DoubtfulParts by your rules. No request may enter the rows Layers or Differs. For each request that left, the test names its new result; the sum of each column stays 5,177, 700 and 800. All other rows only grow by these requests.
The main entries are a reading of the values. Your rules decide; state the final number of each entry in the test and the pull request. The totals of the table are fixed but for this change: if one differs, find the cause and say so.
`explain` in request_rules/deep.rs and request.rs: every record of both sides must be accounted for. The rules rebuild the values of C++ from the request and the entry, with a `find` that uses neither `Deep` nor the inspection. They may also return ids of decoder entries, since these differences show inside requests. An entry that is not in `allowed` explains nothing. For every explained request, the test computes in a second, simple way what we must report. Test each rule with a changed value, a missing one and one too many: none of them is explained.

Entries in docs/differences/request.md, none needs a consent, all in IDS of request.rs:
- `exception-union`: all exceptions that apply to a field count. `negotiate-prefix`: the prefix `negotiate ` is compared as a whole. `query-nul`: a rest of the URI that begins with a NUL byte is examined.
The first two do not occur in the golden files; tests of the engine show them, as with `clean-header-length` and `bounded-state`. Say this in their modules.
Step 5: `grep -rn 'Stub: task' crates` finds nothing. Add it to the job `check` in ci.yml as a step that fails if there is a match. Keep the `Switch: task NN` comments. In README.md replace the paragraph "The engine loads the model, but it does not examine requests yet".
Speed: requests with 1 MiB of body, of cookies, of URI, of one header, and of 100,000 short parameters, plain and with words of the model. Up to 50 ms applies to each step; for whole requests name the slowest shape, its time and its counted work. Do not change the limits.
Fuzz target: `inspect`. It exists; do not change it.
One commit: "Inspect a whole request".
