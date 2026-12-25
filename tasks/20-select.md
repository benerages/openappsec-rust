Task 20: choose the decoder for a value. Branch p2/20-select.
Files: crates/oas-decode/src/select.rs; new crates/oas-decode/tests/select.rs; docs/behaviour/select.md if the text needs a correction. All tests of a value are finished in detect.rs and stats.rs: call them, do not change them.
Rules: docs/behaviour/select.md; for the functions it names detect.md; for names and depth deep.md, "Locations and names"; limits.md, "Work".
Interface, as in the stub: `select(value: &[u8], stats: &Stats, place: &Place<'_>, context: &Context<'_>, budget: &mut Budget) -> Result<Option<Choice>, LimitKind>`. Format, Choice and Place stay as they are.
- `place.key` is the own name: it decides the GraphQL place. `place.name` is the full name: `context.learned.learned(location, name)` gets it.
- `place.whole` is false for a part of a long value, `below_multipart` is for depth 2 in "top data", `in_binary` means that a decoder `Binary` is open, `file` is the result of the Base64 test for row 16.
- "Has" and `url_encoded` come from `stats`, which the caller made from the text with decoded entities. All else looks at `value`. Do not compute statistics in `select`.

Step 1, tests, with a small builder for Place and Context and with Samples and LearnedTypes written for the test:
- each_row_has_a_value_that_fits_and_one_that_does_not: a table with rows 1 to 28, for row 19 to 22 both halves. In the second value only one condition of the row is missing. Row 29 is None.
- the_first_row_decides: for each two rows that follow each other and can fit the same value, one value that fits both. If no value can fit both, a comment says why: rows 1 and 2, for example, begin with other bytes, and rows 25 and 26 are for group A and group B.
- `{"a":1}` in `body` at depth 1 gives Json with offset 0, also with a boundary: row 10 comes before row 12. `5-{"a":1}` in `cookie` at depth 2 gives Json with offset 2.
- `/p?a=1&b=2` in `url_param` at depth 1 gives UrlEncoded with `&`, plus true, percent false and offset 3. `a=1&b=2` in `body` gives the same with offset 0. `a%20b` in `url_param` gives Percent. `<abcd>x</abcd>` gives Xml in `body` and None in `url_param`. `a={"b":1}x` gives Pairs, `plain` gives None.
- the_learned_delimiter_is_picked_in_a_fixed_order: ampersand before pipes, semicolon, asterisk and comma. If the value is not of the picked type, rows 17 to 22 do not fit, also if another one was learned.
- pair_text_may_end_with_an_empty_piece: `a=1|b=2|` is pair text, `a=1||b=2` is not.
- the_statistics_decide_not_the_value: `/p?a&#61;1` with the statistics of the decoded text gives offset 3.
- the_graphql_place: each of its three cases, and none of them for a part of a long value. `{"a":` stops early, which is no error, so row 7 does not fit. `{a}` fits row 7, `{"a":1}` does not.
- All other examples of select.md, and one test for each row of its table of terms.
- a_limit_ends_the_choice: `select` counts the length of the value once, and row 7 once more if it runs. A limit of exactly this is enough, one less gives Err(LimitKind::Work).
- row_7_leaves_the_budget_alone: after a call that runs the JSON decoder, the caller can still use its whole number of fields, output, body bytes and levels.
- the_samples_are_asked_at_most_once: count the calls of `types` and `is_binary` for each value. `types` is not called if nothing was learned.
Step 2: see them fail with `cargo test -p oas-decode --test select`, then implement. Write it as a list of checks in the order of the table, each with its row number in a comment. One small function for each term. The calls that read the whole value come after the cheap conditions.
- Row 7 gives the value to `Json` with a sink that keeps nothing, does not call `finish` and asks `is_malformed`. Give it a Budget of its own with limits as high as their types allow, because its fields are never reported. If this budget should hit a limit all the same, return its LimitKind. The caller's budget gets only `work` for the length.
- Keep each check linear. The value is at most one part of 65,536 bytes here, but measure 1 MiB too: only `{`, only `[`, only `|` with pipes learned, only `&` or `=`, a long name before `={`, long text without any special character. Name the slowest.
Step 3: a random test with a fixed seed: 1 million short values of a small alphabet in random places. `select` agrees with a plain version in the test, written directly from the table as one condition for each row, in which all rows are computed and the first that fits is taken. The plain version may use `regex` and the functions of `detect`.
There is no golden file, no entry in docs/differences, no rule module and no fuzz target for this task. The comparison with C++ follows with whole requests. The result depends on the value alone, not on how it arrived; the pieces are the matter of the deep decoder.
Shared lists: none. Do not change lib.rs, compare.rs or Cargo.toml; `regex` is a dev-dependency already.
One commit: "Choose the decoder for a value".
