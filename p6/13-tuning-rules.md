Task 13: the rules of `tuning` that need no database. Events, suggestions, levels, texts, decisions. Branch p6/13-tuning-rules.

Files: crates/oas-learnd/src/tuning/{event,collapse,level,texts,decide}.rs; new crates/oas-learnd/tests/tuning_rules.rs; fuzz-learnd/fuzz_targets/event.rs with fuzz-learnd/event.dict; docs/learnd/behaviour/tuning.md if a sentence is wrong.
Do not change tuning/mod.rs, columns.tsv or fields.tsv: if one of them needs a change, say so. tests/golden_tuning.rs belongs to task 2b, which compares 500 more cases once this task is merged. Tasks 3, 4, 5, 8 and 10 run at the same time, so the functions of oas-learn-core are still stubs: do not use them here.

Texts: docs/learnd/behaviour/tuning.md, parts 1, 2, 5, 6, 7 and 8, the text of `logQuery` in part 4 and "Limits"; files.md, "Depth", "Text", "Fields", "`null`", "Numbers" and "Repeated fields"; steps.md, "Cases of `tuning-oracle`"; differences.md, the entries collapse-order, large-numbers, event-without-log, keep-fields and limits.

## Interfaces

`Criteria` with `DEFAULT` is in tuning/mod.rs already. Everything else is new. Tasks 14 and 15 build on it:

```rust
// event.rs
pub enum Value { Null, Text(String), Number(i64), List(Vec<String>) }       // kind of the source, not of the column
pub struct Row { pub values: Vec<Value>,                                    // one for each column of columns.tsv, 157
                 pub partition_time: Option<String> }                       // only log.eventTime; None if there is no log
pub enum Form { One, Many }                                                 // an event, or {"logs":[...]}
pub struct EventLimits { pub logs: u32, pub text_bytes: u32 }               // DEFAULT: 1000, 1 MiB
pub enum EventError { Wrong, Limit }                                        // 400, 413
pub fn rows(body: &[u8], form: Form, limits: &EventLimits) -> Result<Vec<Row>, EventError>;
pub fn columns() -> &'static [Column];                                      // name, type, kind, conversion of columns.tsv
// collapse.rs
pub struct Finding { pub kind: FindingKind, pub title: String, pub severity: String, pub count: i64, pub sources: i64,
                     pub urls: i64, pub attack_types: Vec<String>, pub log_ids: Vec<i64>, pub asset_name: String }
pub enum FindingKind { Url, Source, ParameterName, ParameterValue }
pub struct SeverityCounts { pub total: i64, pub high: i64, pub critical: i64 }
pub fn collapse(findings: Vec<Finding>) -> Vec<Finding>;
pub fn enough(finding: &Finding, severity: Option<&SeverityCounts>, criteria: &Criteria) -> bool;
pub fn attack_types(from: &[String]) -> Vec<String>;                        // split, without General, sorted; part 4
// level.rs
pub struct LevelInput { pub level: i64, pub hours: f64, pub requests: i64, pub previous: i64, pub web_requests_7d: i64,
                        pub learn_ratio: f64, pub critical_suggestions: u64, pub suggestions: u64, pub decisions: u64,
                        pub trusted: i64, pub trusted_wanted: i64 }
pub struct Step { pub level: i64, pub previous: i64, pub recovered: bool }  // recovered: startupTime becomes the begin
pub fn next_level(now: &LevelInput) -> Step;                                // one step, or the recovery
pub fn learn_ratio(learned: u64, levels: u64) -> f64;
pub fn trusted_sources<'a>(values: impl Iterator<Item = &'a str>) -> i64;
// texts.rs
pub fn level_name(level: i64) -> &'static str;
pub fn level_tooltip(level: i64, hours: f64, requests: i64, previous: i64, trusted: i64, wanted: i64) -> String;
pub enum Practice<'a> { Known { mode: &'a str, level: &'a str }, Missing }  // Missing: the policy was asked and has nothing
pub struct Recommendation { pub number: i64, pub name: &'static str, pub tooltip: String }
pub fn recommendation(...) -> Recommendation;                               // your choice of arguments
pub const LOG_COLUMNS: [(&str, &str); 27];                                  // column and title, for task 14
pub fn log_query(kind: FindingKind, title: &str, severity: &str, asset: &str) -> String;
// decide.rs
pub struct TuneEvent { /* the fields of part 5, metrics and attack_types as Option<Vec<_>>, and unknown fields */ }
impl TuneEvent { pub fn read(value: &serde_json::Value) -> Option<Self>; pub fn write(&self, unknown: bool) -> String; }
pub struct Lists { pub for_agent: Vec<TuneEvent>, pub open: Vec<TuneEvent>, pub decided: Vec<TuneEvent> }
pub fn merged(for_agent: &[TuneEvent], decided: Vec<TuneEvent>) -> Vec<TuneEvent>;   // the list for a decision and a review
pub fn decide(wanted: &[TuneEvent], lists: Lists) -> Option<Lists>;         // None: every event was skipped, nothing is written
pub fn has_decision(kind: &str, title: &str, for_agent: &[TuneEvent], decided: &[TuneEvent]) -> bool;
pub fn suggestion(finding: &Finding, id: String) -> TuneEvent;
```

You may change a detail if it helps; say what. The level is a number and no enum, because a stored level outside of 0 to 6 has rules of its own (part 6). `Row` keeps `partition_time` apart, because the column `eventTime` can also come from `agentLog`, and the partition cannot.
No clock and no random numbers: times, hours and ids are arguments. Types with content have no `Debug`.

## Hints

- The body has the rules of JSON in files.md: at most 10,000 open arrays and objects, no recursion, bytes that are no text become U+FFFD one by one, a single surrogate escape one U+FFFD. `serde_json` alone does not give all of this, and it reads `-0` and `-0.0` as the same number; here `-0` is 0 and `-0.0` is a wrong kind. A small reader of your own over the bytes is fine.
- Text after the event is 400, and so is an error inside of an unknown field.
- Names of fields: ASCII without case, `ſ` as `s`, the Kelvin sign as `k`. Look them up in a table that is made once from fields.tsv, not one after the other.
- Repeated names, also of `logs`, `log` and `eventData`, follow the rules of files.md and part 1.
- For `{"logs":[...]}` everything is checked before a row is given out, so nothing of a wrong package is stored.
- Before the real rows, Go puts as many empty ones. They are dropped by the rule for findings without numbers. Do not build them.
- `collapse` can get 5 million numbers. Sort numbers instead of keeping a large map, and say how much memory one number needs.
- `n / (100 / min_ratio)` in this order, in f64.
- `trusted_sources` finds the pattern of part 6 without a library and in linear time, also for a text of digits only.
- The kind of an event is a text in `TuneEvent`: an unknown kind is kept as it is. Compared are bytes, after the known kinds got their usual spelling.
- Unknown fields stay, also inside of an element of `metrics`. `write(false)` leaves them out, for answers. The order of the known fields is that of the example in part 5.

## Tests in tests/tuning_rules.rs

These names are fixed:
- every_example_of_the_text_is_equal: all tables of the parts above. Also all cases of tools/learnd-oracle/texts/08-tuning.cases.jsonl with the kinds `collapse` (7), `enough` (7), `level` (40), `trusted` (9), `tooltip` (11) and `recommendation` (19), and `decide` without id 101 (8): 101 of 125, unexplained 0. The other 24, `show`, `run` and id 101, need the files of task 15. The test names these numbers.
- zero_and_empty_become_null: `logIndex` 0, `reservedNgenA` 0, `""`, a missing field and `null`. `[]` is a value.
- the_source_goes_before_the_data: `assetId` in both, and the whole order of part 2, with `id` of the event first.
- names_of_fields_ignore_case_in_events: `MgmtID`, `EVENTNAME`, `aſſetId`; `correlationId` is another name than `correlation-id`.
- a_number_can_have_64_bits: 2^31 in `reservedNgenA` is read, and only the database refuses it (task 14). 9223372036854775807 and -9223372036854775808 are read, 9223372036854775808 is 400, so are `1.0`, `1e3` and `"1"`.
- a_wrong_kind_is_400_without_a_column_too: each of the 332 fields of fields.tsv with each wrong kind, except the kind `any`. `null` is allowed for each. The fields of `log` once more in `agentLog`.
- the_second_log_fills_what_is_missing: `agentLog` alone, and next to `log`. It fills fields that are missing, null, 0 or empty.
- an_event_without_a_log_is_400: missing and `null`, one event and in a package after a good one. An empty object `{}` as `log` is a log.
- one_slash_at_the_end_is_removed: the table of part 2; both places in `log`, not in `agentLog`.
- contained_findings_go_first: the table of "Collapse", with 9, 10, 11 and 20 numbers, and one without numbers.
- equal_counts_have_a_written_order: kind (`parameterValue`, `url`, `source`, `parameterName`), then severity, then title, by bytes. Any order of the input gives the same.
- fifty_events_or_a_tenth_are_enough: the table of part 5. Below 50, a finding without a row of Q6 is no suggestion; from 50 on it is one without any telemetry.
- each_level_at_its_thresholds: for each condition of the table "One step" exactly on it, one hour below and one request below. Among them: from 1 with 6 h and 1000; from 2 with 24 h and 10,000, or 18 h, ratio 0.1 and 25,000; from 3 with 72 h and 50,000, or 48 h and 0.3; from 4 with 168 h, or 120 h and one critical suggestion, or 72 h with one decision, 1,000,000 requests and wanted + 2; from 5 with 216 h, or 168 h and one suggestion, or 96 h and a ratio above 0.5, 10,000,000 requests and wanted + 5. From 2 on also `2 * previous` and one less.
- hours_are_cut_for_a_step_but_not_for_recovery: 23.9 h from level 2 stays; from level 0, 6.1 h and 1001 requests give level 2.
- recovery_jumps_only_from_level_zero: exactly 6 h or exactly 1000 requests give level 1 as an ordinary step; more of both gives the table "Recovery"; level 1 with the same numbers makes one step.
- recovery_to_graduate_and_master_keeps_the_web_requests: `previous` is `web_requests_7d` for 4 and 5, `requests` for 2, 3 and 6.
- huge_counts_do_not_wrap: `previous` i64::MAX with one request less stays; `wanted` i64::MAX; two `192.0.2.0/0` together count 8589934592. The sum of sources saturates: test this in a unit test in level.rs, with a small private function that adds two numbers, as no list of a sensible length reaches i64::MAX.
- taking_back_a_decision_restores_all_severities: as part 8 says, only those that are still in the open list: the fourth example. The third example gives one suggestion.
- an_unknown_suggestion_is_ignored: nothing is written if every event of the request is unknown; the others count if one is known.
- the_file_of_the_agent_keeps_foreign_decisions: the sixth example.

More: numbers_of_one_level_outside_the_table_stay (7 and -1 stay, -5 becomes -1 with `previous` = `requests`; no texts), the_log_query_is_equal_byte_by_byte (the line of part 4 and its three titles), unknown_fields_of_an_event_stay, a_package_has_at_most_1000_events (1000 and 1001, a text of 1 MiB and one byte more are `Limit`), ten_thousand_open_arrays_are_read (10,000 and 10,001 in an unknown field).

## Limits and fuzzing

1000 events, 1 MiB for one text after decoding, 10,000 open arrays and objects. The size of the body is a limit of the route (task 15). For decisions: 1000 entries, also there.
Slowest inputs to look at: 16 MiB of `[` , of short unknown fields, of repeated names, of escapes in one text; 100,000 findings with 50 numbers each.
Fuzz `event`: the first byte chooses the form, the rest is the body. At most 1000 rows with 157 values each; white space added between the tokens changes nothing. 15 minutes.

Not part of this task: SQL (14), files, routes, runs, the statistics and the CSV (15), reading of `confidence.data`.

The pull request also says: the numbers of compared cases for each kind, the memory for one number in `collapse`, and what differs from the interfaces above.
One commit: "Choose suggestions like the tuning service".
