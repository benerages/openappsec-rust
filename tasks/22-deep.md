Task 22: take a value apart down to its leaves. Branch p2/22-deep.
Files: crates/oas-decode/src/{deep,window}.rs; new crates/oas-decode/tests/deep.rs; new crates/oas-eval/tests/golden_deep.rs; crates/oas-eval/src/request_rules/deep.rs; new docs/differences/deep.md; docs/behaviour/deep.md; in fuzz/src/lib.rs only the signature of `leaf` in `impl LeafSink for Leaves`.
Rules: docs/behaviour/deep.md, select.md, base64.md, skipped.md, limits.md.
Interfaces, as in the stubs, with one change that this task makes:
- `Deep::new(name: &[u8]) -> Self`, `push(&mut self, context: &Context<'_>, part: &[u8], budget: &mut Budget, sink: &mut dyn LeafSink) -> Result<(), LimitKind>`, `finish(self, context, budget, sink) -> Outcome`. Leaf, Note and Window stay.
- Change: `LeafSink::leaf(&mut self, leaf: &Leaf<'_>, budget: &mut Budget)`. One budget counts the whole request, and the sink scans the leaf while Deep has the budget. `note` stays.
- Finished, call them: `select`, `Stats`, `base64::test`, `detect`, all decoders. `Budget::{enter_layer, leave_layer}` have no caller yet: Deep is the one. `regex` is only a dev-dependency here. For `|` in step 11, a plain split without an empty last piece gives the same pieces. For `;` it does not, because the statistics see the text with decoded entities and the split sees `v`: each run of bytes of the class is a piece and takes one `;` behind it, each other `;` is an empty piece, and all other bytes are left out. So `a&#59;b` gives `a`, `59` and `b` (id 2018 of `request`). Show both in a test against the two patterns of the text.
- In window.rs keep the comment `// Switch: task 30. ...`: both values of LongValues act the same.
- The comment on `Leaf::key` is wrong. deep.md is right: at depth 0 it is the name that the caller gave, so `q` where the full name is `q.#base64`, otherwise the full name.

Correct in deep.md: in the second row of "Examples", `{"a":1} x` is not taken apart, because `looks_like_json` tests the first 16 bytes and the `x` is among them (so do the golden files with `{"a":1}}`). Its only leaf is the whole text. Take `{"a":1,"bc":"de"} x` for the row: `a` `1`, `bc` `de`, then the whole text with an empty name.

What deep.md does not say yet; add it:
- A piece of a split that is not empty, a decoded Base64 text, the value of step 12 and the additional leaf of step 8 count for `fields` too, since no decoder counts them.
- A limit that was hit stays hit (limits.md). After `Layers`, `enter_layer` returns the error for every later value of the request: each one is a leaf as it is.
- Key depth. An outermost own name that the caller gave counts, also an empty one. The base of `url` and `referer` and `body` have none, so the key depth of the value itself is 1 there. Each own name that a decoder gives counts too, also an empty one. `#base64` from `Single` does not count; the own name `#base64` of a `Dual` value does.
- A base or body has no own name, but the first decoder in it can give an empty one. Then the full name begins with a dot: `/onload%3d` in `url` gives a leaf `.#base64`, a body with pairs in a percent-encoded text gives `.a`.
- If `select` returns Err(Depth) in row 7, or any other limit, the result is Incomplete with this limit. The value is a leaf as it is, and the values after it are still examined.
- Step 10 for a value of more than one part: the second decoder runs, and the value itself is examined in addition.
- If a long value ends with an error, each of its parts is a leaf as it is, with its window.

Step 1, tests in tests/deep.rs:
- all rows of "Examples" in deep.md; each row of the table of own names; each row of the Base64 table, with offset 1 too; each of the 13 steps.
- a_decoder_error_reports_the_source_too, a_limit_inside_a_nested_value_reports_the_source_and_is_incomplete, a_limit_in_the_choice_keeps_the_value, names_and_locations_are_right_after_an_error_in_an_earlier_value.
- the_eighth_layer_is_a_leaf_and_incomplete: seven layers are Complete. With the same budget, the next value of the request is a leaf as it is, and the result is Incomplete(Layers) again.
- a_long_value_is_cut_into_windows_of_65536_bytes: 65,536 bytes give Only; 70,000 give First with 65,536 and Last with 4,464; 131,072 give First and Last; 200,000 give First, Middle, Middle, Last with 3,392. The decision between Only and First needs one byte more than one part.
- the_decoder_is_chosen_from_the_first_65536_bytes, also if they arrive in small pieces; json_of_600_kib_inside_a_json_text_is_complete.
- an_empty_part_is_not_the_end, only_later_parts_of_a_split_carry_the_split, an_external_entity_is_a_note, skipped_content_is_a_note, a_binary_decoder_marks_all_leaves_inside_it, the key depths above.
- a_name_with_an_operator: `filter[$ne]` with `a=1&b=2` in `url_param` gives the leaves of the decoder and `filter[$ne]=a=1&b=2` under `filter[$ne]`.
- every_cut_gives_the_same_leaves with random pieces, empty ones too, and random small limits together; every_limit_ends_with_incomplete; for a value of one part, the number of leaves is at most `fields` + 1; a long value can add one for each further part.
Step 2: see them fail with `cargo test -p oas-decode --test deep`, then implement. A stack of open decoders as an `enum` over all formats, no recursion. Collect each part to its full length before a decoder gets it; then the order of counting does not depend on the pieces. Fields of one push go into a queue; the decoder has counted their bytes as output already. Name, depth and key depth follow from the stack; nothing is set back by hand. The memory of open values counts too: say in the pull request what bounds it.

Step 3, golden_deep: the bodies of the golden files `request`, `request_policy` and `request_learned`. For each request with a body that is not empty and a `stage2.end` that is not null, run Deep with Location::Body, the name "", the content type of the request and, only for multipart, its boundary, the Signatures of testdata as Samples, and for request_learned the types of learned.json by `filter_key`. Compare with the records of the stage `body` in order: location, name, value, binary, split and depth. A note XmlEntity stands for a record with the value `08a80340-06d3-11ea-9f87-0242ac11000f`, a note Skipped for an empty value whose name ends with `PDF`, `BinaryFileSkip` or `SENSOR_DATA`. A note has no depth, so do not compare the depth of these records. For `x-chkp-csrf-token` in a body, C++ counts the depth one higher.
| File | Equal | Only the depth differs | Incomplete | Other |
|---|---|---|---|---|
| request, 1,879 bodies | 1,817 | 3 | 31 | 28 |
| request_policy | 126 | 0 | 3 | 0 |
| request_learned | 393 | 0 | 0 | 0 |
The test names the ids:
- Only the depth: 1883 1884 3095. Each has the name `x-chkp-csrf-token`, and only the depth of that record is one higher. Add this to deep.md.
- Incomplete(Depth): 213 1875 1876 1877. Incomplete(Layers): 786-789 802-805 1852 1854 1855 1857 1858 1860 1861 1863 1864 1866 3090 3091 3920 3943 4119 4321 4724 4957 5164, and in request_policy 302 435 469.
- Other: xml-reference-kept 1575 1711-1714; name-restored 1741 2533 2537; long-name 3077 3078 3079; json-empty-name 3084; long-value-parts 3082 3083 3645 3650 3655 3663 3666 3668 3671 3673 3674, where only the borders differ and the joined bytes are equal; value-not-lost 3115 3116, where 3116 also has other borders; one of the xml entries 4327 (name it); url-raw-byte 4446 4909.
For each of the 28 the test has the leaves we must report, written by hand or computed in a second, simple way, and checks what C++ reports against the entry. If your numbers differ, find out why before you change a number, and say so.

Entries in docs/differences/deep.md, each with Reason and Example:
- `name-restored`: names and locations follow from the open decoders. `long-name`: names are never cut. `long-value-parts`: the borders of parts do not depend on the arrival. `empty-part`: an empty piece is not the end of a value. `value-not-lost`: a value whose decoder ends with an error is examined as well. No consent needed.
- `depth-lost`: the depth follows from the nesting alone. `nosql-prefix`: a name with an operator gives the value of the decoder and in addition one leaf `<name>=<value>` with the value as it is, where C++ puts the name before the text at every level. Both with `Consent: open`.
Put the 7 ids into IDS of request_rules/deep.rs. `explain` needs whole requests, which do not run yet. It stays empty and belongs to the next task: change its comment to `// Stub: task 23`. So the golden files of whole requests do not change here.
Speed: 1 MiB of nested values, of `;`, `|` and `&`, of short pairs, of Base64 inside pairs, of JSON inside JSON texts, of a name with an operator in each layer, and of one long value that ends with an error in its last byte. Count what is read again in deeper layers as work. Name the slowest.
Fuzz target: `deep`. It exists; besides the one signature do not change it.
Shared lists: none. Task 21 runs at the same time in crates/oas-engine and shares no file with you. request_rules.rs has `deep::IDS` already. Do not change lib.rs, compare_requests.rs or Cargo.toml.
One commit: "Take values apart down to their leaves".
