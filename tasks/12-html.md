Task 12: HTML fragments. Branch p2/12-html.
Files: crates/oas-decode/src/html.rs; new crates/oas-decode/tests/html.rs; crates/oas-eval/src/compare/rules/html.rs; new crates/oas-eval/tests/golden_html.rs; new docs/differences/html.md; fuzz/fuzz_targets/html.rs and fuzz/html.dict.
Rules: docs/behaviour/html.md. Interface: Html::new(). Golden file: html.

Step 1, tests. Every field has the path `html`:
- `<div>a<b>c</b>d</div>` gives `c`, `ad`.
- `<input type=text value="a&lt;b">` gives `text`, `a<b`, "".
- The attribute value `&amp;&foo;&eacute;` gives `&&foo;é`.
- `<script>a<b</script>` gives `a<b`.
- `<p>a & b</p>` gives `a&b` and Malformed.
- Input of at most 4 bytes gives no field and Complete.
- Every example line of html.md as a table.
In every_limit_ends_with_incomplete, a comment names the limits that this decoder never charges, such as `layers`, which only nested decoding uses.
Step 2: see them fail, then write the decoder. It builds no tree. The table of named entities is the one html.md names (HTML 4.01 and `apos`) and stands in html.rs. Do not use `decode_entities` of detect.rs: it has another table and other rules.
Step 3: the rule html-structure and the golden test. C++ builds a tree and may cut the values in another way, so its side is compared by words. The difference is explained only if all of these hold: the decoder agrees with `find`; every word, cut at white space, of every value of C++ occurs in a value of the decoder; and if C++ reports an error, the decoder does too. If a word is missing, nothing is explained. Say in the module docs why this rule compares words. The words of the values that `find` gives are the reference, not those of the decoder.
Entry in html.md: html-structure, no consent needed, since no word is lost.
Shared list: `KNOWN` in the tests of crates/oas-eval/src/compare.rs. Add one block with a comment line `// HTML.` at the end of the list, directly before `];`, and change nothing else in that file. Other tasks add blocks at the same place: if a merge conflicts, keep all blocks in the order of the task numbers. One input for html-structure, from the golden file. The test changes every field of the decoder, and `find` has to refuse each change.
Module lists, dispatchers, Cargo.toml of the crates and of fuzz, crates/oas-decode/tests/common and testdata/README.md are complete already. Do not change them.
One commit: "Decode HTML fragments".
