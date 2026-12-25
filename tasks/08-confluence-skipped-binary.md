Task 8: Confluence macros, skipped files and sensor data, text in binary data. Branch p2/08-confluence-skipped-binary.
Files: crates/oas-decode/src/{confluence,skipped,binary}.rs; new crates/oas-decode/tests/{confluence,skipped,binary}.rs; crates/oas-eval/src/compare/rules/{confluence,skipped,binary}.rs; new crates/oas-eval/tests/golden_{confluence,pdf,file,sensor,binary}.rs; new docs/differences/confluence.md; docs/behaviour/skipped.md (the correction below); fuzz/fuzz_targets/{confluence,skipped,binary}.rs, with fuzz/<target>.dict where it helps.
Rules: docs/behaviour/confluence.md, docs/behaviour/skipped.md, docs/behaviour/binary.md.
Interfaces: Confluence::new(), PdfTail::new(), FileTail::new(file_type), SensorData::new(), BinaryText::new().
Golden files: confluence, pdf, file, sensor, binary.

Correction first: skipped.md says that a NUL has no meaning in sensor data (sensor-data-nul). The golden file sensor shows an error for a NUL before the closing `"}`. The rule is: search for `"}` in the last 5 bytes of the value, but only up to the first NUL among them. A NUL after `"}` is fine. A NUL before it means Malformed, without an event. Change the sentence and the last row of the table in skipped.md, remove the id there, and write no entry for it.
Step 1, tests:
- confluence: `{a:b=c|d}` gives a.b = `c`, a.d = "", Complete; `{a:b}x` gives a.b = "" and Malformed at 5 (confluence-trailing-byte).
- pdf: `%PDF-1.4 abc %%EOF\r\n` gives skipped(Pdf, 20) and Complete; `%PDF-1.4 %%%EOF` gives Malformed at 15.
- file: a PNG whose end mark has 12 bytes after it is skipped, with 13 it is Malformed. The window is the end of the whole value, not of the last piece.
- sensor: `{"sensor_data":"abc"}` with 3 spaces after it is skipped and Complete, with 4 it is Malformed; with a NUL after it is skipped; with a NUL between `abc` and `"}` it is Malformed.
- binary: `\0abcdefghij\0short\0klmnopqrst\0` gives text = `abcdefghijklmnopqrst`; `012345678` gives text = ""; empty input gives "" = ""; 16,384 letters x arrive unchanged.
- All tables and examples of the three texts.
In every_limit_ends_with_incomplete, a comment names the limits that this decoder never charges, such as `layers`, which only nested decoding uses.
Step 2: see them fail, then write the decoders. PdfTail, FileTail and SensorData keep only the window they need, never the value.
Step 3: the rules and the golden tests. Only confluence has a rule. skipped and binary have no known difference: IDS stays empty and `find` may stay None; remove only the stub comment. A confluence input for which only the decoder reports Malformed counts as equal in the golden test, so the id need not appear in its numbers.
Entry in confluence.md: confluence-trailing-byte, no consent needed.
Shared list: `KNOWN` in the tests of crates/oas-eval/src/compare.rs. Add one block with a comment line `// Confluence.` at the end of the list, directly before `];`, and change nothing else in that file. Other tasks add blocks at the same place: if a merge conflicts, keep all blocks in the order of the task numbers. One input: `{a:b}x`, C++ has a.b = "" and no error.
Module lists, dispatchers, Cargo.toml of the crates and of fuzz, crates/oas-decode/tests/common and testdata/README.md are complete already. Do not change them.
One commit: "Decode Confluence macros, binary text and skipped files".
