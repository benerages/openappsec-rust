Task 11: serialised PHP values. Branch p2/11-php.
Files: crates/oas-decode/src/php.rs; new crates/oas-decode/tests/php.rs; crates/oas-eval/src/compare/rules/php.rs; new crates/oas-eval/tests/golden_php.rs; new docs/differences/php.md; docs/behaviour/php.md (the addition below); fuzz/fuzz_targets/php.rs and fuzz/php.dict.
Rules: docs/behaviour/php.md. Interface: Php::new(). Golden file: php.

Addition first: C++ reports an error for a Boolean at the top level after a container has ended there, and php.md does not say so. No golden input has this. The decoder reads on and is Malformed, as for a second container. Add to the table of errors in php.md: "A Boolean at the top level after a container has ended there. Entry `php-top-level`", reading goes on: yes. Add the example line `"a:0:{}b:1;" => "Boolean" "1"; Malformed  [php-top-level]`. This also holds with other values between the two, and in the data of a class.
Step 1, tests:
- `a:2:{s:1:"k";i:5;i:7;b:0;}` gives k = `5`, 7 = `0`, Complete.
- `a:1:{i:0;a:1:{i:3;s:1:"y";}}` gives 0 = "", array.3 = `y`.
- `O:3:"Foo":1:{s:1:"p";s:1:"v";}` gives Foo = "", p = `v`.
- `s:3:"a\0b";`, with a backslash and the digit 0, gives String = `a@b`.
- `a:5:{i:0;a:1:{i:3;s:1:"y";}}` is Malformed (php-count).
- `C:3:"Foo":4:{i:1;}` gives Foo = "", Integer = `1` and Malformed at 0 (php-class). A class of this kind is always Malformed, at its start.
- `}` is Malformed at 0 (php-top-level). `a:0:{}b:1;` gives Boolean = `1` and Malformed at 6 (php-top-level). `b:1;a:0:{}` is Complete.
- a_length_larger_than_the_input_ends: `s:99999999999:"` ends as Malformed and reserves no memory for the length.
- Every example line of php.md as a table.
In every_limit_ends_with_incomplete, a comment names the limits that this decoder never charges, such as `layers`, which only nested decoding uses.
Step 2: see them fail, then write the decoder. The stack holds the kind, the expected and the seen number of elements of each container, no copies of other state.
Step 3: the rules and the golden test. What C++ reports: write it in the rule module as a state machine of its own.
- It keeps two numbers, `have` and `want`, both 0 at the start, and whether a key is expected, not so at the start. Each length and each count that is read sets `want`. A string sets `have` to its units and is an error if they differ. A complete key, a complete simple value and the `{` of an array or object set `have` to 0. After such a `{` a key is expected.
- A value adds one to the seen number of its container, a container at its type letter. If a simple value reaches the count, the next byte has to be the `}`, else it is an error.
- At any other `}`, also at the top level or directly after a key: an error unless `have` equals `want`. If it is accepted, the innermost container ends, `have` and `want` become its seen number and its count, and a key is expected, also at the top level. A key that waits for its value is not reported then; it stands in front of the next path that is reported.
- While a key is expected, `a`, `O`, `C` and `b` are errors. At the top level this holds for everything after the first container that has ended; what fits there is still reported as a simple value.
- A class with data: the name is reported, then the data is read by a new machine, whose end is no error. If the new machine has an error, the data is reported with the name of the class. One byte of any kind follows the data. The input is an error after it if the length is not 0. If the length is 0, this byte ends the class, `have` and `want` are 0 and a key is expected.
- C++ stops at the error. The end of the input is an error everywhere except where a key, a value or a `}` can begin. A key is reported with an empty value if the input ends directly after it or if the byte after it begins no value, but not if the error is inside the value.
- The id is php-class if a class with data comes before the difference, php-top-level if the difference begins at the top level, and php-count if it begins in a container.
If the fields are equal and only the decoder reports Malformed, the input counts as equal, so many inputs do not appear under an id.
Entries in php.md: php-class; and with `Consent: open`: php-count, php-top-level.
Shared list: `KNOWN` in the tests of crates/oas-eval/src/compare.rs. Add one block with a comment line `// PHP.` at the end of the list, directly before `];`, and change nothing else in that file. Other tasks add blocks at the same place: if a merge conflicts, keep all blocks in the order of the task numbers. php-count: `a:1:{i:0;s:1:"x";i:1;i:2;}`, C++ has 0 = `x` and an error. php-top-level: `a:1:{i:0;i:1;}a:1:{i:2;i:3;}`, C++ has 0 = `1` and an error. php-class: one from the golden file.
Module lists, dispatchers, Cargo.toml of the crates and of fuzz, crates/oas-decode/tests/common and testdata/README.md are complete already. Do not change them.
One commit: "Decode serialised PHP values".
