Task 10: GraphQL documents. Branch p2/10-graphql.
Files: crates/oas-decode/src/graphql.rs; new crates/oas-decode/tests/graphql.rs; crates/oas-eval/src/compare/rules/graphql.rs; new crates/oas-eval/tests/golden_graphql.rs; new docs/differences/graphql.md; fuzz/fuzz_targets/graphql.rs and fuzz/graphql.dict.
Rules: docs/behaviour/graphql.md. Interface: GraphQl::new(). Golden file: graphql.

Step 1, tests:
- `query Q($v:Int=5){a(x:$v)}` gives Q = "", v = "", Int = `5`, a = "", x = "", v = "".
- `{a(x:{k:"v",j:true})}` gives a = "", x = "", k = `v`, j = `true`.
- The block string `{a(x:"""\n  l1\n   l2\n  """)}` gives x = `l1\n l2`.
- `{a(x:"\u0127")}`, written as an escape, gives x = `ħ` (graphql-unicode).
- Empty input, `{}`, `{a} x`, `{...on}`, `{a(x:.5)}`, `{a&b}` and `type T{a:Int}` give no field and Malformed.
- A NUL outside a string gives no field and Malformed (graphql-nul).
- `{a` 41 times gives Incomplete(Depth).
- Every example line of graphql.md as a table.
In every_limit_ends_with_incomplete, a comment names the limits that this decoder never charges, such as `layers`, which only nested decoding uses.
Step 2: see them fail, then write the lexer and the parser with a stack of its own, no recursion. A syntax error gives no field at all, so the fields are kept within the budget and reported in finish. If a limit is hit, the outcome is Incomplete.
Step 3: the rules and the golden test. What C++ reports: graphql-unicode: only the low byte of the code of a `\u` escape, for every code from 0x80 on. If this byte is 0, as in `\u0100`, the value ends there. graphql-nul: the document ends at the first NUL, and so does the value of a string. For `{a}`, NUL, `junk` C++ has a = "" where the decoder has no field.
Entries in graphql.md: graphql-unicode; graphql-nul with `Consent: open`.
Shared list: `KNOWN` in the tests of crates/oas-eval/src/compare.rs. Add one block with a comment line `// GraphQL.` at the end of the list, directly before `];`, and change nothing else in that file. Other tasks add blocks at the same place: if a merge conflicts, keep all blocks in the order of the task numbers. One input for each of the two ids, from the golden file.
Module lists, dispatchers, Cargo.toml of the crates and of fuzz, crates/oas-decode/tests/common and testdata/README.md are complete already. Do not change them.
One commit: "Decode GraphQL documents".
