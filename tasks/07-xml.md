Task 7: XML. Branch p2/07-xml.
Files: crates/oas-decode/src/xml.rs; new crates/oas-decode/tests/xml.rs; crates/oas-eval/src/compare/rules/xml.rs; new crates/oas-eval/tests/golden_xml.rs; new docs/differences/xml.md; fuzz/fuzz_targets/xml.rs and fuzz/xml.dict. Only if quick-xml is not used: its line in crates/oas-decode/Cargo.toml, and Cargo.lock.
Rules: docs/behaviour/xml.md. Interface: Xml::new(). Golden file: xml.

Step 0: find out with a test whether quick-xml 0.43 can do what the text asks: raw slices of names, text and attributes, no check of the names of end tags by itself, `]]>` in text, `<` in an attribute, a DOCTYPE with an internal subset, the offset of an error. If one of these is missing, write a tokenizer in the style of json.rs and remove the dependency and its `use quick_xml as _`. Say in the pull request what you found.
Collect the input in push within body_bytes, and decode it in finish. So stopped_at gives None: decoding does not stop before finish. Convert UTF-8, US-ASCII, UTF-16 in both orders, ISO-8859-1 and windows-1252 with our own code. Any other encoding is Malformed.
Step 1, tests:
- `<a>sta<b>zzz</b>rt</a>` gives a.b = `zzz`, a = `start`, Complete.
- `<a k="v" l='w'>t</a>` gives a.k = `v`, a.l = `w`, a = `t`; `<a><b/></a>` gives only a.b = "".
- `<p:a xmlns:p="u">x</p:a>` gives only a = `x`.
- `<a>a\r\n\r\n b</a>` gives `ab`; `<a>foo äbar</a>` gives `fooäbar`.
- `<a>x &foo; &lt;b&gt; y</a>` gives `x&foo;<b>y` (xml-reference-kept).
- `<a k="x&amp;y&lt;"/>` gives a.k = `x&y<` and a = "" (xml-attribute-ampersand).
- `<a>]]>&foo;</a>` gives a = `]]>&foo;` and Malformed (xml-cdata-end, xml-hidden-error, xml-reference-kept). `]]>` in text stays whole.
- `<script>x</script>` gives script = `x` and Malformed at 0.
- A DOCTYPE with `<!ENTITY e SYSTEM "f">` gives one external_entity with an empty path.
- `<a>` 41 times gives Incomplete(Depth).
- a_dot_in_a_name_keeps_the_path_right: `<r><p.q><A…><B…><m>1</m></B><n>2</n></A><o>3</o></p.q><s>4</s></r>` with 500 letters A and 600 letters B ends with r.s = `4` (xml-long-path).
- an_entity_that_contains_itself_ends; nested_entities_hit_the_output_limit.
- One input each in UTF-16LE, UTF-16BE, ISO-8859-1 and windows-1252; an unknown encoding is Malformed.
- Every example line of xml.md as a table.
In every_limit_ends_with_incomplete, a comment names the limits that this decoder never charges, such as `layers`, which only nested decoding uses.
Step 2: see them fail, then write the decoder. Its own stack for elements and entities, no recursion.
Step 3: the rules and the golden test. What C++ reports:
- xml-attribute-ampersand: `&#38;` where the attribute has `&`.
- xml-cdata-end: `]>` for `]]>`, without the first bracket.
- xml-reference-kept: a reference to an entity that the document declares, or to an unknown one, is missing in text and in attribute values. After an unknown one, or after any error, `&lt;`, `&gt;`, `&amp;`, `&quot;` and `&apos;` in text are missing too. Numeric references and references in attributes are not. `<a>x &foo; &lt;b&gt; y</a>` gives a = `xby`, and `<a>&foo;&#60;y</a>` gives a = `<y`.
- xml-text-300: a run of text that starts with a byte from 0x80 on, or with a lone CR, is cut each time 300 or more bytes are collected, and each piece is trimmed. Example: `<a>ä`, letters x up to 300 bytes, ` y</a>` has no space before the y in C++.
- xml-long-path: once a path had 1,024 bytes and a name has a dot, the end of an element removes only the part after the last dot. In the test above C++ has `r.p.s` = `4` and all other fields as here.
- xml-encoding: with `us-ascii` and a byte from 0x80 on, or with `utf-16` for text of 8 bits, no field and an error. With another unknown name, the usual fields and an error.
- xml-hidden-error: the fields are the usual ones, but no error is reported. Whether there is one depends on the last problem that the parser notes: an unknown reference after an error is such a problem, and it is not reported. `<n:a k="1" k="1">&foo;</n:a>` has no error, `<n:a>&bar;</a>` has one.
- xml-after-error: the fields after the first error differ. `<a>x<b</a>` gives a.b = "". `<a k=v>x</a>`, `<a "x">y</a>`, `<a / >x</a>`, `<a k="&#0;v">x</a>` and `<ab?cde>x</ab?cde>` give no field. `<a k="v"l="w">x</a>` gives only a.k = `v`. All of them have an error.
For xml-after-error the golden file decides which forms the rule has to know. Name each form in the module docs, and let the rule produce the exact fields of C++ for it. If a form cannot be described, leave the input unexplained, do not accept it with a wider rule, and list the inputs in the pull request.
Entries in xml.md: xml-attribute-ampersand, xml-cdata-end, xml-encoding, xml-hidden-error, xml-long-path, xml-reference-kept, xml-text-300, and with `Consent: open` xml-after-error.
Shared list: `KNOWN` in the tests of crates/oas-eval/src/compare.rs. Add one block with a comment line `// XML.` at the end of the list, directly before `];`, and change nothing else in that file. Other tasks add blocks at the same place: if a merge conflicts, keep all blocks in the order of the task numbers. One input for each of the eight ids, from the golden file; xml-long-path is not in it, so use the input above.
Module lists, dispatchers, Cargo.toml of the crates and of fuzz, crates/oas-decode/tests/common and testdata/README.md are complete already. Do not change them, except for quick-xml as said above.
One commit: "Decode XML".
