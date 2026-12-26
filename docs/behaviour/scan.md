# Scanning one value

`scan` says whether a value is suspicious and which keywords and patterns it has. The score comes later, see `score.md`. The C++ source is `WaapAssetState::apply` in `components/security_apps/waap/waap_clib/WaapAssetState.cc`.

The patterns and the lists come from the model, see `signatures.md`. The transformations are in `normalise.md`.

## Input and result

| Input | Meaning |
|---|---|
| `value` | the value as it is |
| `stage` | `Url`, `Referer`, `Header`, `Cookie` or `Other`. Parameters and the body are `Other` |
| `binary` | the value comes from binary data |
| `split` | `;` or `\|`, only for the second and later pieces of a split |

The result depends on nothing else. Learning acts only before the scan, on the choice of the decoders, and after it, on which keywords count.

| Result | Meaning |
|---|---|
| `findings` | none if the value is not suspicious. "Suspicious" does not mean "attack" |
| `keywords` | words, each once except where a step says otherwise |
| `regexes` | texts that `pattern_regex_list` matched |
| `patterns` | name of a pattern to the texts it matched |
| `unescaped` | `U`, see below. Only a suspicious value has it. The golden answers have an empty text for the others |

The stage chooses some lists of the model:

| Stage | Early exit pattern on the value as it is | Ignored keywords | Ignored patterns | Flag |
|---|---|---|---|---|
| `Url`, `Referer` | `ignored_for_url.regex` = `^[\w/_\-\&]+((\.(js\|css\|woff\|woff2\|json\|html\|jpeg\|png))\|/)$` | `ignored_for_url.keys` | `ignored_for_url.patterns` = `regex_sqli_14` | url |
| `Header`, `Cookie` | `ignored_for_headers.regex` = `^$` | `ignored_for_headers.keys` | `ignored_for_headers.patterns` | header |
| other | none | `global_ignored.keys` = `all and or from null` | `global_ignored.patterns` = empty | none |

| List | Content |
|---|---|
| `ignored_for_url.keys` | `--` `&` `/wp` `/admin` `/upload` `/includes/` `character_encoding` `/uploads` `/cgibin` `/home` `all` `and` `or` `from` `null` |
| `ignored_for_url.patterns` | `regex_sqli_14` |
| `ignored_for_headers.keys` | `;` `code_execution_fast_reg_0` `\|` `all` `and` `or` `from` `null` |
| `ignored_for_headers.patterns` | `--` `=` `;` `&` `/` `\|` `os_cmd_sep_medium_acuracy` `code_execution_fast_reg_0` |
| `global_ignored.keys` | `all` `and` `or` `from` `null` |
| `global_ignored.patterns` | empty |
| `ignored_for_nospace_long_value` | `--` `=` `;` `&` `/` |

The numbers and lists are those of the model of the tag. The patterns are searched in bytes. `$` in the pattern for early exit also fits before a LF at the end.

These patterns are constants of the code and not in the model:

| Pattern | Use |
|---|---|
| `nospaces_long_value_re` | `filter_long` |
| `evasion_hex_regex` | `hex_near_path`, steps 19 a and b |
| `evasion_bad_hex_regex` | `bad_hex`, steps 19 c and d |
| `utf_evasion_for_dot` | `utf_dot`, steps 19 e and f |
| `BAD`, `DOT` | what steps 19 c to f replace, without `P` |
| `"\s*,\s*"` | step 18 |

## One pass

A pass searches one text with `specific_acuracy_keywords_regex_list`, `words_regex_list` and, except in the first pass, `pattern_regex_list`. The words of the gate are searched once for a text and serve all lists. The matches are handled as `signatures.md` says: matches of the first two lists give keywords and patterns, those of the third one give regexes and patterns.

"Has pattern X" always means: a **name** in `patterns` **contains** X. The names with a use here:

| X | Keys |
|---|---|
| `os_cmd_ev` | `os_cmd_ev_fast_reg642a` |
| `quotes_ev` | `quotes_ev_fast_reg_0` to `_4`, `quotes_ev_fast_regab4e` |
| `comment_ev` | `comment_ev_fast_reg_0` |
| `path_traversal` | `path_traversal`, `_0` to `_3`, `65ba`, `6625`, `913d` |
| `quotes_space_ev_fast_reg` | `quotes_space_ev_fast_reg9d52` |
| `os_commands` | 37 keys |
| `evasion` | `hi_acur_fast_reg_evasion*`, `detect_evasion_high_acuracy_*`, `evasion_high_acuracy*`, `sqli_detection_evasion*`, `evasion_wildcard_regex_*`, `regex_xss_evasion_0` |
| `url` | `url_scanning*`, `url_scanning_regex_0` |
| `acur`, `high`, `hi_acur`, `fast_reg` | many; all of `specific_acuracy_keywords_regex_list` contain `acur` |

## Before the first pass

| Step | Condition | What happens |
|---|---|---|
| 2 | stage is not `Other` | If the pattern for early exit matches the value: not suspicious |
| 3 | always | `unquoted = unquote(value)` with `+` as a space |
| 4 | always | `binary`, if the flag is set, or `is_binary_text(unquoted)`, or `is_binary_text(value)` |
| 5 | always | `U = unescape(value)`. `long`, if `longtext_re` = `\w{16,}\|(\.(jpg\|jpeg\|png\|gif)$)` matches in `U`. `decoded = false` |
| 6 | always | A pass over `U` **without** `pattern_regex_list` |
| 7 | always | `filter_long`. Then, if not `binary`, `words` = `count(U)` |

`words` starts at 0 and stays 0 if `binary`. The numbers of the steps are those of the C++ source, where step 1 is a cache that does not change results.

## The other passes

`U` never changes from here on. Each step makes its own text `T` from `U` or from the value; no step uses the `T` of another one. What a pass finds is **added** to the result. Only step 20 can discard it.

The common form of a step:

```text
if condition:
    T = transformation
    before = number of keywords
    if T != compare: pass over T with all three lists
    if number of keywords == before: "nothing new"
    else if not binary:              "found", then recount(T)
```

- "Something new" means a new **keyword**. New regexes and patterns stay in the result but do not count here.
- `recount(T)`: `words = min(words, count(T))`.
- `drop(x)`: `x` goes to the list of names that step 23 removes. Nothing is removed before that.
- If something new was found and `binary` is set, neither action runs.

| Step | Condition | `T` | Compare with | Nothing new | Found (not binary) |
|---|---|---|---|---|---|
| 8 split | stage is not `Cookie`, split type given, `U` is not all digits (empty counts as all digits) | `;` + `U` for `sem`, `\|` + `U` for `pipe` | always scanned | see below | see below |
| 9 os_cmd_ev | has pattern `os_cmd_ev` | in `U`, left to right: `[cc]` with two equal bytes becomes `c`; other `[` stay | `U` | drop `os_cmd_ev` | recount |
| 10 quotes | has pattern `quotes_ev` | delete `quotes_ev_pattern` = `\"\|\'\|\*\|\$\*\|\$@\|\<>` from `U` | `U` | drop `quotes_ev` | recount |
| 11 invalid hex | `contains_invalid_hex(value)` | `unescape(fix_invalid_hex(value))` | `U` | none | `decoded = true`, recount |
| 12 broken UTF-8 | `find_broken_utf8(value, unquoted)` | `unescape(fix_broken_utf8(the one that matched))` | `U` | none | `decoded = true`, recount |
| 13 comment | has pattern `comment_ev` | delete `comment_ev_pattern` = `\/\/.*[\r\n]+` from `U` | `U` | drop `comment_ev` | recount |
| 14 path | has pattern `path_traversal` and `U` contains `2f` | **the value** with `2f` replaced by `/` | `U` | drop `path_traversal` | recount |
| 15 tab | `U` contains a tab | `U` without tabs | `U` | none | append keyword `tab_character_evasion` (no check for duplicates), recount |
| 16 quotes and space | has pattern `quotes_space_ev_fast_reg` | delete `\"\s*\"` from `U` | `U` | drop `quotes_space_evasion` | recount |
| 17 `%c0` | `has_bare_utf8(value)` | the value; `%c0` to `%c0%`, then `%C0` to `%C0%`; then `unescape` | `U` | none | `decoded = true`, recount |
| 18 comma | `U` up to its first NUL contains `"\s*,\s*"` | delete all matches in the whole of `U`, then `unescape` | `U` | special, see below | special |
| 19 a hex | `U` contains `0x` and `hex_near_path(U)` | `U`; `0x` to `\x`; `unescape_unicode` | `U`; scan with **`long = false`** | none | `drop_hex_noise`, recount |
| 19 b hex raw | the same for the value | the same from the value | the value; `long = false` | none | same |
| 19 c bad hex | `U` contains `%` and `bad_hex(U)` | replace all `BAD` in `U` by `/`, then `unescape` | `U` | none | `decoded = true`, recount |
| 19 d bad hex raw | the same for the value | the same from the value | the value | none | same |
| 19 e dot | `U` contains `%` and `utf_dot(U)` | replace all `DOT` in `U` by `.`, then `unescape` | `U` | none | `decoded = true`, recount |
| 19 f dot raw | the same for the value | the same from the value | the value | none | same |
| 20 caret | the value contains `^` and something else | the value without `^` | always scanned | see below | see below |
| 21 a evasion | has pattern `evasion` | see below | `U` | drop `evasion`; `esc = false` | `decoded = true`, recount |
| 21 b shell | `esc`, or `U` has a byte 0x07-0x0D, a `\` or `//` | see below | `U` | drop `evasion` | `decoded = true`, recount |
| 22 second decoding | not `decoded`, not `binary`, not `long`, `has_percent_encoding(U)` | `unescape(U)` | `U` | drop `evasion` | `decoded = true`, recount |
| 23 | always | remove the dropped names; see the shared rules |  |  |  |

A condition "has pattern" looks at everything found up to this step. So the pass of an earlier step can enable a later one, never the other way.

`Scratch::steps` gives the steps of the last value whose condition held, in order, also if the text was equal and there was no pass. The names are those of this table with their number, such as `8 split` and `19 a hex`; step 17 is `17 %c0`. Steps 2 to 7 and 23 are not in the list.

`decoded` has only one effect: step 22 is left out.

### Step 8, split

`sep` is `;` or `|`, and `F` = `probing`, `os_cmd_sep_medium_acuracy` and `sep`.

1. A pass over `T`, then `filter_long`.
2. If no keyword is outside of `F`: `drop` all three of `F`. The decision falls here. Keywords of later steps do not change it.
3. If not `binary`: `recount(T)`. If this adds `probing`, step 23 can remove the keyword, but the flag `probing` stays.

### Step 9

`[cc]` needs all four bytes. The two in the middle are equal, with any value. After a replacement, go on behind the `]`, otherwise behind the `[`.

### Step 18

After the pass, whether it found something or not, and also if `binary`: `decoded = true` and `recount(T)`.

### Step 19

`P` is one byte of `[\w.%?*/\\]`.

| Name | Meaning |
|---|---|
| `hex_near_path(s)` | some `0x` + two digits `[0-9a-f]` at offset `p` for which `free(p)` holds and which has a `P` directly after it or directly before it |
| `free(p)` | false only if the two bytes before `p` are both `[0-9a-f]` **and** the two bytes before those are neither `0x` nor `%u` **and** the byte before those is not `%` |
| `BAD` | `%[cC]1%([19][cC]\|[pP][cC]\|8[sS])` |
| `bad_hex(s)` | `BAD` with a `P` directly after or directly before |
| `DOT` | `%[cC]0%[562aAfFeE][eE]` |
| `utf_dot(s)` | `DOT` with a `P` directly after or directly before |

`hex_near_path` is the pattern `evasion_hex_regex` in `signatures.md`. `P` has to stand next to one place. The replacement then changes **all** places, also those without.

`drop_hex_noise` looks at every keyword, old and new. It drops those that have less than 2 bytes, those that are `os_cmd_sep_medium_acuracy` or `character_encoding`, and those that contain one of `os_cmd_high_acuracy_fast_reg`, `regex_code_execution`, `quotes_ev_fast_reg`, `encoded_`, `medium_acuracy` and `high_acuracy_fast_reg_xss`. `drop` works by prefix.

### Step 20, caret

1. Copy keywords, regexes and patterns, and make the pass over `T` into the copy. The code makes no copy: it remembers the lengths of the lists and cuts them back to discard.
2. If the copy has as many keywords as before: discard it.
3. The copy counts if it has a pattern `os_commands`, or if **any** of its keywords, also an old one, has less than 2 bytes or contains `cmd`, `command`, `os_` or `exec`. Otherwise discard it.
4. If it counts, it takes the place of the three lists, and `recount(T)` follows, **also if `binary`**. `decoded` stays as it is.

### Step 21

a. `V` is `U` with `0x` replaced by `\x` and `%u` by `\u`, without NUL bytes, then `unescape_unicode`. `T` is `V` without the matches of `un_escape_pattern`, then a space, then `V` with a space for each match. The pattern is `\/\*|\*\/|\/\*\*\/|\'\s*\.\'\s*|\\\n`. `esc` is true at the start if there is a pattern `evasion`.

b. `T` is made from `U` byte by byte: 7 to 13 become the letters `a b t n v f r`. A `\` is left out. A `/` is left out if the byte before it **in `U`** is a `/`. Everything else stays.

## Shared rules

`filter_long`: if `^[^\s]{16,}$` matches `U`, the keywords in `ignored_for_nospace_long_value` are removed. This always tests `U`, and it happens only in steps 7 and 8.

`count(s)` gives the number of words and can add keywords:

1. `repeat` is the number of bytes that are equal to the byte before or to the one before that. The bytes before the start are equal to no byte. `words` is the number of ASCII letters that do not follow an ASCII letter, so digits and `_` separate words. For `ls -la`, `repeat` is 0 and `words` is 2; for `aaaa` 3 and 1; for `abab` 2 and 1; for `a.b_c1d` 0 and 4.
2. If the flag `repetition` is not set and `repeat > 100`: set it and append the keyword `repetition`.
3. `k` is the number of keywords that are not ignored. `repetition` counts.
4. If the flag `probing` is not set, `k != 0` and `k + 2 > words`: set it and append the keyword `probing`.

Both flags hold for the whole scan.

Step 23, removing names: for each dropped name `x`, remove every keyword that **begins with** `x` and every name in `patterns` that **contains** `x`. Regexes stay.

## Decision

1. Only for `Header` and `Cookie`: remove every keyword that is a part of the text `\(/);$=`, such as `(`, `/` or `);`. Remove the names in `patterns` that **are** an ignored pattern.
2. `k` is the number of keywords that are not ignored, `r` the number of regexes that are not in the ignored patterns.
3. `force`, for `Url` and `Referer`: has pattern `url`.
4. Go on only if `k + r > 2`, or has pattern `acur`, or `force`, or one of the flags `repetition` and `probing`. Otherwise: not suspicious.
5. Search `U` with `pattern_regex_list` only. The words of the gate are those of step 6.
6. If not `binary`, there is a regex, the flag `probing` is not set, and the number of keywords and regexes + 2 is more than `words`: set the flag and append `probing`. Ignored keywords count here.
7. Compute `k` and `r` again. `acc` is 0 without a pattern `acur`, 2 if there is also a pattern `high` or `hi_acur`, else 1.
8. **Suspicious** if `k + acc + 2 * r > 2`, or `force`, or one of the flags `probing` and `repetition`, or has pattern `fast_reg`. Otherwise not suspicious.

The flags stay when their keywords are removed. So a value can be suspicious without any keyword: the value `foo` with the split `;` in the stage `Other`.

## Work and limits

Each pass counts the length of its text as work once, whatever the number of its lists. If the limit is hit, the other steps are left out, but step 23 and the decision still run, and the result is `Incomplete`. The findings up to there stay.

- `unescape` counts the length of the value that it gets, also in a step. The other transformations and the tests of the conditions count nothing. Their number is fixed and each one is linear.
- A step whose text is equal has no pass and counts none.
- If the value is equal to `U`, step 19 b would search the text of step 19 a again and find nothing new. It is in the list of steps, but it has no pass and counts none.
- If the limit is hit in the pass of a step, this pass finds nothing. The step then drops nothing and does not count words.
- After a limit, step 5 of the decision adds no regexes, because `find` returns at once. The decision uses what was found before.
- An early exit counts no work and is `Complete`.

### `ValueWork::Bounded`

The rules above are those of `Unbounded`. With `Bounded`, a scan has limits of its own, see `limits.md`, and does not search a text twice.

**Repeated texts.** A pass is left out if the same text was searched before for this value with the same `long`. It would find nothing new, so the result is the same. It counts no work, and the step goes on as if the pass had found nothing new. If the text is `U`, only `pattern_regex_list` is searched, because the first pass left it out; this uses the words of the first pass and counts nothing. If `filter_long`, step 20, step 23 or the decision removes something that a search has found, the text can be searched again.

**Work.** What does not fit the limit is not begun. The other steps are left out, as after any limit, and the result is `Incomplete(Work)`. A request can leave a scan less than the share of its length, also nothing.

**Texts.** Every text that a match adds to `keywords`, `regexes` or `patterns` counts with its length, if it is not there yet. What step 20 discards does not count. If a text does not fit:

- This text and all later ones of the scan stay only in a short form: the first 64 bytes that are no white space, and spaces up to a length of 65 bytes. A text of up to 64 bytes stays as it is, so it is never equal to a short form.
- Whether a match is new is decided by its whole text. Of each longer text a hash is kept for that. Two texts with the same short form are two entries, as they are without the limit. The score takes equal keywords once, so it takes these two as one. If the limit is reached between the keyword and the pattern of one match, the two texts differ in form, and the name of the pattern can count as one more word. The scan is `Incomplete(Output)` in any case.
- The keyword, the regex and the name of the pattern still count for the steps, the decision and the score. The score leaves out white space too, and the longest word of the model has 30 bytes.
- The result is `Incomplete(Output)`, also if a limit for work is hit later in the same scan.

The short forms are not counted.

## Responses

`scan_response` for a header value or the first 2048 bytes of the body of a response:

| Rule | Value |
|---|---|
| Transformation | none: no decoding, no lower case |
| Patterns | `resp_body_words_regex_list`, then `resp_body_pattern_regex_list`, for headers too |
| Gate | none, every pattern runs, with at most 5 matches each |
| Flags | `long` and `binary` are false |
| Result | the matches of **both** lists give keywords. `regexes` and `unescaped` stay empty |
| Suspicious | at least one keyword |
| Work | the length of the value twice, once for each list. After a limit, what the first list found stays |
