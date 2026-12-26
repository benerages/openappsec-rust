# Data of the C++ agent

Both files come from the agent of [open-appsec](https://github.com/openappsec/openappsec), tag `v1.1.38-8` of its [public repository](https://github.com/benerages/openappsec-agent). Copyright (C) 2022 Check Point Software Technologies Ltd., Apache License 2.0, see [LICENSE](../LICENSE). They are compressed with `gzip -9n`.

| File | Content |
|---|---|
| `waap.data.gz` | the model: patterns, lists of keywords and scores. An unchanged copy of `components/security_apps/waap/resources/waap.data` |
| `patterns.tsv.gz` | the 2005 patterns of the model and their translation for Rust |

The model has this SHA-256 when it is unpacked:

```sh
gunzip -c testdata/waap.data.gz | sha256sum
# fa59e952a0559376ba3b5a90211881a4b0bfd15f47dbb30101587c8365064e87
```

Columns of `patterns.tsv.gz`:

| Column | Meaning |
|---|---|
| `list` | list of the model, or the place of a single pattern |
| `index` | place in the list, from 0. Empty for a single pattern |
| `name` | name of the group in the pattern |
| `compiles` | whether the pattern works in `regex-automata` without a change |
| `feature` | what it needs otherwise |
| `pcre2` | the pattern as in the model |
| `rust` | the translation, see [signatures.md](../docs/behaviour/signatures.md) |

## Answers of the C++ agent

`crates/oas-eval/tests/golden` has inputs (`NAME.cases.jsonl.gz`) and the answers of the C++ agent (`NAME.oracle.jsonl.gz`), one JSON object per line and in the same order. All inputs are artificial. The programs in `tools/golden` derive them from the examples in `tools/golden/seeds.py`, with a fixed start for the random numbers, so two runs give the same bytes.

```sh
python3 tools/golden/decoders.py --oracle 'request_oracle --data DIR'
python3 tools/golden/values.py --oracle 'request_oracle --data DIR'
python3 tools/golden/stage2.py --oracle 'request_oracle --data DIR'
python3 tools/golden/sequence.py --oracle 'request_oracle --data DIR --policy policy.json --sequence'
python3 tools/golden/patterns.py --pcre2 libpcre2-8.so
```

`request_oracle` is the tool in the agent's repository that runs the C++ code. `DIR` is the folder with `waap.data`. The answers were made on amd64.

- An input of a decoder is there once as a whole and once in three pieces. Both have the answer for the whole input.
- `pattern_ranges` has the first five matches of a pattern in a text, found with PCRE2 10.49. The next search starts at the end of the match before.
- `phase1` and `urlencoded_options` belong to the decoders for JSON and URL-encoded fields.

### What each file tests

Bytes are in Base64, except the words in `active` of `gate`, which are plain text. Every line has `id`. If the text names an entry for a case, Rust gives another answer there.

**Decoders.** Input: `parser`, `args` if the parser needs them, and `chunks`, the pieces of the input. Answer: `fields`, a list of name and value, and `error`, true if C++ reports an error.

| File | Text | Arguments |
|---|---|---|
| `percent`, `pairs`, `screened` | [text](../docs/behaviour/text.md) | |
| `delimited` | [text](../docs/behaviour/text.md) | `separator`, and `name`, the name of all fields |
| `urlencoded_options` | [url](../docs/behaviour/url.md) | `separator`; `percent` and `plus`: whether escapes and `+` are decoded |
| `header_value` | [header](../docs/behaviour/header.md) | |
| `content_type` | [header](../docs/behaviour/header.md) | The answer has the field `type` with the text of the media type, and `boundary` if it is not empty |
| `multipart` | [multipart](../docs/behaviour/multipart.md) | `boundary` |
| `xml`, `html`, `confluence`, `graphql`, `php`, `gzip`, `binary` | the text of the same name | |
| `pdf` | [skipped](../docs/behaviour/skipped.md) | |
| `file` | [skipped](../docs/behaviour/skipped.md) | `type`: `png`, `jpeg` or `pdf` |
| `sensor` | [skipped](../docs/behaviour/skipped.md) | `source` |
| `phase1` | [docs/differences](../docs/differences) for JSON and URL-encoded fields | none: `&` as the separator, everything is decoded |

`xml` and `html` have no input of less than 8 bytes. The examples in the two texts have such inputs.

**Functions of a value.** Input: `function` and `value`. Answer: `result`.

| File | Function | Remark |
|---|---|---|
| `function_unescape` | `unescape` in [normalise](../docs/behaviour/normalise.md) | |
| `function_invalid_utf8` | `fix_invalid_hex` in [normalise](../docs/behaviour/normalise.md) | |
| `function_broken_utf8` | `fix_broken_utf8` in [normalise](../docs/behaviour/normalise.md) | without the test `find_broken_utf8` |
| `function_percent` | `is_url_encoded` in [detect](../docs/behaviour/detect.md), then `unquote` in [normalise](../docs/behaviour/normalise.md) | **not `unquote` alone**: if `is_url_encoded` is false, no escape is decoded. `plus`: whether `+` becomes a space, in both cases |
| `function_utf16` | `utf16_to_utf8` in [detect](../docs/behaviour/detect.md) | the value as it is if `Stats::utf16` is not set |
| `function_url_encoded` | `is_url_encoded` in [detect](../docs/behaviour/detect.md) | |
| `function_is_json` | `looks_like_json` in [detect](../docs/behaviour/detect.md) | |
| `function_json_param` | `json_param` in [detect](../docs/behaviour/detect.md) | `found`, `key` and `value`. A match without a `{` has `found` and two empty texts |
| `function_prefixed_json` | `prefixed_json` in [detect](../docs/behaviour/detect.md) | -1 means none |
| `function_screened_json` | `is_screened_json` in [detect](../docs/behaviour/detect.md) | |
| `function_html_tag` | `starts_with_html_tag` in [detect](../docs/behaviour/detect.md) | the value counts up to its first NUL |
| `function_base64_test` | `test` in [base64](../docs/behaviour/base64.md) | `offset` is 0 if it is missing. `variant` is `as-is`, `single`, `key-value` or `dual`. `file` is 0 for none, 1 PNG, 2 JPEG, 3 PDF |
| `function_base64_decode` | `replace` in [base64](../docs/behaviour/base64.md) | `text`, and how many runs were `decoded` and `deleted` |
| `function_normalise_uri`, `function_normalise_param` | functions of the same name in [score](../docs/behaviour/score.md) | |
| `function_sample_type` | `Samples::types` in [signatures](../docs/behaviour/signatures.md) | list of names |
| `function_is_binary` | `Samples::is_binary` in [signatures](../docs/behaviour/signatures.md) | |
| `function_is_wbxml` | `is_wbxml` in [detect](../docs/behaviour/detect.md) | |

**Detection.**

| File | Text | Input | Answer |
|---|---|---|---|
| `pattern_ranges` | translation of the patterns in [signatures](../docs/behaviour/signatures.md) | `value` | `matches`: pairs of the number of a pattern and its ranges, as start and end. The number is the row of `patterns.tsv.gz`, from 0 |
| `gate` | "Which patterns run" and "Running the patterns" in [signatures](../docs/behaviour/signatures.md) | `value`, searched as it is | see below |
| `apply` | [scan](../docs/behaviour/scan.md) | `value`; `stage`; `binary`; `split`: `sem`, `pipe` or null | `suspicious`, `keywords`, `regexes`, `patterns` (name to texts), `unescaped`. `regex_errors` is always 0. The stages `resp_header` and `resp_body` belong to `scan_response` |
| `score` | "Collecting the scores" and "Result" in [score](../docs/behaviour/score.md) | `keywords`, `pool` | `score`; `parts` and `coefs`: score and coefficient of each part, in order; `pairs`: the names of the pairs and links |
| `stage2` | [verdict](../docs/behaviour/verdict.md) | `events`, one after the other on a new state. `repeat` says how often an event comes, once if it is missing | a list with the standing after each event, after its last repeat: `final` (final score), `reputation` (`relative`), `absolute`, `fp_factor`, `class` (0 unknown, 1 false positive, 3 true positive), `mean`, `variance` |

- `gate`: C++ also lists the groups without a name inside a pattern, as pairs with an empty name. The test leaves these pairs out.
- `gate`: `active` has the active words. A word with a suffix such as `_napost` stands there as its base word, so a word can come several times. The empty word is one of them. `specific`, `words` and `patterns` have the matches of `specific_acuracy_keywords_regex_list`, `words_regex_list` and `pattern_regex_list`, as pairs of the name of the group and the text.
- `score` takes `keywords` **as the scored list**. The steps in "The scored list", which drop keywords inside of others, are not done. For keywords with a NUL, see "Keys with a NUL byte" in the same text.
- Lists of keywords, matches and words are sorted by bytes and keep repeats.

**Whole requests.** Made by `tools/golden/requests.py`, which also checks the rules that each request shows. The text is [request](../docs/behaviour/request.md).

| File | What is different | Data |
|---|---|---|
| `request` | nothing: a new state, no exceptions, nothing learned | |
| `request_policy` | exceptions | `policy` |
| `request_learned` | types and keywords that were learned for some fields | `learned` |
| `policy`, `learned` | the exceptions and the learned data of the two sets above | |
| `request_pieces` | made by `tools/golden/pieces.py`: long values, and errors that only Rust reports. Nothing else is different from `request` | |
| `sequence` | made by `tools/golden/sequence.py`: the state goes on from one request to the next. The answers begin with the line that describes the run | `policy` |
