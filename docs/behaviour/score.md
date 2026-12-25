# Score of one value

`score_field` turns the findings of one value into a score. It is pure: the same input gives the same result. The C++ sources are `WaapScanner.cc` (`getScoreData`), `WaapScores.cc`, `ScoreBuilder.cc`, `WaapKeywords.cc` and `IndicatorsFiltersManager.cc` in `components/security_apps/waap/waap_clib`.

What happens with the score of a request is in `request.md` and `verdict.md`.

## Numbers

| Rule | Detail |
|---|---|
| All arithmetic is `f64` | Integer steps are named where they occur |
| Some constants are C++ `float` | `0.3f` = `0.3_f32 as f64`; `0.8f` = 0.80000001192092896; `1.4f` = 1.399999976158142 |
| Evaluate left to right as written | `a * b / c * d / e` is not regrouped |
| `trunc` = cast to `int` | towards zero; all values here are in range |
| `round(v, p)` | `(v * 10^p).round() / 10^p`; half away from zero, as `f64::round` |

Two results count as equal if they differ by at most 1e-9 of their size.

## From findings to keywords

1. The set of all `keywords`. For each entry of `patterns`: add its name, but only if none of its texts is a keyword.
2. The event `Indicators` with this set and the filter key. It comes from the unfiltered set, and the caller of `score_field` sends it unless an exception ignores the value.
3. Remove what was learned as harmless, see below. These keywords go to the list `filtered`.
4. Remove the keywords that `filter_parameters` of the model lists for exactly this name of the parameter, as it is and not normalised. They do not go to `filtered`.
5. Remove all of `remove_keywords_always`, unless `any_score` is set. They do not go to `filtered`.
6. If `wbxml` is set: remove the keywords that `wbxml_data_kw_filter` matches as a whole. They go to `filtered`. `wbxml` is set if the body was recognised as WBXML, or if the content type says so, the depth is 0 and the location is `body`.
7. The rest, sorted by bytes, is `keywords`. The verdict and learning use this list.
8. The scored list and the score follow.

`score_unfiltered` is the score of the same findings without steps 2 to 4.

### What was learned

A keyword is removed in step 3 if one of these holds:

- `is_confident(filter key, keyword)`, or the same with the keyword without white space at both ends.
- A learned type of the parameter begins with `free_text`, and the parameter is not HTML. It is HTML if `html_input` was learned, or if the filter key ends with `.html` and is longer than that. This removes every keyword.
- The keyword belongs to a learned type of the parameter, by the table `waap_kw_type_map` of the model.
- `is_confident(name of a learned type, keyword)`, again also without white space.
- An exception for this field ignores the keyword.

### The scored list

1. Remove all white space (space, tab, LF, VT, FF, CR) from each keyword, also inside. Keep repeated ones.
2. `J` is all of them, joined with one space.
3. For each `k`: `n` is how often `k` occurs in `J` without overlap. For an empty `k`, `n` is the length of `J` + 1.

| Case | Result |
|---|---|
| `n < 2` | add `k` |
| `n >= 2`, `k` occurs more than once as a whole entry | add `k` once |
| `n >= 2`, otherwise | drop `k`: it is part of another keyword, or occurs twice in itself plus others |

4. Sort by bytes. This is `scored`.

The order in `J` does not matter, because no `k` has a space. This search counts as work, the length of `J` for each keyword, before the search begins. `score_unfiltered` needs a list of its own, which counts too. If steps 3 and 4 remove nothing that would stay otherwise, both scores come from one list, and it counts once. If the limit is hit, `score_field` ends with an error and there is no `scored`; its caller then gives the value the highest score that one of its keywords has alone.

## The model

| Location | Pool |
|---|---|
| `header` | `headers_scores` |
| all others | `base_scores` |

The object `waap_scores` of the model has one of two forms:

| `version` | Content |
|---|---|
| missing or 0 | one pool, becomes `base_scores`; keys go through `unquote` with `+` as a space |
| 1 | map `scorePools`: name to pool; keys are not decoded |
| other | an error, see below |

In JSON, a map is a list of objects with `key` and `value`. Of two entries with the same key, the first counts:

```json
{"keyword_data":[{"key":"select","value":{"false_positives":0,"true_positives":1,"score":1.5,"type":1}}],
 "keyword_stats":{"false_positives":0,"true_positives":1}}
```

```json
{"version":1,"scorePools":[{"key":"base_scores","value":{"keyword_data":[],"keyword_stats":{"false_positives":0,"true_positives":1}}}]}
```

`type` is the number of the kind, and `special_links` is a list of texts. Version 1 needs the pool `base_scores`, because it stands in for every pool that is missing.

An entry that is missing, or has another form or another `version`, is an error at loading. There is never a part of a model.

| Object | Required | Optional |
|---|---|---|
| Keyword | `false_positives`, `true_positives`, `score`, `type` | `coef` and `new_score` together, else both 0; `special_links` |
| Statistics | `false_positives`, `true_positives` | `intercept` and `log_nnz_coef`; if both exist, the pool is linear |

A pool with an empty `keyword_data` is never linear, whatever its statistics say.

The kinds are 0 unknown, 1 keyword, 2 combination and 3 special combination. The score of an entry is `new_score` if the pool is linear, else `score`. A number that is not finite, a score below 0, and any other value in the place of a number are the error `LoadError::Number`. A `type` that is none of the four numbers is another form.

| Lookup | No such pool | No such keyword in the pool |
|---|---|---|
| score, coefficient, links, statistics | `base_scores` is used | the default, no links |
| kind | unknown | unknown |

| Name | Value | Used for |
|---|---|---|
| `DEFAULT_KEYWORD_SCORE` | 2.0 | unknown keyword |
| `DEFAULT_KEYWORD_COEF` | 0.3 as `f32` | unknown keyword, linear model |
| `DEFAULT_COMBI_SCORE` | 1.0 | cap of the default for a pair |
| `DEFAULT_COMBI_COEF` | 0.8 as `f32` | unknown pair, linear model |

The model of the tag is version 0. It has 3714 entries, 720 keywords and 2994 combinations, with scores from 1 to 10. It is not linear and has no pool for headers.

### Keys with a NUL byte

29 keys of the model have a NUL byte. Entry `score-key-nul`:

- The whole key counts, with everything after the NUL. The NUL is one of the file, so `%00` in version 0 does not end a key.
- If no entry has the key that is left without the NUL and what follows, that key gets an entry too, with the content of the first entry of the file that gives it. In this model, this is only the empty key, with the score 10 of the key `"\x00"`.

`"\x00"` is a keyword of one NUL byte.

| Keywords | Scores | Result |
|---|---|---|
| the empty keyword | 10 | 3.25 |
| `"\x00"` | 10 | 3.25 |
| `"\x00"`, `/etc/passwd` | 10, 10, 8.558177360815987 | 6.061146807360763 |
| `"\x00\x00"` | 4.344798280141932 | 2.1385475087762194 |
| `"\x01\x00\x00"`, `repetition` | 3.8666171235491125, 1, 3.801751342513644 | 3.1524760605457383 |

`score.oracle.jsonl.gz` has the answers of C++, so they differ for lists that have a keyword with a NUL. `golden_score` therefore compares twice:

1. With a copy of the model in which each key is cut at its first NUL and the first entry of a key stays: all lists give the numbers of C++.
2. With the model as it is: lists without such a keyword give the numbers of C++. In all others, no part and no result is below the one of C++.

## Collecting the scores

Input is `scored`, here `k[0]` to `k[n-1]`. If it is empty, there are no scores.

1. **Keywords** in their order: score (default 2.0) and coefficient (default 0.3).
2. **Pairs** of neighbours, with the name `k[i] + " " + k[i+1]`. Every name goes to `pairs`.

| Case | Score | Coefficient |
|---|---|---|
| the kind is special combination | default (see below) | 0.8 as `f32` |
| in the model | from the model, also if 0 | from the model |
| not in the model | default (see below) | 0.8 as `f32` |

   The default is 1.0 if the pool is not `base_scores` by name. Otherwise it is half the sum of the two scores, with 2.0 for an unknown keyword, but at most 1.0.

3. **Links**, directly after the pair of the same `i`. Start with `j = i + 1`. For each link of `k[i]` in the order of the file: advance `j` while `k[j] < link`. If `k[j]` is the link, the name is `k[i] + " " + k[j]`. If this name is new for the value, add it to `pairs` and add its score (default 0.0) and coefficient (default 0.8). Then `j` goes on by 1.

The order is: all keywords, then for each `i` the pair and its links. `parts` is this list of scores.

## Result

| Pool | Formula | No keywords |
|---|---|---|
| not linear | `s = 1.0`; for each score `x`: `s = 10 - (10 - s) * 10 / (x / 3 + 10)` | 1.0 |
| linear | `lo = intercept + nnz * ln(n + 1)`, then add each coefficient in order (`n` = number of coefficients); `1 / (1 + exp(-lo)) * 10` | `10 / (1 + exp(-intercept))` |

The sums are computed from left to right.

| Keywords | Scores | Result |
|---|---|---|
| none |  | 1 |
| `nosuch` | 2 | 1.5625 |
| `probing`, `repetition` | 1, 1, 1 | 1.8431741129871462 |
| `select`, `union` | 1, 10, 10 | 5.1008064516129039 |
| `../`, `/etc/passwd` | 10, 10, 6.8783018560940592 | 5.8817246902353508 |
| `/etc/passwd`, `select` | 10, 1, 1 | 3.6784599375650364 |
| `nosuch1`, `nosuch2`, `nosuch3` | 2, 2, 2, 1, 1 | 3.0549486618756507 |

A linear pool with the coefficients 0.5, -0.25 and 0.3 (as `f32`), intercept -2 and `log_nnz_coef` 0.1 gives 2.1225759155800645, and without keywords 1.1920292202211755.

## Names

`normalise_uri` and `normalise_param` replace numbers and identifiers, so that learning sees one name for many.

| Function | Rule |
|---|---|
| `normalise_uri(s)` | cut at the first `?`. Split at `/`. A segment becomes `_num` if it consists only of hex digits and `-`, has at least one decimal digit, and either consists only of decimal digits or has at least 6 hex digits (digits count). An empty segment stays |
| `normalise_param(s)` | each longest run of letters and digits becomes `_num` if it is all decimal digits, or all hex digits and at least 6 long, also without a decimal digit, so `facade` becomes `_num`. All other bytes stay |

```text
normalise_uri "/users/42?x=1" => "/users/_num"
normalise_uri "/commit/9f1ce07" => "/commit/_num"
normalise_uri "/facade" => "/facade"
normalise_uri "" => ""
normalise_uri "a" => "a"
normalise_uri "/12-34" => "/12-34"
normalise_uri "/a1-b2c3" => "/_num"
normalise_param "a.12.b" => "a._num.b"
normalise_param "abc123" => "_num"
normalise_param "deadbeef" => "_num"
normalise_param "facade" => "_num"
normalise_param "12345" => "_num"
normalise_param "a1b2c" => "a1b2c"
normalise_param "a[0].id" => "a[_num].id"
normalise_param "x_9f1ce07_y" => "x__num_y"
normalise_param "" => ""
normalise_param "." => "."
normalise_param "1" => "_num"
normalise_param "12g" => "12g"
normalise_param "\xc3\xa91" => "\xc3\xa9_num"
```

`filter_key(location, name, uri, referer path)` is the key for everything that is learned:

| Location | Key |
|---|---|
| `header`, `cookie`, `url_param` | `<location>#` and `normalise_param(name)` |
| `referer_param` | `url_param#` and `normalise_param(name)` |
| `body` | `body#` and `normalise_param(name)`. If the name is empty, `body#` and `normalise_uri(uri)` |
| `url` | `url#` and `normalise_uri(uri)` |
| `referer` | `url#` and `normalise_uri(referer path)` |

For the location `referer`, URI `/a` and referer path `/users/42` the key is `url#/users/_num`.

The referer path is the value of the header after the first `://`. If the text from there to the first `/` equals the header `host`, the path begins at this `/`. Otherwise the host stays in front of it.
