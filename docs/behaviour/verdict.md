# Verdict of a request

`evaluate` turns the best finding of a request into a verdict: block or pass, and why. It only reads the state of the asset and returns the changes as events. `commit` in `oas-learn` applies them. The C++ sources are `D2Main.cc`, `FpMitigation.cc`, `BehaviorAnalysis.cc`, `WaapConversions.cc` and `Waf2Engine.cc` (`decideAutonomousSecurity`) in `components/security_apps/waap/waap_clib`.

Input is the source, the user agent, the normalised URI and the best finding (`request.md`) with its location, name, keywords and score. The rules for numbers are in `score.md`. A request without a finding has no keywords and the score 0.

## Order

1. With keywords: `fp_factor`, else 0.
2. Reputation: one event `Clean`, `Attack` or `Observed`, and the standing of the client after it.
3. Mean and variance in the verdict are the ones after this event.
4. With keywords: the class, the event `Classified`, and the final score.

## Factor for false positives

`fp_factor = (trunc(P * 2) div 3 + 3.3) * (trunc(U * 2) div 3 + 3.3) / 10`

`trunc` cuts towards zero and `div` is an integer division. `U` and `P` are the stored scores of the URI and of the name, 10 if they are unknown. The result is between 1.089 and 8.649. For a new state it is 8.6490000000000009; after 20 false positives for one URI and name 1.8489999999999998, after 40 it is 1.089.

**Class**, by the relative reputation `rel` after the event:

| Condition | Class |
|---|---|
| `rel < 1.5`, and the pair of URI and name was not seen yet | `TruePositive`; the pair counts as seen |
| else `rel > 5`, and the pair of user agent and source was not seen yet | `FalsePositive`; the pair counts as seen |
| else | `Unknown` |

`count` in the event says whether the counters change. It is false for the class `Unknown`, and if there are more than 3 keywords and one of them is `probing`.

When the event is applied with `count`: the counters of the URI and of the name go up by 1, for true or for false positives. Every 20th time, all stored scores are computed again: `tp = TP + 51`, `score = 10 * tp / (10 * FP + tp)`. `fp_factor` was read before, so this acts from the next request on.

## Reputation

A new state has the mean 40, the variance 100, the count `n` = 1000 and `avg_count` = 20. There are three maps: by source, by user agent, and by both. An entry has `legit`, `attacks` and `missed`, all 0 for a new client, and a mark for the cleanup.

| Keywords | Event | Effect on all three entries |
|---|---|---|
| none | `Clean` | `legit` + 1 |
| more than 2, or none of them is `probing` | `Attack` with `strength = score * fp_factor / 10` | if `punish`: `missed` + 1 and `attacks + round(strength, 5) * 8` |
| else | `Observed` | none |

`punish` is true if `strength > 1.0` and the location is `url`, `url_param` or `body`. A request that hit a limit never counts as `Clean`: without keywords its event is `Observed`.

After the effect, the standing is computed. For `Attack` this happens twice, also without `punish`, and only the second result counts. Each time changes the mean.

| Value | Formula |
|---|---|
| `cd(c, p)` | `trunc((p + 1) * 100 / (p + c + 1))` |
| `m` | `100 - cd(5, missed)` |
| `s` | `cd(legit + max(40 - trunc(avg_count), 1) + 20, attacks * 4)` |
| `l` | `(100 - s) * 4 / 5 + 20` |
| `c` | `trunc((67 + m) / 2)` |
| reputation of one entry | `c * l * m / 100 / 100` |
| `abs` | (source + user agent + both) / 3 |

The factor 67 is a constant. Examples: `cd(5, 0)` = 16, `cd(5, 1)` = 28, `cd(4, 40)` = 91, `cd(40, 0)` = 2.

Only if `abs > 1.0`, with `m0` as the mean before:

```text
mean = (mean * n + abs) / (n + 1)
var  = (var * n + (abs - m0)^2) / (n + 1) - (mean - m0)^2
n   += 1
```

Then, with the new values:

```text
mu  = (mean + 100) / 2
sd  = (sqrt(var) / 0.15 + 5) / 2
rel = 10 * round(0.5 + 0.5 * erf((abs - mu) / sd / 2), 3)
```

`abs` is `absolute` and `rel` is `relative` in the standing.

**Cleanup.** Before an event, if `n` is a multiple of 200,000: `avg_count` becomes the mean of `legit` over the entries by both, 0 without entries. Then entries with the mark are deleted, and the others get the mark. `Reputation::view` already shows the state after this.

- An event does not take the mark away, whatever the texts of the client are. So an entry goes at the second cleanup after it was made, also if it was used in between. Entry `mark-without-text`.
- Each of the events `Clean`, `Attack` and `Observed` makes the three entries if they are missing, also if it has no effect on them.
- The cleanup is looked at once before an event. The first of the two updates for `Attack` can pass a multiple of 200,000 without one.
- An event with `abs <= 1.0` does not change `n`. While `n` stays at the same multiple, the cleanup is not repeated. Entry `one-cleanup-per-count`.

**Bounds.** Each map with texts from requests holds at most 100,000 entries, and the one that was made first makes room. The maps do not keep the texts. A key is a digest of 128 bits with a secret random key, so an entry has a fixed size, and all maps together take less than 200 MiB. The digest of a pair includes the length of each text, so pairs are not joined texts. Entry `bounded-state`. All of this state is in memory, except the counters of URIs and names.

## Final score

```text
final = score * (10 - rel * 0.8) / 10 * fp_factor / 10
final = min(final * 2, 10)
```

Without keywords it is 0.

| Final score | Threat |
|---|---|
| exactly 0 | `None` |
| < 1 | `Info` |
| < 3 | `Low` |
| < 6 | `Medium` |
| >= 6 | `High` |

| `Confidence` | Policy value | Blocks from | Final score |
|---|---|---|---|
| `Critical` (default) | `critical` | `High` | at least 6 |
| `High` | `high` | `Medium` | at least 3 |
| `Medium` | `medium` | `Low` | at least 1 |
| none | not in prevent mode | never | never |

`None` and `Info` never block because of the score.

## Decision

1. Protection is off: pass, `Cause::Off`, no events. The other steps do not follow, so nothing is logged.
2. Without an exception that accepts: the steps above, also for a request without a finding. They give threat, block and the numbers.
3. Within 2, in the phase `Final` or if the final score blocks the request: the event `LearnScore`.
4. Within 2, if the score does not block, a limit was hit, the rules prevent and `Rules::incomplete` is `WhenIncomplete::Block`: block, `Cause::Incomplete`. Threat, numbers and events stay as they are.
5. An exception rejects: block, `Cause::Rejected`. A threat of `None` becomes `Info`.
6. Otherwise, an exception accepts: pass, `Cause::Accepted`.
7. `force_log` is set in 5 and 6 and if any exception matched, unless the exceptions suppress the log.
8. `log` is set if the threat is above `Info`, if a limit was hit, or if all requests are logged.

The exceptions for the whole request are asked twice: before the verdict after the headers and before the one at the end. An exception can name a parameter of the body, which is known only after the body was examined. So the first time only the URI and the headers count, and the second time the names and values of the body count too. An exception that accepts because of the head counts at the end as well.

If one exception rejects and another accepts, step 2 is left out and the request is blocked. If step 2 is left out, all numbers of the verdict are 0.

| Field | Rule |
|---|---|
| `complete` | false if the request hit a limit. A finding of such a request is judged like any other |
| `cause` | `Incomplete` if `WhenIncomplete::Block` is what blocks the request. With `Report` the verdict only says that it is not complete |

### Requests over a limit

`Rules::incomplete` is a switch. C++ has no common budget, so only `Report` can be compared with it. `judge` in `oas-eval` measures it with `--switch incomplete=report` or `incomplete=block`.

| `WhenIncomplete` | With `prevent` | Without `prevent` |
|---|---|---|
| `Report` | the score decides | logged |
| `Block` | blocked, with `Cause::Incomplete` if the score alone does not block | logged |

- With both values the verdict has `complete` false and `log`, also if an exception accepts the request. Only if the protection is off nothing is logged.
- An exception that accepts wins over the limit. One that rejects gives `Cause::Rejected`.
- The limit itself teaches nothing. A verdict has the same events with both values: `Observed` if there are no keywords, and `LearnScore` only as in step 3. So a block because of a limit in the head has no `LearnScore`.
- A limit in the head blocks after the headers, and the body is not read. A limit in the body blocks at the end.
- With `CommitMode::Twice` a clean head before a limit in the body still counts as one clean request, with both values: its `Clean` was applied after the headers.
- A skipped file and sensor data are no limit. Such a request is complete.

## Twice or once

The verdict is reached after the headers and again at the end, with the best finding up to then. A block after the headers ends the request.

| `CommitMode` | Events are applied |
|---|---|
| `Twice` | after each of the two verdicts, as in C++. A clean request counts twice |
| `Once` | after the last verdict only. This is the one at the end, or the one after the headers if it blocks. A clean request counts once |

The verdict after the headers is the same with both, for the same state. With `Once` the verdict at the end reads the state as it was before the request. So these values can differ from `Twice`:

| Value | `Twice` | `Once` |
|---|---|---|
| Mean after one clean request in a new state | 40.043896207584829 | 40.021970029970028 |
| Class in `LearnScore`, for an attack in a header of a client that is known for attacks | `Unknown`: the first event has marked the pair of URI and name as seen | `TruePositive` |
| Final score at the end, for an attack in the URI that is not blocked after the headers | includes the event of the same request after the headers, so it can be higher | does not include it |
| Request that an exception accepts only at the end | the events after the headers are applied | no events are applied |

An exception that accepts because of the head leaves no events with either of them.

All of this is the same for API and application configurations.

`LearnScore` carries the class, the pool of the finding's location (`base_scores` without a finding), the keywords, the pairs, whether the text is HTML, and the relative reputation, or 10 with `any_score`. `Evidence` has this option. It changes nothing else in the verdict. The text is HTML if it has more than 3 `</`, or if it is longer than 30 bytes and has more than 5 matches of `<html|<p|<div|<img|<ul|<li|<body|<a`. In C++ this event can change the scores of the model after 5000 learned keywords. Here it is only returned; `commit` does not apply it.

`evaluate` and `commit` use the same function `step`, so the standing in the verdict is the one that the state has afterwards. If other requests were committed in between, the event is applied to the newer state.

## Examples

A new state for each block, applied after each run. The input is the score, the location and the keywords.

| Input | Run | `relative` | `absolute` | Class | Final score |
|---|---|---|---|---|---|
| no keywords | 1 | 4.37 | 61.991999999999997 | `Unknown` | 0 |
| no keywords | 200 | 4.43 | 63 | `Unknown` | 0 |
| 5.0, `url_param`, `a` `b` | 1 | 1.58 | 19.077119999999997 | `Unknown` | 7.5557664000000013 |
|  | 2 | 1.3 | 12.4488 | `TruePositive` | 7.7495040000000017 |
|  | 3 | 1.2 | 9.2915199999999984 | `Unknown` | 7.8186960000000001 |
|  | 4 | 1.15 | 7.4240000000000022 | `Unknown` | 7.8532920000000006 |
|  | 6 | 1.12 | - | `Unknown` | 7.8740496000000011 |
| 2.0, `header`, `a` | 1 | 4.37 | 61.991999999999997 | `Unknown` | 2.2501238400000001 |
| 9.5, `body`, `a` `probing` | 1 | 4.37 | 61.991999999999997 | `Unknown` | 10 |
| 9.5, `body`, `a` `b` `probing` | 1 | 1.42 | 15.500159999999999 | `TruePositive` | 10 |
| 100 clean, then 4.0, `url_param`, `a` | 101 | 2.51 | 32.192639999999997 | `Unknown` | 5.5298246400000011 |

| State after | Mean | Variance |
|---|---|---|
| 1 clean | 40.021970029970028 | 100.3827821169839 |
| 2 clean | 40.043896207584829 | 100.76383772176204 |
| 200 clean | 43.804773333333294 | 155.72814436195583 |
| 1 attack 5.0 `url_param` | 39.958237764471065 | 100.67244135978424 |

A new client with one keyword in a header:

| Stage 1 | Final | Threat | `critical` | `high` | `medium` |
|---|---|---|---|---|---|
| 1.5 | 1.687593 | `Low` |  |  | block |
| 2.0 | 2.250124 | `Low` |  |  | block |
| 2.5 | 2.812655 | `Low` |  |  | block |
| 3.0 | 3.375186 | `Medium` |  | block | block |
| 5.0 | 5.625310 | `Medium` |  | block | block |
| 8.0 | 9.000495 | `High` | block | block | block |
| 10.0 | 10 | `High` | block | block | block |
