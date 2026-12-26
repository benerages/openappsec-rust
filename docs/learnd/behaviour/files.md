# Files of the learning

The files that agents and SmartSync exchange: names, form, reading and writing. In Rust they are in the modules `text`, `read` and `write` of `oas-learn-core`. The Go source is `internal/pkg/db/s3/s3.go` and `internal/app/learning/handlers` of SmartSync, tag `v1.1.38-5`, built with Go 1.27, whose `encoding/json` works with the code of version 2 and the rules of version 1.

[learning](learning.md) says what is done with the content.

In the examples, `T` is a tenant, `A` an asset, `W` a window such as `window_1_2`. `\xNN` stands for one byte.

## Names

`Y` is one of the types `Indicators/Confidence`, `Indicators/Trust`, `Type/Confidence`, `Type/Trust`.

| File | Content | Kind in [steps](steps.md) | Written by |
|---|---|---|---|
| `T/A/Y/W/<agent>/data.data0` and other names below `W/` | what was seen in a window | `window`, for trust `trust` | agent |
| `T/A/ScannersDetector/W/<agent>/data.data` | sources and what they sent | `monitor` | agent |
| `T/A/CentralizedData/W/<agent>/data.data` | the same for all types in one file | `central` | agent |
| `T/A/Y/processed/confidence.data`, for trust `T/A/Y/processed/data.data` | state of the agent | `state`, `trust` | agent |
| `T/A/Y/remote/confidence.data` for the two types `Confidence` | state of the levels | `state` | SmartSync |
| `T/A/Y/remote/data.data` for the two types `Trust` | state of the trusted sources | `trust` | SmartSync |
| `T/A/ScannersDetector/remote/state.data` | the last five windows | `scanners` | SmartSync |
| `T/A/Y/W/msrv/carry-on.data` for the two types `Confidence` | data that waits for window `W` | `window` | SmartSync |
| `T/A/tuning/decisions.data` | decisions | `decisions` | tuning |

`<agent>` can have several parts, for example an id and the id of an instance. An agent may send several files for one window: `data.data0`, `data.data1`. Every file below `W/` counts, whatever its name; only `.../msrv/carry-on.data` is treated in another way for the types `Confidence`.

## From bytes to JSON

| Step | Rule |
|---|---|
| 1 | An empty file is damaged |
| 2 | The file begins with `1f 8b`: it is gzip and is unpacked. Any other file is taken as it is |
| 3 | The result must be one JSON value, with white space (space, tab, LF, CR) around it. Anything else is damaged, also an empty result, a byte order mark and text after the value |

Go tests for valid JSON first and unpacks everything else. No JSON text begins with `1f`, so both ways give the same.

The result of reading is a value and the encoding, plain or gzip, or one of: damaged, a limit was reached, the storage failed. A file that is not there is not the same as a damaged one.

### Gzip

| Input | Result |
|---|---|
| a complete member | its content |
| several members one after the other | their contents joined, one JSON value |
| the end is missing: within the packed data, within the checksum, or before both | everything that could be unpacked up to there. If this is a whole JSON value, the file is good, else damaged |
| the file ends within the header of the first member | damaged |
| after a complete member, the file ends within the header of the next one. This includes any 1 to 9 bytes there, whatever they are | the content of the members before |
| 10 or more bytes after a member that are no gzip header | damaged |
| packed data with an error | damaged |
| checksum or length does not match | damaged |
| the header has a checksum of its own that does not match, or another method than 8 | damaged |
| a file name or comment in the header longer than 511 bytes | damaged |

```text
gzip("{}")                          => {}
gzip("{") + gzip("}")               => {}
gzip("{}") without its last 8 bytes => {}
gzip("{}") without its last byte    => {}
gzip("{}") + "\x00"                 => {}
gzip("{}") + 10 bytes "\x00"        => damaged
1f 8b                               => damaged
gzip("{\"a\":1") complete           => damaged
gzip("")                            => damaged
```

How far a file without its end can be unpacked differs a little. In a block with its own table of codes, Go reads the next code only if there are as many bits left as the code for the end of the block has, which are at most 15. Rust reads each code whose bits are all there. So the last characters can be missing in Go only.

### Depth

At most 10'000 arrays and objects can be open at the same time, counted from the outermost one. A file with 10'001 is damaged. This also counts in fields that nobody reads. The reader must not use the stack of the thread for this.

## From JSON to values

### Text

A text is Unicode. What is no text is replaced, first byte by byte, then for escapes:

| In the file | Becomes |
|---|---|
| each single byte that does not belong to a valid UTF-8 sequence | one U+FFFD. A sequence that is cut off gives one for each of its bytes |
| `\ud800` to `\udbff` directly followed by `\udc00` to `\udfff` | the one character that both mean |
| any other single surrogate escape | one U+FFFD |
| all other escapes of JSON | the character |

```text
"\xff"               => U+FFFD
"\xed\xa0\x80"       => U+FFFD U+FFFD U+FFFD
"\xe2\x82A"          => U+FFFD U+FFFD A
"\xf0\x9f\x98"       => U+FFFD U+FFFD U+FFFD
"\ud800" (escape)    => U+FFFD
"\ud800A" (escape)   => U+FFFD A
"\ud800\ud83d\ude00" => U+FFFD U+1F600
"\ude00\ud83d"       => U+FFFD U+FFFD
```

`String::from_utf8_lossy` of Rust gives one U+FFFD for a cut sequence, so it cannot be used. Two keys that become the same text are the same key. Control characters below 0x20 inside a string, and escapes that JSON does not know, make the file damaged.

### Fields

- Names of fields ignore case, like `strings.EqualFold`: ASCII letters, and in addition `ſ` (U+017F) equals `s` and the Kelvin sign (U+212A) equals `k`. `Window_Logger`, `KEY` and `confidence_ſet` are found. `_` counts: `windowlogger` and `window-logger` are other names.
- Unknown fields are skipped, whatever their value is. An agent writes some, for example `tracking_keys`.
- The names in an object used as a map (sources and keys in `scanners`, `older`, and `logger`, `indicators` and `types` in `central`) are data. They are compared exactly.
- A known field with a wrong kind of value, for example a number where a list is expected, makes the whole file damaged. The same holds for a wrong element in a list.
- A top level value `null` is like `{}`. Any other top level value that is no object is damaged.
- A missing field has the value of "Without the field" in the tables below.

### `null`

| Where | Effect |
|---|---|
| list, map, `unifiedIndicators` | the field becomes "none", as if there were no elements |
| text, number, boolean, object such as `value` of `confidence_set` | nothing happens, the field keeps the value it has: `""`, 0, false or that of an earlier field with the same name |
| element of a list | an element that nothing was read into: `""`, or an object with an empty key and no values. For repeated fields see below |
| entry of a map | the entry exists with an empty value: false for an indicator in `scanners`, 0 for a window in `older`, no sources in `central` |

### Numbers

| Kind | Rule |
|---|---|
| whole number (`version`, `second`, `last_window`, windows in `older`) | only digits with an optional `-`, in the range of 64 bits. `1.0`, `1e2` and `9223372036854775808` make the file damaged. `-0` is 0 |
| level | the nearest 64-bit floating point number. A number that is too large, such as `1e999`, makes the file damaged. `1e-999` is 0 |

### Repeated fields

A field can occur more than once in an object. Texts, numbers and booleans take the last value. For the others:

- **Object** (`value` in `confidence_set`): the fields of the second object are written over those of the first one.
- **List:** the list has as many elements as the last occurrence. An element does not begin empty: it begins with the value that was last at this place, and the new fields are written over it. A place keeps its last value even if a list in between was shorter. `[]` and `null` forget all places.
- **Map** (`older`, `Monitor`, `indicators`, `types`): the entries are joined. An entry with the same name is replaced as a whole. This also holds for a name that occurs twice in one map.
- **`central`**: the last occurrence of `unifiedIndicators` counts, and for one key the last entry of `logger`. If `logger` itself occurs twice in one object, its entries are joined like a map. The lists `trustedSources` and `totalSources` follow the rule for lists within one object.

In these examples each line is the content of an object, and the result is the object after reading:

```text
"key":"a","KEY":"b"                              => key b
"value":["1","2"],"value":["3"]                  => value 3
"value":["1","2"],"value":[null,"3"]             => value 1 3
"value":["1","2","3"],"value":["4"],"value":[null,null,null]
                                                 => value 4 2 3
"value":["1"],"value":[],"value":[null]          => value ""
"value":["1"],"value":null                       => value none
"window_logger":[{"key":"a","value":[{"key":"x","value":["1","2"]}]}],"window_logger":[{"key":"b"}]
                                                 => window_logger b: x: 1 2
"value":{"first":["a"],"second":5},"value":{"second":6}
                                                 => value first a, second 6
"older":{"a":{"x":{"1":3}}},"older":{"a":{"y":{"2":4}},"b":{"z":{"3":5}}}
                                                 => older a: y: 2=4; b: z: 3=5
```

## The files

"Written again" is what Go writes when it stores an object that it has read from `{}`. The kind is that of [steps](steps.md).

### Window of values

`window`, for both types `Confidence`, also for data that waits:

```json
{
    "window_logger": [
        {
            "key": "url_param#q",
            "value": [
                {"key": "", "value": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]},
                {"key": "x", "value": ["192.0.2.1"]}
            ]
        }
    ],
    "older": {"url_param#q": {"x": {"192.0.2.1": 13}}}
}
```

| Field | Kind | Without the field |
|---|---|---|
| `window_logger` | list of key and values | empty list |
| `window_logger[].key` | text, a parameter | `""` |
| `window_logger[].value` | list of value and sources | none |
| `window_logger[].value[].key` | text, an indicator or a type. `""` for indicators and `unknown` for types stands for all sources of the key | `""` |
| `window_logger[].value[].value` | list of text, the sources | none |
| `older` | key, value, source, number of a window. Only in data that waits; ignored in a window of an agent | none; written only if it has at least one entry |

`{}` written again: `{"window_logger":[]}`.

### State of the levels

`state`:

```json
{
    "version": 1,
    "confidence_set": [
        {
            "key": "url_param#q",
            "value": {
                "first": [
                    "x"
                ],
                "second": 0
            }
        }
    ],
    "confidence_levels": [
        {
            "key": "url_param#q",
            "value": [
                {
                    "key": "x",
                    "value": 112.5
                }
            ]
        }
    ],
    "last_window": 14
}
```

| Field | Kind | Without the field |
|---|---|---|
| `version` | whole number. 0 has a meaning of its own, all other values mean the same | 0; 0 is not written |
| `confidence_set` | list of key and learned values | none |
| `confidence_set[].value.first` | list of text | none |
| `confidence_set[].value.second` | whole number, a time of the agent | 0 |
| `confidence_levels` | list of key and levels | none |
| `confidence_levels[].value[]` | `key`: text, `value`: level | `""`, 0 |
| `last_window` | number of the last window that was learned | 0; 0 is not written |

`{}` written again: `{"confidence_set":null,"confidence_levels":null}`.

There are two ways to write it:

- **A computed state** has `version` 1 and `second` 0. An empty state is `{"version":1,"confidence_set":[],"confidence_levels":[]}` and `last_window`, if it is not 0.
- **A copy** of the state of the agent keeps `version`, `second`, the order of the lists, repeated entries, white space and all keys. Only unknown fields are missing, and `version` and `last_window` if they are 0.

```text
{"tracking_keys":["a"],"confidence_set":[{"key":" k","value":{"first":["b","a","b"],"second":48036}}],"confidence_levels":[]}
  copied: {"confidence_set":[{"key":" k","value":{"first":["b","a","b"],"second":48036}}],"confidence_levels":[]}
```

### Trusted sources

`trust`, the same form for a window and for the state:

```json
{"logger": [{"key": "url_param#q", "value": [{"key": "x", "value": ["192.0.2.1", "192.0.2.2"]}]}]}
```

`{}` written again: `{"logger":[]}`. A value without sources and a key without values stay in the state. Go writes `"value": null` for them, Rust `"value": []` (entry `empty-list`). Both programs read both.

### Sources of a window

`monitor`: a list of sources, each with keys, each with indicators.

```json
{"monitor": [{"key": "192.0.2.1", "value": [{"key": "url_param#q", "value": ["x", "y"]}]}]}
```

`{}` written again: `{"Monitor":null}`. SmartSync never stores this file.

### State of the detection of scanners

`scanners`: a list of windows, the oldest one first. Each maps source, key and indicator to a boolean.

```json
{"LastMonitors": [{"Monitor": {"192.0.2.1": {"url_param#q": {"x": true, "y": true}}}}, {"Monitor": {}}]}
```

The boolean is written as `true`. An indicator with `false` or `null` counts as present all the same. `{}` written again: `{"LastMonitors":[]}`. A window that is read without `Monitor` is written with `"Monitor": null`.

### Centralised data

`central`:

```json
{
    "unifiedIndicators": {
        "trustedSources": ["192.0.2.1"],
        "logger": {
            "url_param#q": {
                "totalSources": ["192.0.2.1", "192.0.2.2"],
                "indicators": {"x": ["192.0.2.1"]},
                "types": {"long_random_text": ["192.0.2.2"], "email_address": ["192.0.2.1"]}
            }
        }
    }
}
```

All fields may be missing. `{}` and `{"unifiedIndicators":null}` are files without data. `{}` written again: `{"unifiedIndicators":null}`. `{"unifiedIndicators":{}}` written again: `{"unifiedIndicators":{"trustedSources":[],"logger":null}}`. An entry of `logger` that is `{}` or `null`, written again: `{"totalSources":[],"indicators":{},"types":{}}`.

### Decisions

`decisions`:

```json
{"decisions": [{"decision": "benign", "eventType": "parameterName", "eventTitle": "q"}]}
```

Three texts, `""` without the field. Other fields are ignored. `{}` written again: `{"decisions":null}`.

## Writing

- UTF-8 with 4 spaces of indentation, as in the example of the state; an empty list is `[]`, an empty object `{}`; no LF at the end. Only the meaning matters to the readers.
- The fields have the order of the tables. Rust writes the lists of a computed state sorted by the bytes of the key, so that the same state gives the same bytes. Go writes them in random order.
- Characters: `"`, `\` and characters below 0x20 are escaped. `<`, `>` and `&` are written as they are. Go writes U+2028 and U+2029 as escapes.
- With gzip, the whole text is one member. The level is free.
- Levels: the shortest decimal number that gives the same bits again. The form is that of JavaScript: without an exponent from 1e-6 up to below 1e21, else with one digit before the point and an exponent without leading zeros, with `+` for large numbers.

```text
20            20
12.5          12.5
0.1 + 0.2     0.30000000000000004
0.000001      0.000001
1e-7          1e-7
1.5e-10       1.5e-10
100000000000000000000   100000000000000000000
1e21          1e+21
-0            -0
```

## Limits of the Rust code

A limit ends the reading with its own error; the file does not count as damaged. The job then fails, and the state stays as it is. Nothing is cut silently.

| Name | Default | Counts |
|---|---|---|
| `text_bytes` | 64 KiB | one key, value or source after decoding, in bytes of UTF-8. A U+FFFD that replaces something has three |
| `unpacked_bytes` | 256 MiB | one file after unpacking |
| `memory_bytes` | 160 MiB | what the job keeps in memory, over all of its files |
| `files` | 10'000 | files of one window |

- Exactly the limit is still allowed: a text of 65,536 bytes is read, one of 65,537 bytes ends the reading. It is the same for every limit of `oas-learnd`, so that a number in a table is the largest value that works.
- One budget is made per job and is used for all of its files. After it has run out, every further request fails.
- The memory that is counted is never smaller than what is really used, also for many very short texts.
- A file is read as a stream. A gzip file that unpacks to 1 GiB ends after 256 MiB.
- In a gzip file, each member after the first one counts 4 KiB for `unpacked_bytes` besides its content. The packed file itself can have up to 1 MiB more than `unpacked_bytes`.
- A text that occurs many times is stored once.
- Unknown fields are read without storing them. They count for `unpacked_bytes` only.
