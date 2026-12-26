# What the Rust code computes

These texts describe the behaviour of the decoders and the engine: grammars, tables, constants, orders and examples. They are the reference for the code and its tests. If a text and the code differ, one of them has an error.

The behaviour is that of the C++ agent, tag `v1.1.38-8` of its [public repository](https://github.com/benerages/openappsec-agent), unless a rule names an entry. An entry is an id such as `url-raw-byte`. It stands for an intended difference, and [docs/differences](../differences/README.md) has the reason and an example. The entries of a part are written together with its code.

Each text can be read on its own and names the C++ source. Examples show the result of the Rust code. Values in them are made up.

| Part | Texts |
|---|---|
| Limits | [limits](limits.md) |
| Text | [url](url.md), [text](text.md): percent encoding, pairs, lists, screened JSON; [header](header.md): header values, content types |
| Documents | [multipart](multipart.md), [xml](xml.md), [html](html.md), [confluence](confluence.md), [graphql](graphql.md), [php](php.md) |
| Binary data | [gzip](gzip.md), [binary](binary.md), [skipped](skipped.md): PDF, images, sensor data |
| Choice and nesting | [detect](detect.md): formats and statistics; [base64](base64.md), [select](select.md): which decoder; [deep](deep.md): values inside values |
| Detection | [signatures](signatures.md): the model and its patterns; [normalise](normalise.md), [scan](scan.md): one value; [score](score.md): its score |
| Request | [request](request.md): order, headers, findings, comparison with C++; [verdict](verdict.md): reputation and decision |
| Beside the C++ agent | [ring](ring.md): shared memory and connection; [messages](messages.md): what the nginx module writes; [observer](observer.md): the process that judges copies |

JSON has no text of its own here. Its rules are in `crates/oas-decode/src/json.rs` and in [docs/differences/json.md](../differences/json.md).

## Words

| Word | Meaning |
|---|---|
| `Complete` | the decoder read everything |
| `Malformed` | the input has an error. The fields are reported all the same, and the text is examined as it is as well |
| `Incomplete` | a limit was hit. What was found stays |
| byte, letter, space | bytes are compared as bytes. "Any case" means the ASCII letters. "White space" is space, tab, LF, VT, FF and CR |
| pattern | a PCRE2 pattern without options, applied to bytes: `.` does not match LF, and `$` also matches before a LF at the end |

The answers of the C++ agent for many inputs are in `crates/oas-eval/tests/golden`. The programs in `tools/golden` make them, and [testdata](../../testdata/README.md) says how.
