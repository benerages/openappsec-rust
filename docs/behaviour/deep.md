# Taking values apart

The deep decoder takes a value of the request apart, then the values in it, and so on. What is not taken apart any further is a leaf, and the scanner examines the leaves. In Rust this is `Deep`. The C++ sources are `DeepParser.cc`, `ParserBase.cc`, `ParserRaw.cc` and `KeyStack.cc` in `components/security_apps/waap/waap_clib`.

The choice of a decoder is in `select.md`, the Base64 test in `base64.md`, the tests of a value in `detect.md`.

## Locations and names

A value has a location and two names:

| Word | Meaning |
|---|---|
| own name | what the caller or the decoder directly around the value gave for this value alone, such as the name of a pair or the whole path in a JSON document. It can have dots of its own |
| full name | the own names of all values from the outermost one down to this one, joined with dots. The location does not belong to it |

A value of depth 1 has the same own name and full name. For `?q=a%3d1` the text `1` has the own name `a` and the full name `q.a`. In all lists of results, `name` is the full name.

Names and depth follow from the open decoders, so an error in one value does not change the names, locations or depths of others. Entry `name-restored`.

| Location | Own name of the outermost value | From |
|---|---|---|
| `url` | none; `url` for the segments | base of the URL |
| `url_param`, `referer_param` | name of the parameter | query |
| `referer` | none; `referer` for the segments | base of the referer |
| `header` | name of the header in lower case | headers |
| `cookie` | name of the cookie | header `cookie` |
| `body` | none | body |

- An empty own name adds nothing to the full name, not even a dot. There is one exception: if the outermost own name is empty and another one follows, the full name begins with a dot, such as `.a`. The base of a URL, the base of a referer and the body as a whole have no own name at all, so they do not count for this rule. In the steps below, a missing own name is an empty one.
- A name is kept as it is, with dots and NUL bytes and with any length up to the limits. Entry `long-name`.
- The key of a leaf is the name that the caller gave the value if the leaf has depth 0. Otherwise it is the full name.

The decoders give these own names to their fields:

| Decoder | Own name |
|---|---|
| `UrlEncoded`, `Pairs` | name of the pair |
| `Percent` | empty |
| `Delimited` | `pipe`, `sem`, `asterisk`, `comma`, `amp`, or the name of the stage for segments |
| a split by pattern | `sem`, `pipe` |
| `Json`, `Xml` | path in the document |
| `Html` | `html` |
| `Gzip` | `gzip` |
| `Binary` | `text` |
| `Multipart` | name of the part |
| `GraphQl` | name of the node |
| `ScreenedJson` | `json_unscreened` |
| Base64 | `#base64`, or the name before the `=` |

`#base64` is part of the full name but does not count for the key depth.

## Long values

Each value, also one that a decoder reports, is handled in parts of 65536 bytes. All parts but the last have exactly this length, however the bytes arrive. So a value of 70000 bytes has the parts `First` with 65536 and `Last` with 4464 bytes, and a value of up to 65536 bytes is one part `Only`. C++ makes parts of 16384 to 65536 bytes, whose borders depend on how the data arrives. Entry `long-value-parts`.

- The decoder is chosen from the first part and gets the later parts too.
- An empty piece of input is not the end of a value. Entry `empty-part`.

## Steps for one part

`v` is the part. "Depth" is the number of values around this one plus 1. It follows from the nesting alone. Entry `depth-lost`.

1. **Layers.** Each value is a layer, also a part of a split and a Base64 pair. Seven layers are allowed. A value in the eighth is a leaf as it is, and the result is `Incomplete(Layers)`.
2. The own name and the value are empty: nothing happens, whatever the full name is. So the empty last piece of `a=1|b=2|`, read as pairs, or a decoder that gets no bytes, gives no leaf.
3. **Names that are not taken apart.** The value is a leaf as it is if its full name is one of these: `x-chkp-csrf-token` in `cookie` or `header` at depth 1 and in `body` at any depth, and `__fn1522082288` in `cookie` at depth 1.
4. **Base64.** `base64::test(v, offset)`, but not for a part `Middle` at depth 1 with key depth 1. `First` and `Last` are tested each on their own.
   - `offset` is 1 for location `url`, depth 1 and a value that starts with `/`, else 0.
   - At depth 1 in `url_param` or `referer_param`, if the own name is not empty and the value is empty or `=`, the own name takes the place of the value from here on.

   | Result | What follows |
   |---|---|
   | `AsIs` | the value goes on |
   | `Single` | the decoded text takes the place of the value, also if it is empty. The full name gets `#base64` at its end, the own name stays. With `offset` 1, the text gets a `/` at the start |
   | `KeyValue`, not empty | the decoded text is a value inside this one, with this key as its own name. With `offset` 1, the key gets a `/` at the start. The value itself is not examined |
   | `KeyValue`, empty | the value goes on |
   | `Dual`, not empty | the decoded text is a value inside this one with the own name `#base64`, then the value goes on as well |
   | `Dual`, empty | the value goes on |

5. **Statistics** of `v` with decoded HTML entities. If `can_split_pipe` or `can_split_semicolon` is set, the note `TypeSample` with `v` follows.
6. **UTF-16.** If the statistics say so, the text is `v` in UTF-8. Otherwise the text is `v`. The choice of the decoder and the split still use `v`.
7. **Choice of the decoder** for `First` and `Only`, from `v`. In `cookie`, if there is no decoder and the statistics have `percent`: decode `%XX` and `+` in `v`, and choose again with the old statistics. If there is a decoder now, the text is decoded in the same way, and it is tested once more for UTF-16 with new statistics.
8. **Names with an operator.** The part is `Only` and `is_nosql_key(own name)`: the decoder gets the value as usual. In addition, the text `<own name>=<value>` is a leaf under the full name. If there is no decoder, `<own name>=<value>` takes the place of the text in the steps after this one. Entry `nosql-prefix`.
9. **Decoder.** It gets the text from the offset on, and its fields are values inside this one. If it ends without an error, the value itself is not examined. If it ends with `Malformed` or at a limit, the fields it reported stay, and the steps go on with the value itself.
10. **Body with a boundary that is not used.** The decoder of step 9 ended with `Malformed`, and all of these hold: depth 1, `body`, there is a boundary, not `has_bare_utf8`, no space character, a `&`, two `=`, no decoder `Binary` is open. Then the boundary is forgotten and the decoder is chosen again as in step 7. If this decoder ends without an error, the value itself is not examined. In every other case the steps go on with the value. Entry `value-not-lost`.
11. **Split.** Not in `url`. First by `;`, and only if this did nothing, by `|`:

    | Name | Condition |
    |---|---|
    | `sem` | `can_split_semicolon`, the statistics have `semicolon`, `v` is not empty |
    | `pipe` | `can_split_pipe`, the statistics have `pipe`, `v` is not empty |

    ```text
    sem   ([\w\=\-\_\.\,\(\)\%]+?);|([\w\=\-\_\.\,\(\)\%]+)|;()
    pipe  ([^|]*)\||([^|]+)|\|()
    ```

    - All matches in `v` are taken. In each of them exactly one group took part, which is the next piece. The index of a piece counts all pieces, also empty ones.
    - A piece that is not empty is a value inside this one with the own name `sem` or `pipe`.
    - One match is enough. Then the value itself is not examined.
    - A leaf carries `split` only if it is the piece itself, not something inside it, and only if its index is not 0.
12. **Text of the form `name={...`.** `json_param` of the text gives a name and a value: this is a value inside this one, with this name as its own name, and the value itself is not examined. If the match has an empty name and an empty value, or there is no match, the steps go on. Entry `value-not-lost`.
13. The text is a leaf, unless the full name and the text are both empty. Its depth is the number of values around it, so 0 for a value of the request itself.

## What a leaf carries

| Field | Meaning |
|---|---|
| `depth` | number of values around it |
| `key_depth` | number of names in the path, plus 1 for the location. `#base64` does not count |
| `split` | see step 11 |
| `binary` | a decoder `Binary` is open around it |
| `root` | the decoder of the outermost value |
| `window` | which part of a long value it is |

## Notes

| Note | When |
|---|---|
| `XmlEntity` | a DTD declares an entity with a system id. C++ reports a value with a fixed text instead |
| `Wbxml` | a body is WBXML, see `select.md` |
| `TypeSample` | step 5 |
| `Skipped` | a file or sensor data was recognised, see `skipped.md` |

## Limits

- One budget counts the whole request. Bytes count as input only in the first layer, deeper ones count as work and output.
- Open objects, arrays and elements count for `depth` over all layers.
- Each statistics pass, Base64 test, choice of a decoder and decoding of entities counts the length of the value as work.
- If a limit is hit inside a value, the fields up to there stay, the value itself is a leaf too, and the result is `Incomplete`.

## Examples

Full name and value of each leaf, in their order:

| Location and full name | Value | Leaves |
|---|---|---|
| `body` | `{"a":"x=1&y=2"}` | `a.x` `1`, `a.y` `2` |
| `body` | `{"a":1} x` | `a` `1`, then the whole text with an empty name |
| `url_param`, `q` | `aGVsbG8gd29ybGQ=` | `q.#base64` `hello world` |
| `url_param`, `q` | `k=aGVsbG8gd29ybGQ=` | `q.k` `hello world` |
| `url_param`, `q` | `a;b;c` | `q.sem` `a`, `b` and `c`. The last two carry the split |
| `url_param`, `q` | `<abcd>x</abcd>` | `q` and the text itself |
