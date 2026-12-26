# Multipart bodies

The decoder for `multipart/form-data`. The C++ source is `ParserMultipartForm.cc` in `components/security_apps/waap/waap_clib`.

It gets the boundary from the header `Content-Type`. The delimiter is `--` and the boundary. The decoder reports one field for each part: the name of the part and its data. Name and data can be empty and of any length.

## States

A byte in a state causes an action and leads to the next state. "Again" means that the next state looks at the same byte. A byte that no row has is an error: the input is `Malformed` from there on, and the rest is not read.

| State | Byte | Action | Next |
|---|---|---|---|
| start | next byte of the delimiter | - | start |
| start, delimiter complete | CR, then LF | begin part: number + 1, the name is empty | key start |
| key start / key | letter or `-` | append to header name | key |
| key start / key | `:` | the header name ends. It can be empty | value start |
| key start / key | CR, also after letters, which are then dropped | - | headers almost done |
| headers almost done | LF | - | part start |
| value start | 0x20 | skip | value start |
| value start | other | again | value |
| value | not CR | belongs to the header value | value |
| value | CR | the header value ends | value almost done |
| value almost done | LF | evaluate the header, see below | key start |
| part start | any, also CR | report key = part name; again | part data |
| part data | not CR | value byte | part data |
| part data | CR | hold back CR | almost boundary |
| almost boundary | LF | hold back LF, index 0 | boundary |
| almost boundary | other | value gets CR; again | part data |
| boundary | next byte of the delimiter, not the last | hold back | boundary |
| boundary | last byte of the delimiter | **field done** | almost end |
| boundary | other | value gets CR LF and the matched bytes; again | part data |
| almost end | `-` | - | final hyphen |
| almost end | CR | - | part end |
| final hyphen | `-` | - | end |
| part end | LF | begin part | key start |
| end | any | ignored | end |

- The input is `Complete` only if it ends in the state "end". Data after the last delimiter is not read.
- The data of a part is reported when its delimiter is complete. If the input ends before, that part is not reported.
- The data ends before the CR LF that stands directly before the delimiter. This CR LF does not belong to the data, also if it is the first thing after the headers. So an empty part has two line breaks after its last header line: the empty line that ends the headers, and the CR LF before the delimiter.
- A delimiter counts only after such a CR LF. If it stands directly after the empty line, its bytes are data, and the search goes on for the next one.
- Lines end with CR LF. A line feed alone is no line end.

## Name of a part

- Only the header `Content-Disposition` counts, in any case. Its value is read as `docs/behaviour/header.md` says: quotes protect a `;`, `%XX` is decoded, `+` becomes a space, and an invalid or cut escape stays as it is.
- The name is the value of the parameter `name`, in any case. If there are several, the last one counts, also if it is empty.
- A header without a name, or with an empty one, gives `part-N`. N is the number of the part, counted from 1 over all parts.
- If a part has several of these headers, the last one counts, also if it has no name.
- A part without this header has an empty name.

## File names and headers

The switch `PartHeaders` says what becomes of the other headers of a part.

- `Ignored`: they give no fields, as in C++. The states and the examples below are for this value.
- `Examined`: file names and unusual headers are fields too, as this section says. Names, data and outcome are the same with both values, as long as no limit is hit.

| Field | Value |
|---|---|
| `<name of the part>.filename` | each parameter `filename` or `filename*` of a header `Content-Disposition`, also an empty one |
| `<name of the part>.header` | `<header name>: <value>` of each unusual header. Nothing in it is decoded, and spaces before the value are left out |

- `filename` is read like `name`: in any case, with the quotes and escapes of `header.md`.
- `filename*` is also in any case. If its value has the form `charset'language'text`, the field is the text after the second quote with its escapes decoded, also `+`. The charset has only letters, digits and `-_.:`, the language only letters, digits and `-`, and both can be empty. The bytes are not converted from the charset. A value of another form stays as it is, with its escapes.
- A header is usual, and gives no field `.header`, in two cases:
  - It is the only `Content-Disposition` of the part and has nothing but `form-data` and the parameters `name`, `filename` and `filename*`. An empty parameter, as after a `;` at the end, and spaces after a closing quote do not count.
  - It is a `Content-Type` with a value that matches `\A[\w.+-]+/[\w.+-]+(?:; ?charset="?[\w-]+"?)?\z`.
- If a part has several headers `Content-Disposition`, each of them is unusual, and the file names of all of them are fields. The last one gives the name of the part, as before.
- Text between a closing quote and the next `;` is in no parameter. So the whole header is a field then.
- The fields are reported when the headers of the part are complete, in the order of the headers and before the data. Within one header the file names come first. They stay if the input has an error or ends after that.
- Each field counts for `fields`. A file name counts for `output_bytes` and `ratio`. The value of a field `.header` and the path of each field count only for `output_bytes`, because they repeat bytes that can be in other fields too.
- All paths of these fields in one body together have at most 1 MiB. With a longer path the body ends as `Incomplete(Output)`, before the field is reported. This bounds the work for a long name of a part with many headers.
- For `Deep` the value is a value inside the body with the own name `<name of the part>.filename` or `.header`. It goes through the usual steps of `deep.md`, and the choice of `select.md` holds with one difference to the data of a part: a file name or a header is never the content of a file. So it is no top data, and rows 13 to 15 do not hold for it. The data of a part keeps these rows, also if its own name ends with `.filename` or `.header`.

Examples with `Examined`, in the notation of the next section:

```text
"--B\r\nContent-Disposition: form-data; name=\"a\"; filename=\"b.txt\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--" => "a.filename" "b.txt", "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; filename=b; filename*=UTF-8''c%20d\r\n\r\nx\r\n--B--" => "a.filename" "b", "a.filename" "c d", "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; filename*=b%20c\r\n\r\nx\r\n--B--" => "a.filename" "b%20c", "a" "x"
"--B\r\nContent-Disposition: form-data; name=a\r\nX-A: b\r\n\r\nx\r\n--B--" => "a.header" "X-A: b", "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; c=d\r\n\r\nx\r\n--B--" => "a.header" "Content-Disposition: form-data; name=a; c=d", "a" "x"
"--B\r\nContent-Type: text/plain; a=b\r\n\r\nx\r\n--B--" => ".header" "Content-Type: text/plain; a=b", "" "x"
"--B\r\nContent-Disposition: form-data; filename=b\r\n\r\nx" => "part-1.filename" "b"; Malformed
```

## Examples

The boundary is `B`. Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

```text
"" => no field; Malformed
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"b\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\ny\r\nz\r\n--B--" => "a" "x", "b" "y\r\nz"
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n--B--" => "a" ""
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--B--\r\n" => no field; Malformed
"--B\r\n\r\nx\r\n--B--" => "" "x"
"--B\r\n\r\n\r\n--B--" => "" ""
"--B\r\n: a\r\n\r\nx\r\n--B--" => "" "x"
"--B\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--" => "" "x"
"--B\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B\r\nContent-Disposition: form-data; filename=\"q\"\r\n\r\ny\r\n--B--" => "part-1" "x", "part-2" "y"
"--B--" => no field; Malformed
"\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--" => no field; Malformed
"pre\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--" => no field; Malformed
"--B\nContent-Disposition: form-data; name=\"a\"\n\nx\n--B--" => no field; Malformed
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx" => no field; Malformed
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B" => "a" "x"; Malformed
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B \r\n" => "a" "x"; Malformed
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B-x" => "a" "x"; Malformed
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--BC\r\ny\r\n--B--" => "a" "x"; Malformed
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\r\n-\r\n--B--" => "a" "x\r\r\n-"
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--trailing" => "a" "x"
"--B\r\ncontent-disposition:form-data;NAME=a\r\n\r\nx\r\n--B--" => "a" "x"
"--B\r\nContent-Disposition: form-data; name= \"a\"\r\n\r\nx\r\n--B--" => " \"a\"" "x"
"--B\r\nContent-Disposition: form-data; name=\"a%62+c\"\r\n\r\nx\r\n--B--" => "ab c" "x"
"--B\r\nContent-Disposition: form-data; name=\"a\\\"b\"\r\n\r\nx\r\n--B--" => "a\\" "x"
"--B\r\nContent-Disposition: form-data; name=a; name=b\r\n\r\nx\r\n--B--" => "b" "x"
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B--" => "part-1" "x"
"--B\r\nContent-Disposition: form-data; name=\"a\"; name\r\n\r\nx\r\n--B--" => "part-1" "x"
"--B\r\nContent-Disposition: form-data;\r\n name=\"a\"\r\n\r\nx\r\n--B--" => no field; Malformed
"--B\r\nX_Y: 1\r\n\r\nx\r\n--B--" => no field; Malformed
"--B\r\nX1: 1\r\n\r\nx\r\n--B--" => no field; Malformed
"--B\r\nContent-Disposition : form-data; name=\"a\"\r\n\r\nx\r\n--B--" => no field; Malformed
"--B\r\nfoo\r\nx\r\n--B--" => "" "x"
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--B\r\n\r\nx\r\n--B--" => "a" "--B\r\n\r\nx"
"--B\r\nfoo\r\nx\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\ny\r\n--B--" => "" "x", "a" "y"
"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B\r\n\r\ny\r\n--B--" => "a" "x", "" "y"
"--B\r\nContent-Disposition: form-data; name=\"a\x00b\"\r\n\r\nx\x00y\r\n--B--" => "a\x00b" "x\x00y"
"--B\r\nContent-Disposition: form-data; name=a+%\r\n\r\nx\r\n--B--" => "a %" "x"  [header-invalid-escape]
"--B\r\nContent-Disposition: form-data; name=a%zz\r\n\r\nx\r\n--B--" => "a%zz" "x"
"--B\r\nContent-Disposition: form-data; name=\"a+%zz\"\r\n\r\nx\r\n--B--" => "a %zz" "x"  [header-invalid-escape]
"--B\r\nContent-Disposition: form-data; name*=UTF-8''a\r\n\r\nx\r\n--B--" => "part-1" "x"
"--B\r\nContent-Disposition:\r\n\r\nx\r\n--B--" => "part-1" "x"
"--B\r\nContent-Disposition: form-data; name=a; n=b\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; nam=b\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; names=b\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=a;\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; \r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; =b\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=\"a\";\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=a%41\r\n\r\nx\r\n--B--\r\n" => "aA" "x"
"--B\r\nContent-Disposition: form-data; name=a+\r\n\r\nx\r\n--B--\r\n" => "a " "x"
"--B\r\nContent-Disposition: form-data; name =a\r\n\r\nx\r\n--B--\r\n" => "part-1" "x"
"--B\r\nContent-Disposition: form-data; name=\"a\";;x=1\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=a; NAM=b\r\n\r\nx\r\n--B--\r\n" => "a" "x"
"--B\r\nContent-Disposition: name=a; form-data\r\n\r\nx\r\n--B--" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=\x00z\r\n\r\nx\r\n--B--" => "\x00z" "x"
"--B\r\nContent-Disposition: form-data; name=a; na\x00e=z\r\n\r\nx\r\n--B--" => "a" "x"
"--B\r\nContent-Disposition: form-data; name=\"a%\"\r\n\r\nx\r\n--B--" => "a%" "x"  [header-invalid-escape]
"--B\r\nContent-Disposition: form-data; name=\"a;b\"\r\n\r\nx\r\n--B--" => "a;b" "x"  [header-quoted-semicolon]
```
