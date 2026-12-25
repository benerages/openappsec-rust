# Header values and content types

Header values with parameters, such as `form-data; name="a"`. The decoder serves the header `Content-Type` of the request and the headers of the parts of a multipart body. The C++ sources are `ParserHdrValue.cc`, `ContentTypeParser.cc` and, for the kinds of content, `Waf2Util.cc`, in `components/security_apps/waap/waap_clib`.

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

## Fields

A header value is a list of fields, separated by `;`. The decoder first finds the borders of a field, then decodes its parts. It never reports `Malformed`.

| Part | Rule |
|---|---|
| Name | Leading spaces are skipped (space, tab, LF, VT, FF, CR). The name ends at the first `=` or `;`, or at the end. Spaces before the `=` belong to it |
| Value in quotes | Begins if the very first byte after `=` is `"`, and ends at the next `"`. A backslash has no meaning. A `;` inside belongs to the value. What follows the closing quote up to the next `;` is ignored |
| Quote that is not closed | The value reaches to the end of the input |
| Other value | Everything after `=` up to the next `;`, also spaces, control characters and quotes |
| No `=` | The value is empty |
| Escapes | `%XX` becomes a byte in names and values. `+` becomes a space in values only. An invalid or cut escape stays as it is |

- A `;` always begins another field, also at the end: `a=1;` has a second field with an empty name and an empty value. Nothing else adds an empty field at the end. Entry `header-empty-field`.
- Quotes protect a `;`. Entry `header-quoted-semicolon`.
- An invalid escape changes neither the order nor the number of bytes. Entry `header-invalid-escape`.
- A name or a value of any length is an ordinary one.

```text
"" => "" ""
"form-data; name=\"a\"; filename=\"b.txt\"" => "form-data" "", "name" "a", "filename" "b.txt"  [header-empty-field]
"form-data; name=a" => "form-data" "", "name" "a"
"a=\"b;c\"" => "a" "b;c"  [header-quoted-semicolon]
"a=\"b\"xyz; c=d" => "a" "b", "c" "d"
"a=\"b" => "a" "b"
"a= \"b\"" => "a" " \"b\""
"text/html" => "text/html" ""
"multipart/form-data; boundary=abc" => "multipart/form-data" "", "boundary" "abc"
"multipart/form-data;boundary=\"a+b\"" => "multipart/form-data" "", "boundary" "a b"  [header-empty-field]
"ab%zcd=1" => "ab%zcd" "1"  [header-invalid-escape]
"ab%41cd=1" => "abAcd" "1"
"a=%41%zz" => "a" "A%zz"  [header-invalid-escape]
"a=x%41%zz" => "a" "xA%zz"  [header-invalid-escape]
"a=%41%4g" => "a" "A%4g"
"a=1+2" => "a" "1 2"
"a+b=1" => "a+b" "1"
"a=%41" => "a" "A"  [header-empty-field]
"%41" => "A" ""  [header-empty-field]
"a=%" => "a" "%"  [header-invalid-escape]
"a=x%4" => "a" "x%4"  [header-invalid-escape]
"a=1;" => "a" "1", "" ""
"a=1;;b=2" => "a" "1", "" "", "b" "2"
" a b = c " => "a b " " c "
"a=b\"c\"d" => "a" "b\"c\"d"
"a=\"\"" => "a" ""  [header-empty-field]
"a=\"b\"; c=d" => "a" "b", "c" "d"
"a=\"b\\\"c\"" => "a" "b\\"  [header-empty-field]
"ab=cd" => "ab" "cd"
"=v" => "" "v"
";" => "" "", "" ""
"a=%22x%22" => "a" "\"x\""  [header-empty-field]
"a%%41=1" => "a%A" "1"
"a=%%41" => "a" "%A"  [header-invalid-escape, header-empty-field]
"a=\x01\n" => "a" "\x01\n"
"%zcd=1" => "%zcd" "1"  [header-invalid-escape]
"a=1; b%zcd=1; e=2" => "a" "1", "b%zcd" "1", "e" "2"  [header-invalid-escape]
"abc%4gd=1" => "abc%4gd" "1"
"a=\"b\"c;d=1" => "a" "b", "d" "1"
"a=x%z%41y" => "a" "x%zAy"
"a=%41%%42" => "a" "A%B"  [header-invalid-escape, header-empty-field]
"a=x%zy" => "a" "x%zy"
```

## Content type

| Step | Rule |
|---|---|
| 1 | The name of the first field is the media type. If it has a value, that is ignored |
| 2 | Each later field with the name `boundary`, in any case, sets the boundary. The last one counts |
| 3 | In the boundary, `+` stays a plus sign, and `%XX` is decoded. Entry `header-boundary-plus` |
| 4 | An empty boundary is the same as none |
| 5 | The boundary is used only if the kind is multipart |

`multipart/form-data; boundary=x; BOUNDARY="a+b"` has the kind multipart and the boundary `a+b`.

The text for logs is the raw header up to the first `;`.

The kind comes from the media type up to its first NUL. The first line that fits counts, and the case does not matter:

| Condition | Result |
|---|---|
| the text after the last `+` is exactly `xml` | Xml |
| no `/` | Unknown |
| the text after the last `/` is `xml` | Xml |
| the text after the last `/` is `json`, or it starts with `application/json` | Json |
| starts with `application/graphql` | GraphQl |
| starts with `text/html` | Html |
| starts with `multipart/form-data` | Multipart |
| starts with `application/x-www-form-urlencoded` | UrlEncoded |
| starts with `application/vnd.ms-sync.wbxml` | Wbxml |
| else, also `application/vnd.api+json` | Unknown |

| Media type | Kind |
|---|---|
| `application/json`, `application/json;x`, `text/json` | Json |
| `image/svg+xml`, `text/XML`, `application/json-patch+xml` | Xml |
| `application/graphql`, `application/graphql-x` | GraphQl |
| `text/html` | Html |
| `multipart/form-data` | Multipart |
| `application/x-www-form-urlencoded` | UrlEncoded |
| `application/vnd.ms-sync.wbxml` | Wbxml |
| `application/vnd.api+json`, `json`, `text/plain` | Unknown |
