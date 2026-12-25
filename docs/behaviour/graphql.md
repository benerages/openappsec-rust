# GraphQL documents

The C++ sources are `ParserGql.cc` in `components/security_apps/waap/waap_clib` and `external/graphqlparser`.

The decoder reads the whole document and then reports the names and values in it. If the document has a syntax error, it reports no field and the input is `Malformed`.

## Tokens

The longest token counts, so `007` is three integers and `nullx` is a name.

| Token | Rule |
|---|---|
| Ignored | space, tab, comma, CR, LF; the bytes `ef bb bf` anywhere between tokens; `#` up to the end of the line |
| Integer | `-?(0\|[1-9][0-9]*)` |
| Float | integer, then optional `\.[0-9]+`, then optional `[eE][+-]?[0-9]+` |
| Name | `[_A-Za-z][_0-9A-Za-z]*` |
| Variable | `$[_0-9A-Za-z]+`, also starting with a digit; the `$` is not part of the text |
| Punctuation | `!` `(` `)` `...` `:` `=` `@` `[` `]` `{` `\|` `}`. No `&` |
| String | `"` ... `"`; no bytes 0x00-0x1F; bytes from 0x80 are copied |
| Escapes | `\"` `\\` `\/` `\n` `\t` `\r` `\b` `\f`; `\uXXXX` gives the character in UTF-8, see below; any other `\` is an error |
| Block string | `"""` ... `"""`; `\"""` gives `"""`; no other escapes; bytes 0x00-0x1F except tab, LF, CR are an error |
| Anything else | error |

- `\uXXXX`: two escapes that form a surrogate pair give one character. A surrogate without its partner gives U+FFFD. Entry `graphql-unicode`.
- A NUL inside a string can only come from `\u0000`, and it belongs to the value. A NUL anywhere else is an error. Entry `graphql-nul`.

**Block strings.** The text is split into lines at LF, CR and CR LF. A line break at the very end begins no further line. The indentation is the smallest number of spaces and tabs at the start of a line, over all lines that are not blank, without the first one. So many bytes are removed from every line but the first; a shorter line becomes empty. Then blank lines at the start and at the end are removed, and the rest is joined with LF.

## Grammar

`?` is optional and `+` is one or more. `Name` is any name, also a keyword. Definitions of types are no part of it.

```text
Document    = (Operation | Fragment)+
Operation   = Selections
            | ("query"|"mutation"|"subscription") Name? Variables? Directive* Selections
Variables   = "(" ( Variable ":" Type ("=" ConstValue)? )+ ")"
Type        = ( Name | "[" Type "]" ) "!"?
Selections  = "{" ( Field | Spread | Inline )+ "}"
Field       = (Name ":")? Name Arguments? Directive* Selections?
Arguments   = "(" ( Name ":" Value )+ ")"
Spread      = "..." FragName Directive*
Inline      = "..." ("on" Name)? Directive* Selections
Fragment    = "fragment" FragName "on" Name Directive* Selections
FragName    = any Name except "on"
Directive   = "@" Name Arguments?
Value       = Variable | Integer | Float | String | "true" | "false" | "null"
            | Enum | "[" Value* "]" | "{" ( Name ":" Value )* "}"
Enum        = any Name except "true", "false", "null"
ConstValue  = Value without Variable at any depth
```

`{`, `[` and `(` inside each other count for the limit `depth`.

## Fields

The fields come in the order of the source. The decoder keeps the last name and the number of values that it had.

| Event | Action |
|---|---|
| A name: operation, variable, type, alias, field, argument, directive, fragment, type condition, key of an object | If the last name had no value, it is reported with an empty value. Then this is the last name |
| Integer, float, enum | reported with the last name, as written |
| String | reported with the last name, decoded |
| `true`, `false`, `null` | reported with the last name, as written |
| End | If the last name had no value, it is reported with an empty value |

- The path is only the last name. The values of a list share it.
- A variable that is used as a value counts as a name: `x:$v` gives `x` and `v`, both with an empty value.
- The default value of a variable has the name of its type: `$v:Int=5` gives `v` with an empty value and `Int` with `5`.

## Examples

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

```text
"" => no field; Malformed
"{a}" => "a" ""
"{a b}" => "a" "", "b" ""
"query Q{a}" => "Q" "", "a" ""
"query Q($v:Int=5){a(x:$v)}" => "Q" "", "v" "", "Int" "5", "a" "", "x" "", "v" ""
"{a(x:1)}" => "a" "", "x" "1"
"{a(x:[1,2])}" => "a" "", "x" "1", "x" "2"
"{a(x:{k:\"v\",j:true})}" => "a" "", "x" "", "k" "v", "j" "true"
"{a(x:1.5e3 y:null z:ENUM)}" => "a" "", "x" "1.5e3", "y" "null", "z" "ENUM"
"{b:a}" => "b" "", "a" ""
"{a@inc(if:false){c}}" => "a" "", "inc" "", "if" "false", "c" ""
"{a(x:\"\\u0041\\u0127\\n\")}" => "a" "", "x" "A\xc4\xa7\n"  [graphql-unicode]
"{a(x:\"\\u0000b\")}" => "a" "", "x" "\x00b"  [graphql-nul]
"{a(x:\"\"\"\n  l1\n   l2\n  \"\"\")}" => "a" "", "x" "l1\n l2"
"{a(x:\"a\tb\")}" => no field; Malformed
"{a(x:\"\\q\")}" => no field; Malformed
"{}" => no field; Malformed
"type T{a:Int}" => no field; Malformed
"{a # c\n b}" => "a" "", "b" ""
"{a(x:-1 y:007)}" => no field; Malformed
"{a(x:[])}" => "a" "", "x" ""
"{a(x:[{k:1}{k:2}])}" => "a" "", "x" "", "k" "1", "k" "2"
"{a,b}" => "a" "", "b" ""
"{a(x:\"\xc3\xa9\")}" => "a" "", "x" "\xc3\xa9"
"\xef\xbb\xbf{a}" => "a" ""
"{a} x" => no field; Malformed
"subscription{a}" => "a" ""
"mutation M @d{a}" => "M" "", "d" "", "a" ""
"{a(x:$1)}" => "a" "", "x" "", "1" ""
"query($v:[Int!]!){a}" => "v" "", "Int" "", "a" ""
"{on}" => "on" ""
"{a(x:true true:1)}" => "a" "", "x" "true", "true" "1"
"{a}\x00junk" => no field; Malformed  [graphql-nul]
"query A{a} query B{b}" => "A" "", "a" "", "B" "", "b" ""
"{a:b(c:\"\")}" => "a" "", "b" "", "c" ""
"{a(x:\"\\u00zz\")}" => no field; Malformed
"{a(x:\"a\\/b\\\"\")}" => "a" "", "x" "a/b\""
"{a(x:-0.5E-3)}" => "a" "", "x" "-0.5E-3"
"{a(x:.5)}" => no field; Malformed
"{a&b}" => no field; Malformed
"{fragment}" => "fragment" ""
"query query{a}" => "query" "", "a" ""
"{a(x:nullx)}" => "a" "", "x" "nullx"
"{a(x:\"\"\" a\\\"\"\" \"\"\")}" => "a" "", "x" " a\"\"\" "
"{...F} fragment F on T{a}" => "F" "", "F" "", "T" "", "a" ""
"{...on T{a}}" => "T" "", "a" ""
"{...on}" => no field; Malformed
```
