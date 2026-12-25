# Serialised PHP

Values in the format of the PHP function `serialize()`. The C++ source is `PHPSerializedDataParser.cc` in `components/security_apps/waap/waap_clib`.

## Values

The type letter can have either case. The input is a list of values one after the other.

| Value | Form | Reported if it is not in a container |
|---|---|---|
| Null | `N;` | `Null`, empty value |
| Integer | `i:` text `;` | `Integer` and the text |
| Number | `d:` text `;` | `Integer` and the text |
| Reference | `r:` text `;` | `Reference` and the text |
| Boolean | `b:0;` or `b:1;` | `Boolean` and the digit |
| String | `s:` length `:"` text `";` | `String` and the text |
| Array | `a:` count `:{` elements `}` | nothing for itself |
| Object | `O:` length `:"` name `":` count `:{` elements `}` | the name of the class |
| Class with data | `C:` length `:"` name `":` length `:{` data `}` | the name of the class, then the fields of the data |

- The text of an integer, a number or a reference is everything up to the next `;`. It does not have to be a number.
- In the forms `O` and `C`, the name of the class is reported as a path with an empty value as soon as the `{` is read. This is so at every depth, also inside a container. The path is the name alone, without the names of the containers around it.
- Array, object and class with data are the containers.
- A length or count is all the text up to the `:`. It can have white space and one sign before its digits. No text at all means 0. Anything else is an error. A negative length is never right.
- An element is a key and a value. A key is one of `N`, `i`, `d`, `r` and `s`.

**Strings.** The length counts these units, and it has to be right. It is tested at the end of the string. The string is read from left to right, and at each place the first row that fits counts. The closing quote is the first `"` that belongs to no escape, so `\"`, `\x"` and `\x0"` do not close the string:

| Input | Output | Counts |
|---|---|---|
| `\0` | `@` | 1 |
| `\x00` | `@` | 1 |
| `\x0` and any other byte | the 4 bytes | 4 |
| `\x` and any other byte | the 3 bytes | 3 |
| `\` and any other byte | both bytes | 2 |
| any other byte | the byte | 1 |

## Paths

- An element is reported with its key as the path and its value.
- If the value is a container, the key is reported with an empty value as soon as the type letter `a`, `O` or `C` is read, before anything inside. It stays reported whatever follows the letter.
- If reading ends before the value is complete, the key depends on the place:

  | Reading ends | Key |
  |---|---|
  | directly after the key: at the end of the input, at a `}`, or at another byte that is no type letter | reported with an empty value |
  | after the letter `a`, `O` or `C` | was reported with an empty value |
  | after another type letter: the value is cut or has an error | not reported |

- Before the key stand the names of the containers around it, except the outermost one, each with a dot: `array.` for an array and `Object.` for an object. So `a:1:{i:0;a:1:{i:3;s:1:"y";}}` gives `0` with an empty value and `array.3` with `y`.

## Classes with data

The data has exactly the number of bytes that the length names, and a `}` has to follow. If the input ends directly after the data or before, the data is not decoded. Otherwise the data is decoded as serialised PHP of its own, up to its end, with paths of its own. If that is `Malformed`, the whole data is reported as well, with the name of the class as the path. An input with a class with data is `Malformed` in every case, from the start of the class on. Entry `php-class`.

## Errors

| Error | Reading goes on |
|---|---|
| A container has more elements than its count, from the first byte after the last counted element on, or fewer elements at its `}`. Entry `php-count` | yes |
| A `}` at the top level. Entry `php-top-level` | yes |
| A second array, object or class at the top level. Entry `php-top-level` | yes |
| A Boolean at the top level after a container has ended there. Entry `php-top-level` | yes |
| A string that is not as long as it says, and every byte that does not fit | no |
| The input ends inside a container, before a key or directly after one. Entry `php-count` | |
| The input ends at another place inside a value or a container | |

In each case the input is `Malformed` from the first error on. All fields up to the place where reading ends are reported.

Containers inside each other count for the limit `depth`. A length never makes the decoder reserve memory.

## Examples

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result.

```text
"" => no field
"i:1;" => "Integer" "1"
"I:1;" => "Integer" "1"
"i:abc;" => "Integer" "abc"
"d:1.5;" => "Integer" "1.5"
"s:1:\"a\";" => "String" "a"
"S:1:\"a\";" => "String" "a"
"s:2:\"a\";" => no field; Malformed
"s:0:\"\";" => "String" ""
"b:1;" => "Boolean" "1"
"b:2;" => no field; Malformed
"b:;" => no field; Malformed
"b:10;" => no field; Malformed
"N;" => "Null" ""
"n;" => "Null" ""
"r:1;" => "Reference" "1"
"R:1;" => "Reference" "1"
"i:1;i:2;" => "Integer" "1", "Integer" "2"
"i:1" => no field; Malformed
"a:1:{i:0;s:1:\"x\";}" => "0" "x"
"a:0:{}" => no field
"a:2:{i:0;s:1:\"x\";}" => "0" "x"; Malformed
"a:1:{i:0;s:1:\"x\";i:1;i:2;}" => "0" "x", "1" "2"; Malformed  [php-count]
"a:2:{s:1:\"k\";i:5;i:7;b:0;}" => "k" "5", "7" "0"
"a:1:{i:0;a:1:{i:3;s:1:\"y\";}}" => "0" "", "array.3" "y"
"a:2:{i:0;a:1:{i:3;s:1:\"y\";}i:1;s:1:\"z\";}" => "0" "", "array.3" "y", "1" "z"
"a:5:{i:0;a:1:{i:3;s:1:\"y\";}}" => "0" "", "array.3" "y"; Malformed  [php-count]
"a:3:{i:0;a:1:{i:3;s:1:\"y\";}i:1;s:1:\"z\";}" => "0" "", "array.3" "y", "1" "z"; Malformed
"a:1:{i:0;a:0:{}}" => "0" ""
"a:1:{N;i:1;}" => "" "1"
"a:1:{b:1;i:1;}" => no field; Malformed
"a:1:{a:0:{}i:1;}" => no field; Malformed
"O:3:\"Foo\":1:{s:1:\"p\";s:1:\"v\";}" => "Foo" "", "p" "v"
"O:3:\"Foo\":0:{}" => "Foo" ""
"o:3:\"Foo\":0:{}" => "Foo" ""
"O:2:\"Foo\":0:{}" => no field; Malformed
"a:1:{i:0;O:3:\"Foo\":1:{s:1:\"p\";i:9;}}" => "0" "", "Foo" "", "Object.p" "9"
"O:3:\"Foo\":1:{s:1:\"p\";O:3:\"Bar\":1:{s:1:\"q\";i:1;}}" => "Foo" "", "p" "", "Bar" "", "Object.q" "1"
"C:3:\"Foo\":4:{i:1;}" => "Foo" "", "Integer" "1"; Malformed
"C:3:\"Foo\":4:{abcd}" => "Foo" "", "Foo" "abcd"; Malformed
"C:3:\"Foo\":0:{}" => "Foo" ""; Malformed
"C:3:\"Foo\":4:{i:1;" => "Foo" ""; Malformed
"C:3:\"Foo\":4:{i:1;x" => "Foo" "", "Integer" "1"; Malformed
"C:3:\"Foo\":0:{}x" => "Foo" ""; Malformed  [php-class]
"a:1:{i:0;C:3:\"Foo\":4:{i:1;}}" => "0" "", "Foo" "", "Integer" "1"; Malformed
"a:1:{i:0;C:3:\"Foo\":0:{}}" => "0" "", "Foo" ""; Malformed  [php-class]
"a:1:{i:0;C:3:\"Foo\":0:{}}}" => "0" "", "Foo" ""; Malformed  [php-class]
"}" => no field; Malformed  [php-top-level]
"}}i:1;" => "Integer" "1"; Malformed  [php-top-level]
"x" => no field; Malformed
"s:4:\"a\\0b\";" => no field; Malformed
"s:3:\"a\\0b\";" => "String" "a@b"
"s:3:\"a\\x00b\";" => "String" "a@b"
"s:6:\"a\\x00b\";" => no field; Malformed
"s:5:\"a\\x41\";" => "String" "a\\x41"
"s:3:\"\\x\"\";" => "String" "\\x\""
"s:4:\"\\x0\"\";" => "String" "\\x0\""
"s:4:\"a\\\"b\";" => "String" "a\\\"b"
"s: 1:\"a\";" => "String" "a"
"s:-1:\"a\";" => no field; Malformed
"s::\"\";" => "String" ""
"s:1x:\"a\";" => no field; Malformed
"s:1:\"a\"x" => no field; Malformed
"s:3:\"a\"b\";" => no field; Malformed
"a:1:{i:0;s:1:\"x\";" => "0" "x"; Malformed
"a:1:{i:0;r:1;}" => "0" "1"
"a:1:{i:0;N;}" => "0" ""
"a:1:{i:0;s:1:\"x\";}junk" => "0" "x"; Malformed
"a:1:{i:0;s:1:\"x\";}i:5;" => "0" "x", "Integer" "5"
"a:1:{i:0;s:1:\"x\";}}" => "0" "x"; Malformed  [php-top-level]
"a:-1:{i:0;i:1;}" => "0" "1"; Malformed
"a:1:{i:0;i:1;}a:1:{i:2;i:3;}" => "0" "1", "2" "3"; Malformed  [php-top-level]
"a:0:{}b:1;" => "Boolean" "1"; Malformed  [php-top-level]
"a:1:{i:0;}" => "0" ""; Malformed
"a:0:{i:0;i:1;}" => "0" "1"; Malformed  [php-count]
"s:3:\"\x00*\x00\";" => "String" "\x00*\x00"
"a:2:{i:0;s:0:\"\";}" => "0" ""; Malformed  [php-count]
"a:2:{i:0;i:1;}" => "0" "1"; Malformed
"a:3:{i:0;s:2:\"xy\";i:1;i:5;}" => "0" "xy", "1" "5"; Malformed
"a:3:{i:0;b:1;}" => "0" "1"; Malformed
"O:3:\"Foo\":2:{s:0:\"\";s:0:\"\";}" => "Foo" "", "" ""; Malformed  [php-count]
"a:1:{i:0;a:2:{i:1;a:1:{i:2;i:3;}}}" => "0" "", "array.1" "", "array.array.2" "3"; Malformed
"a:1:{i:0;a:1:{i:1;a:1:{i:2;i:3;}}}x" => "0" "", "array.1" "", "array.array.2" "3"; Malformed
"a:1:{i:0;x" => "0" ""; Malformed
"a:1:{i:0;" => "0" ""; Malformed  [php-count]
"a:1:{" => no field; Malformed  [php-count]
"a:1:{i:0;a" => "0" ""; Malformed
"a:1:{i:0;s:1:\"xx\";}" => no field; Malformed
"a:1:{i:0;i:1" => no field; Malformed
"a:1:{i:0;i:1;i:3;}" => "0" "1", "3" ""; Malformed  [php-count]
"a:1:{i:0;a:2:{i:1;i:2;i:3;O:1:\"A\":1:{i:9;i:8;}}}" => "0" "", "array.1" "2", "array.3" "", "A" "", "array.Object.9" "8"
"C:3:\"Foo\":0:{}}" => "Foo" ""; Malformed  [php-class]
"C:3:\"Foo\":5:{i:1;}}" => "Foo" "", "Integer" "1", "Foo" "i:1;}"; Malformed  [php-class]
"b:1x;" => no field; Malformed
"s:2:\"a\\\\\";" => no field; Malformed
"a:1:{s:1:\"a\";d:0.5;}" => "a" "0.5"
"s:10:\"" => no field; Malformed
" a:0:{}" => no field; Malformed
"s:+1:\"a\";" => "String" "a"
"i:1;}" => "Integer" "1"; Malformed  [php-top-level]
"a:01:{i:0;i:1;}" => "0" "1"
"O:3:\"Foo\":1:{s:3:\"\\0*\\0\";i:1;}" => "Foo" "", "@*@" "1"
"O:3:\"Foo\":1:{s:4:\"\\0*\\0p\";i:1;}" => "Foo" "", "@*@p" "1"
```
