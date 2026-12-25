# XML

The C++ sources are `ParserXML.cc` and `KeyStack.cc` in `components/security_apps/waap/waap_clib`. They use libxml2 with the option `XML_PARSE_RECOVER`.

The decoder collects the whole input and decodes it at the end, so the result does not depend on how the input is cut. Input of 4 bytes or less gives no field and is `Complete`.

## Fields

| Event | Report |
|---|---|
| Start tag | one field for each attribute in the order of the document: the path of the element, a dot and the name of the attribute, with its value. Attributes that an `ATTLIST` in the document gives a default value follow |
| End tag, also `<a/>` | one field with the path of the element and its text. If the element had child elements and its text is empty, there is no field |
| Declaration of an entity with a system id, `SYSTEM` or `PUBLIC` | the event `external_entity` with an empty path, once for each declaration. This includes parameter entities, but not entities with `NDATA`, notations and the `DOCTYPE` itself |

- So the fields of an element come after those of its children.
- The path has the names of the open elements from the root on, with dots between them. Names keep their case and are not escaped. A dot in a name does not change the paths of the elements after it, however long the path is. Entry `xml-long-path`.
- A prefix with its colon is removed from the names of elements and attributes: `n:a` is `a`. A name with several colons, or with one at its start or end, stays as it is.
- `xmlns` and names with the prefix `xmlns` are no attributes.
- A byte that is not valid in UTF-8 stays as it is in a name. The input is `Malformed`.
- Open elements count for the limit `depth`.

## Text

The text of an element consists of pieces. Each piece is trimmed at both ends (space, tab, LF, VT, FF, CR), then the pieces are joined without anything between them. A piece ends at each of these places:

| Place | Remark |
|---|---|
| start tag, end tag, comment, processing instruction, start and end of a CDATA section | |
| a reference | it is a piece of its own |
| a `&` that begins no complete reference | what is left out after it, see "Errors", belongs to no piece. So `a & b` gives the pieces `a ` and ` b`, and the text `ab` |
| a control character that is left out | |
| CR LF | the CR is removed, the next piece begins with the LF |
| CR without LF, a CR directly after CR LF, or the first byte from 0x80 | from here on up to the next `<` or `&`, everything is one piece. In it, CR LF and CR become LF |

Pieces have no greatest length. Entry `xml-text-300`. In a CDATA section, the text is one piece and its line ends stay as they are.

## References

| Reference | In text and in attribute values |
|---|---|
| `&lt;` `&gt;` `&amp;` `&quot;` `&apos;` | the character, also if the document declares an entity with this name. Entries `xml-reference-kept` for text, `xml-attribute-ampersand` for `&amp;` and `&#38;` in attributes |
| `&#60;` `&#x3c;` | the character in UTF-8 |
| `&#0;` and other numbers that are no character | left out, and the input is `Malformed`. A surrogate gives its three bytes |
| Entity that the document declares with a value | the value as text, with the references in it. It counts for the limits `output_bytes`, `ratio` and `work_bytes`. A reference to an entity inside its own value stays as text, and so does what begins no complete reference in it. Entry `xml-reference-kept` |
| Any other entity | the reference stays as text, such as `&foo;`. This is no error. Entry `xml-reference-kept` |

## Attribute values

- Tab, LF and CR become a space each, CR LF becomes one space. A character that a reference gives stays as it is. Values are not trimmed.
- If an `ATTLIST` in the document gives the attribute another type than `CDATA`, spaces at both ends are removed and several spaces become one.

## Encodings

| Input | Read as |
|---|---|
| UTF-8, with or without byte order mark | UTF-8 |
| UTF-16 with a byte order mark, or starting with `<?` in UTF-16 | UTF-16, big or little endian |
| declares `ISO-8859-1` or `windows-1252` | this encoding |
| declares `US-ASCII` | UTF-8, where a byte from 0x80 is an error |
| declares anything else, or `UTF-16` in text that is not UTF-16 | UTF-8, and the input is `Malformed` |

The names have no case. After a byte order mark, and in UTF-16, the declared encoding changes nothing. Entry `xml-encoding`. A byte that is not valid in UTF-8 becomes U+FFFD, and the input is `Malformed`. The same holds for half a surrogate pair in UTF-16 and for a byte without a character in windows-1252.

## Errors

The input is `Malformed` from the first error on. Every error in the document counts, whatever comes after it. Entry `xml-hidden-error`. These things are no error:

- a reference to an entity that is not declared,
- a processing instruction with the name `xml`, in any case, that is not at the start,
- a prefix without a declaration, or a prefix with an empty declaration. But if one of the two things above occurs as well, it is an error. A name with a colon at a wrong place counts like such a prefix.

A prefix that is declared as something that is no URI is an error, and so are two attributes with the same local name whose prefixes stand for the same URI.

An element with the local name `script`, in any case, makes the input `Malformed` from its start tag on. The fields are reported as usual.

After an error, reading goes on where this is possible. Entry `xml-after-error`.

| Error | How it goes on |
|---|---|
| The end tag has another name than the innermost open element | It closes the innermost open element. What follows its name, other than white space and `>`, is text |
| The end of the input cuts an end tag off | It closes the innermost open element |
| An attribute that cannot be read | The attributes before it are reported. The start tag ends at the next `>`, and the element is open |
| An attribute for the second time, `<` in an attribute value | The attribute is reported |
| `&` that begins no complete reference | The `&` and a name directly after it are left out, or the `&#` and the number |
| `]]>` in text | It stays in the text as it is. Entry `xml-cdata-end` |
| A control character other than tab, LF and CR | In text it is left out, in an attribute value it becomes U+FFFD |
| `--` inside a comment, a version other than 1.x, a `DOCTYPE` without a name | It is ignored |
| A control character inside a comment or a processing instruction | It ends there, and reading goes on with what follows |
| Something in a `DOCTYPE` that is no declaration | The `DOCTYPE` ends after this character |
| Text or an element after the end of the root element | Reading ends |
| `<` that begins no tag, comment, CDATA section or processing instruction; one of these, or a `DOCTYPE`, without an end | Reading ends |
| The input ends early | Elements that are still open are not reported |

## Examples

Notation: `"a" "b"` is a field with the path `a` and the value `b`. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[id]` names the entry in `docs/differences` if C++ gives another result. `external entity` stands for the event `external_entity`.

```text
"<a>x</a>" => "a" "x"
"<a><b>1</b><c>2</c></a>" => "a.b" "1", "a.c" "2"
"<a> <b>1</b> </a>" => "a.b" "1"
"<a>sta<b>zzz</b>rt</a>" => "a.b" "zzz", "a" "start"
"<a><b/></a>" => "a.b" ""
"<a k=\"v\" l='w'>t</a>" => "a.k" "v", "a.l" "w", "a" "t"
"<n:a xmlns:n=\"u\" n:k=\"v\">t</n:a>" => "a.k" "v", "a" "t"
"<n:a>t</n:a>" => "a" "t"
"<a n:k=\"v\">t</a>" => "a.k" "v", "a" "t"
"<a xmlns=\"u\">t</a>" => "a" "t"
"<a>x &amp; y</a>" => "a" "x&y"
"<a>&lt;b&gt;</a>" => "a" "<b>"
"<a>&#60;&#x3e;</a>" => "a" "<>"
"<a>&foo;x</a>" => "a" "&foo;x"  [xml-reference-kept]
"<a>x&foo;y</a>" => "a" "x&foo;y"  [xml-reference-kept]
"<a k=\"&foo;x\">t</a>" => "a.k" "&foo;x", "a" "t"  [xml-reference-kept]
"<a k=\"x&amp;y&lt;\">t</a>" => "a.k" "x&y<", "a" "t"  [xml-attribute-ampersand]
"<a k=\"a\tb\nc  d&#10;e\">t</a>" => "a.k" "a b c  d\ne", "a" "t"
"<a><![CDATA[ <b> ]]></a>" => "a" "<b>"
"<a>x<![CDATA[y]]>z</a>" => "a" "xyz"
"<a><!-- c -->x</a>" => "a" "x"
"<a><?pi data?>x</a>" => "a" "x"
"<a>l1\r\nl2\rl3</a>" => "a" "l1l2l3"
"<a>l1\n  l2</a>" => "a" "l1\n  l2"
"<a>  x  </a>" => "a" "x"
"<?xml version=\"1.0\"?><a>x</a>" => "a" "x"
"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<a>x</a>\n" => "a" "x"
"\n<?xml version=\"1.0\"?><a>x</a>" => "a" "x"
"<a><?xml version=\"1.0\"?>x</a>" => "a" "x"
"<?xml version=\"1.0\"?><?xml version=\"1.0\"?><a>x</a>" => "a" "x"
"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>\xe4</a>" => "a" "\xc3\xa4"
"<?xml version=\"1.0\" encoding=\"foo\"?><a>x</a>" => "a" "x"; Malformed
"\xef\xbb\xbf<a>x</a>" => "a" "x"
"<a>\xe4</a>" => "a" "\xef\xbf\xbd"; Malformed
"<a>\xc3\xa4</a>" => "a" "\xc3\xa4"
"\xff\xfe<\x00a\x00>\x00x\x00y\x00<\x00/\x00a\x00>\x00" => "a" "xy"
"<\x00a\x00>\x00x\x00y\x00<\x00/\x00a\x00>\x00" => no field; Malformed
"<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\"\x001\x00.\x000\x00\"\x00?\x00>\x00<\x00a\x00>\x00x\x00y\x00<\x00/\x00a\x00>\x00" => "a" "xy"
"<a>x</b>" => "a" "x"; Malformed
"<a><b>x</a>" => "a.b" "x"; Malformed
"<a>x</a>y" => "a" "x"; Malformed
"<a>x</a><b>y</b>" => "a" "x"; Malformed
"<a>x<b</a>" => no field; Malformed  [xml-after-error]
"<a k=v>x</a>" => "a" "x"; Malformed  [xml-after-error]
"<a k>x</a>" => "a" "x"; Malformed
"<a k=\"1\" k=\"2\">x</a>" => "a.k" "1", "a.k" "2", "a" "x"; Malformed
"<a k=\"<\">x</a>" => "a.k" "<", "a" "x"; Malformed
"<a>a & b</a>" => "a" "ab"; Malformed
"<a>a &foo b</a>" => "a" "ab"; Malformed
"<a>a \x01 b</a>" => "a" "ab"; Malformed
"<a>]]></a>" => "a" "]]>"; Malformed  [xml-cdata-end]
"<a>\x01</a>" => "a" ""; Malformed
"<a>x\x00y</a>" => "a" "xy"; Malformed
"<script>x</script>" => "script" "x"; Malformed
"<a><script>x</script><b>y</b></a>" => "a.script" "x", "a.b" "y"; Malformed
"<a><ScRipt k=\"1\">x</ScRipt></a>" => "a.ScRipt.k" "1", "a.ScRipt" "x"; Malformed
"<a><n:script xmlns:n=\"u\">x</n:script></a>" => "a.script" "x"; Malformed
"<!DOCTYPE a><a>x</a>" => "a" "x"
"<!DOCTYPE a SYSTEM \"u\"><a>x</a>" => "a" "x"
"<!DOCTYPE a [<!ENTITY e \"v\">]><a>&e;</a>" => "a" "v"  [xml-reference-kept]
"<!DOCTYPE a [<!ENTITY e SYSTEM \"file:///x\">]><a>&e;</a>" => external entity, "a" "&e;"  [xml-reference-kept]
"<!DOCTYPE a [<!ENTITY e PUBLIC \"p\" \"u\">]><a>&e;</a>" => external entity, "a" "&e;"  [xml-reference-kept]
"<!DOCTYPE a [<!ENTITY % e SYSTEM \"u\"> %e;]><a>x</a>" => external entity, "a" "x"
"<!DOCTYPE a [<!ENTITY e SYSTEM \"u\" NDATA n>]><a>x</a>" => "a" "x"
"<!DOCTYPE a [<!ELEMENT a ANY><!ATTLIST a k CDATA \"d\">]><a>x</a>" => "a.k" "d", "a" "x"
"<!DOCTYPE a [<!ENTITY e \"v\"><!ENTITY f SYSTEM \"u\"><!ENTITY g SYSTEM \"u\">]><a k=\"&e;\">x</a>" => external entity, external entity, "a.k" "v", "a" "x"  [xml-reference-kept]
"<a.b>x</a.b>" => "a.b" "x"
"<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://s\"><SOAP-ENV:Body><x>1</x></SOAP-ENV:Body></SOAP-ENV:Envelope>" => "Envelope.Body.x" "1"
"<a>foo bar</a>" => "a" "foo bar"
"<a k=\"vw\">x</a>" => "a.k" "vw", "a" "x"
"<a>x</a><b>" => "a" "x"; Malformed
"<root>abc" => no field; Malformed
"<root>abc</root" => "root" "abc"; Malformed
"<a>]]>&foo;</a>" => "a" "]]>&foo;"; Malformed  [xml-cdata-end, xml-hidden-error, xml-reference-kept]
"<a>x &foo; &lt;b&gt; y</a>" => "a" "x&foo;<b>y"  [xml-reference-kept]
"<a>&foo;<b k=\"&lt;\">z</b></a>" => "a.b.k" "<", "a.b" "z", "a" "&foo;"  [xml-reference-kept]
"<a>&foo;</b>" => "a" "&foo;"; Malformed  [xml-reference-kept]
"<a></b>&foo;</a>" => "a" ""; Malformed
"<a>x</a><!-- &foo; -->" => "a" "x"
"<n:a k=\"1\" k=\"1\">&foo;</n:a>" => "a.k" "1", "a.k" "1", "a" "&foo;"; Malformed  [xml-hidden-error, xml-reference-kept]
"<a>foo \xc3\xa4bar</a>" => "a" "foo\xc3\xa4bar"
"<a>foo \xc3\xa4 bar</a>" => "a" "foo\xc3\xa4 bar"
"<a>\xc3\xa4 foo</a>" => "a" "\xc3\xa4 foo"
"<a>a\r\n\r\n b</a>" => "a" "ab"
"<a>a \r b</a>" => "a" "ab"
"<a>a\r\n</a>" => "a" "a"
"<a>a] ]b</a>" => "a" "a] ]b"
"<a>x</a>\r\n" => "a" "x"
"<a>\n</a>" => "a" ""
"<a> &#32; </a>" => "a" ""
"<a>a&#32;b</a>" => "a" "ab"
"<a>a&#10;b</a>" => "a" "ab"
"<a>\xc2\xa0x</a>" => "a" "\xc2\xa0x"
"<a>a<!-- c --> b</a>" => "a" "ab"
"<a>a <?p?>b</a>" => "a" "ab"
"<a>a<b/> c</a>" => "a.b" "", "a" "ac"
"<a>&#0;x</a>" => "a" "x"; Malformed
"<a>&#xD800;x</a>" => "a" "\xed\xa0\x80x"; Malformed
"<a>&#;x</a>" => "a" "x"; Malformed
"<a>&#38;x&#38;#60;</a>" => "a" "&x&#60;"
"<a>&#133;</a>" => "a" "\xc2\x85"
"<a>a\x0b</a>" => "a" "a"; Malformed
"<a k=\"&#38;\">x</a>" => "a.k" "&", "a" "x"  [xml-attribute-ampersand]
"<a k=\"&#60;&quot;&apos;&gt;\">x</a>" => "a.k" "<\"'>", "a" "x"
"<a k=\"&#0;v\">x</a>" => "a.k" "v", "a" "x"; Malformed  [xml-after-error]
"<a k=\"a & b\">x</a>" => "a.k" "a  b", "a" "x"; Malformed
"<a k=\"&foo\">x</a>" => "a.k" "", "a" "x"; Malformed
"<a k=\" a  b \">x</a>" => "a.k" " a  b ", "a" "x"
"<a k=\"a\r\nb\">x</a>" => "a.k" "a b", "a" "x"
"<a k=\"a\x01\">x</a>" => "a.k" "a\xef\xbf\xbd", "a" "x"; Malformed
"<a k=\"\xe4\">x</a>" => "a.k" "\xef\xbf\xbd", "a" "x"; Malformed
"<a k=\"v\"l=\"w\">x</a>" => "a.k" "v", "a" "x"; Malformed  [xml-after-error]
"<a k = \"v\" >x</a >" => "a.k" "v", "a" "x"
"<a xml:lang=\"de\">x</a>" => "a.lang" "de", "a" "x"
"<a xmlns:p=\"<script>\" p:k=\"v\">x</a>" => "a.k" "v", "a" "x"; Malformed
"<a xmlns:p=\"javascript:x\">x</a>" => "a" "x"
"<a \"x\">y</a>" => "a" "y"; Malformed  [xml-after-error]
"<a / >x</a>" => "a" "x"; Malformed  [xml-after-error]
"<a><1>x</1></a>" => no field; Malformed
"<a><![CDATA[ x </a>" => no field; Malformed
"<a><![cdata[x]]></a>" => no field; Malformed
"<a><!x></a>" => no field; Malformed
"<a><!-- x </a>" => no field; Malformed
"<a><!-- x -- y --></a>" => "a" ""; Malformed
"<a><!---->x</a>" => "a" "x"
"<a>x<!--><b>y</b>--></a>" => "a" "x"
"<\xc3\xa4>x</\xc3\xa4>" => "\xc3\xa4" "x"
"<a:b:c>x</a:b:c>" => "a:b:c" "x"
"<:a>x</:a>" => ":a" "x"
"<a:>x</a:>" => "a:" "x"
"<a-1_2.3>x</a-1_2.3>" => "a-1_2.3" "x"
"<1a>x</1a>" => no field; Malformed
"< a>x</a>" => no field; Malformed
"<!-- c --><a>x</a>" => "a" "x"
"<?pi x?><a>x</a>" => "a" "x"
"<!DOCTYPE>  <a>x</a>" => "a" "x"; Malformed
"<!doctype a><a>x</a>" => no field; Malformed
"<!DOCTYPE a [" => no field; Malformed
"<!DOCTYPE a [<!ENTITY e \"x\" ><a>x</a>" => no field; Malformed
"<!DOCTYPE a [<!ENTITY e SYSTEM \"u\"><!ENTITY e SYSTEM \"u2\">]>" => external entity, external entity; Malformed
"<!DOCTYPE a [<!ENTITY e \"v\"><!ENTITY f \"&e;&e;\">]><a>&f;x</a>" => "a" "vvx"  [xml-reference-kept]
"<!DOCTYPE a [<!ENTITY amp \"zz\">]><a>&amp;</a>" => "a" "&"
"<!DOCTYPE a [<!ENTITY % p \"<!ENTITY e SYSTEM 'u'>\"> %p;]><a>x</a>" => "a" "x"
"<!DOCTYPE a [<!ATTLIST a k NMTOKEN #IMPLIED>]><a k=\"  a  b \">x</a>" => "a.k" "a b", "a" "x"
"<!DOCTYPE a [<!ATTLIST a xmlns:q CDATA \"u\">]><a>x</a>" => "a" "x"
"<?xml version=\"1.1\"?><a>x</a>" => "a" "x"
"<?xml version=\"2.0\"?><a>x</a>" => "a" "x"; Malformed
"<?xml?><a>x</a>" => "a" "x"
"<?xml version=\"1.0\" encoding=\"utf-16\"?><a>x</a>" => "a" "x"; Malformed  [xml-encoding]
"<?xml version=\"1.0\" encoding=\"windows-1252\"?><a>\x80</a>" => "a" "\xe2\x82\xac"
"<?xml version=\"1.0\" encoding=\"us-ascii\"?><a>\xe4</a>" => "a" "\xef\xbf\xbd"; Malformed  [xml-encoding]
"<?xml version=\"1.0\" standalone=\"yes\"?><a>&foo;</a>" => "a" "&foo;"  [xml-reference-kept]
"<?xml version=\"1.0\" encoding=\"UTF-7\"?><a>+ADw-</a>" => "a" "+ADw-"; Malformed
"\xff\xfe<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\"\x001\x00.\x000\x00\"\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00\"\x00U\x00T\x00F\x00-\x001\x006\x00\"\x00?\x00>\x00<\x00a\x00>\x00x\x00<\x00/\x00a\x00>\x00" => "a" "x"
"<a><b><b><b></a>" => "a.b.b.b" ""; Malformed
"<a><b><c>x</b></a>" => "a.b.c" "x"; Malformed
"<a><b>1</c></b></a>" => "a.b" "1"; Malformed
"<a><scripts>x</scripts></a>" => "a.scripts" "x"
"<?xml version=\"1.0\"?>\n<!DOCTYPE foo [<!ENTITY x SYSTEM \"f\">]>\n<foo>&x;</foo>" => external entity, "foo" "&x;"  [xml-reference-kept]
"<a><![CDATA[x]]> <![CDATA[ y]]></a>" => "a" "xy"
"<a><![CDATA[a\r\nb]]></a>" => "a" "a\r\nb"
"<a><![CDATA[&lt;]]></a>" => "a" "&lt;"
"\xfe\xff\x00<\x00a\x00>\x00x\x00<\x00/\x00a\x00>" => "a" "x"
"\x00<\x00?\x00x\x00m\x00l\x00 \x00v\x00e\x00r\x00s\x00i\x00o\x00n\x00=\x00\"\x001\x00.\x000\x00\"\x00?\x00>\x00<\x00a\x00>\x00x\x00<\x00/\x00a\x00>" => "a" "x"
"<a>x\r\ny</a>" => "a" "xy"
"<a><script><b>y</b></script></a>" => "a.script.b" "y"; Malformed
"<abc><b>x</c><d>y</d></abc>" => "abc.b" "x", "abc.d" "y"; Malformed
"<ab?cde>x</ab?cde>" => "ab" "x"; Malformed  [xml-after-error]
"<abc>x</abc>" => "abc" "x"
"<a>x&amp;y</a>" => "a" "x&y"
"<a><b>1</b>&foo;<c>x</d></a>" => "a.b" "1", "a.c" "x", "a" "&foo;"; Malformed  [xml-reference-kept]
"<a><b>x</c>&foo;<d>&lt;y</d></a>" => "a.b" "x", "a.d" "<y", "a" "&foo;"; Malformed  [xml-hidden-error, xml-reference-kept]
"<a>&foo;&#60;y</a>" => "a" "&foo;<y"  [xml-reference-kept]
"<a k=\"1\" k=\"2\">&foo;y</a>" => "a.k" "1", "a.k" "2", "a" "&foo;y"; Malformed  [xml-hidden-error, xml-reference-kept]
"<n:a>&bar;</a>" => "a" "&bar;"; Malformed  [xml-reference-kept]
"<a>x</a>&foo;" => "a" "x"; Malformed
"<a>&foo;&foo;&foo;<b>1</a>" => "a.b" "1"; Malformed
"<a xmlns:p=\"%%bad\" k=\"1\" k=\"2\">x</a>" => "a.k" "1", "a.k" "2", "a" "x"; Malformed
"<n:a xmlns:n=\"\">x</n:a>" => "a" "x"
"<a><b>x</b></a><!-- t -->" => "a.b" "x"
"<a><?xml-stylesheet x?>y</a>" => "a" "y"
"<a><?XML x?>y</a>" => "a" "y"
"<a>&unk;<?xml v?>y</a>" => "a" "&unk;y"  [xml-reference-kept]
"<a><b> </b></a>" => "a.b" ""
"<a> <b>1</b>\r\n\t</a>" => "a.b" "1"
"<a>x <b>1</b> y</a>" => "a.b" "1", "a" "xy"
"<!DOCTYPE a [<!ENTITY e SYSTEM \"u\">]><a k=\"&e;\">x</a>" => external entity, "a.k" "&e;", "a" "x"  [xml-reference-kept]
"<!DOCTYPE a [<!NOTATION n SYSTEM \"u\">]><a>x</a>" => "a" "x"
"<!DOCTYPE a [<!ENTITY e SYSTEM \"u\" NDATA n>]><a>&e;</a>" => "a" "&e;"  [xml-reference-kept]
"<!DOCTYPE a [ %x; ]><a>&e;x</a>" => "a" "&e;x"  [xml-reference-kept]
"<!DOCTYPE a SYSTEM \"u\"><a>&e;&lt;x</a>" => "a" "&e;<x"  [xml-reference-kept]
"<a>x \xc3\xa9 y</a>" => "a" "x\xc3\xa9 y"
"<a>\xc3\xa9\r\n x</a>" => "a" "\xc3\xa9\n x"
"<a>x\ty  </a>" => "a" "x\ty"
"<a>a\n\r\nb</a>" => "a" "ab"
"<a>a\r\n<b/></a>" => "a.b" "", "a" "a"
"<a>a\r\r b</a>" => "a" "ab"
"<a>&foo;<p:b/></a>" => "a.b" "", "a" "&foo;"; Malformed  [xml-reference-kept]
"<a><p:b/>x</a>" => "a.b" "", "a" "x"
"<a><p:b/>&foo;x</a>" => "a.b" "", "a" "&foo;x"; Malformed  [xml-hidden-error, xml-reference-kept]
"<a k=\"1\" k=\"2\"/>" => "a.k" "1", "a.k" "2", "a" ""; Malformed
"<a>x</b>&foo;</a>" => "a" "x"; Malformed
"<a></a>" => "a" ""
"<root/>" => "root" ""
"<a>x</a" => "a" "x"; Malformed
"<a k=\"v" => no field; Malformed
"<abcd" => no field; Malformed
"abcdef" => no field; Malformed
"<a/>" => no field
"<a>x" => no field
"<abc" => no field
"" => no field
```
