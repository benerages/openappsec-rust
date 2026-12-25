# HTML

Fragments of HTML. The C++ source is `ParserHTML.cc` in `components/security_apps/waap/waap_clib`. It uses the HTML parser of libxml2, which builds a tree and adds elements that are missing. The decoder here does not build a tree. It follows the rules below, and `oas-eval` compares the values as a set of words: every word of a value of C++ has to be in a value of Rust. Entry `html-structure`.

The deep decoder chooses this format only for parameters whose type was learned as `html_input`.

## Fields

- **Every path is `html`**, for elements and for attributes.
- The decoder collects the whole input and decodes it at the end. Input of 4 bytes or less gives no field and is `Complete`.
- A start tag reports one field for each attribute, in their order. An attribute without `=` has an empty value.
- An element reports its text when it is closed. If it had child elements and its text is empty, there is no field. So `<div><p>a</p></div>` gives only `a`, and `<p></p>` gives an empty value.
- The text of an element consists of pieces. Each piece is trimmed at both ends (space, tab, LF, VT, FF, CR), then the pieces are joined without anything between them. A piece ends at each tag, comment, processing instruction and `DOCTYPE`, and each reference is a piece of its own.
- At the end of the input, all open elements are closed, the innermost first.
- Text outside of all elements: if there was no tag before it, it belongs to an element `p` that is added. Otherwise all text of this kind is one value, reported at the end.
- Open elements count for the limit `depth`.
- If a limit cuts the input, the part before it is decoded. The last field is then the beginning of the attribute value or of the text where the input was cut. A reference, a character or the beginning of a tag that is cut is left out. So are the texts of the elements around it, since other fields can come before them. If another limit is hit, nothing is reported after it.

Not reported are comments, processing instructions and `DOCTYPE`.

## Tags

- A name begins with a letter, `_` or `:` and goes on with letters, digits, `:`, `-`, `_` and `.`. It has no case. In a start tag, the name of the element has to begin with a letter.
- `<` that is not followed by a letter, `/`, `!` or `?` is a piece of text; as the first byte of the input it is left out. `</` without a name is left out as well. All of this is an error.
- These elements are empty, so they are closed at once: `area` `base` `basefont` `br` `col` `frame` `hr` `img` `input` `isindex` `link` `meta` `param`. So is any element that ends with `/>`.
- The content of `script` and `style` is text up to the next `</` with the same name, in any case. Nothing in it is decoded. If it has `</` and a letter before that, it is an error.
- A NUL ends a tag, also inside a value. The tag counts as if it ended there, a start tag with `/>`, and the text goes on with the NUL. It is an error.
- A second `html` or `body` inside the first one opens no element and does not report its attributes. It is an error.

A start tag first closes the innermost open element, again and again, as long as the table has the pair:

| Open element | Start tags that close it |
|---|---|
| a | a fieldset table td th |
| address | dd dl dt form li ul |
| b i | center p td th |
| big s small strike tt | p |
| caption col | col colgroup tbody tfoot thead tr |
| colgroup | colgroup tbody tfoot thead tr |
| dd | dt |
| dir menu | dd dl dt form ul |
| dl | form li |
| dt | dd dl |
| font | center td th |
| form hr ol | form |
| h1 h2 h3 h4 h5 h6 | fieldset form li p table |
| head | a abbr acronym address b bdo big blockquote body br center cite code dd dfn dir div dl dt em fieldset font form frameset h1 h2 h3 h4 h5 h6 hr i iframe img kbd li listing map menu ol p pre q s samp small span strike strong sub sup table tt u ul var xmp |
| legend | fieldset |
| li | li |
| link style title | body frameset |
| listing pre xmp | dd dl dt fieldset form li table ul |
| option | optgroup option |
| p | address blockquote body caption center col colgroup dd dir div dl dt fieldset form frameset h1 h2 h3 h4 h5 h6 head hr li listing menu ol p pre table tbody td tfoot th title tr ul xmp |
| script | noscript |
| span | td th |
| tbody thead | tbody tfoot |
| td th | tbody td tfoot th tr |
| tfoot | tbody |
| tr | tbody tfoot tr |
| u | p td th |
| ul | address form menu pre |

An end tag closes the innermost element with its name and all elements in it. There are these exceptions:

- No element with this name is open: it is ignored and an error. `</p>` then gives an empty value.
- An element of a higher rank is open inside the one with this name: it is ignored and an error. The ranks are `div` 150, `td` and `th` 160, `tr` 170, `thead`, `tbody` and `tfoot` 180, `table` 190, `head` and `body` 200, `html` 220, all others 100.

## References

| Reference | In text and in attribute values |
|---|---|
| The named references of HTML 4.01 and `&apos;` | the character in UTF-8 |
| the same without the `;`, or a name that is not in the list and has no `;` | stays as text, and is an error |
| a name that is not in the list, with `;` | stays as text |
| `&#60;` `&#x3c;` | the character in UTF-8. Without the `;`, the same, and it is an error |
| `&#0;` and other numbers that are no character | left out, and it is an error |
| `&` or `&#` before anything else | stays as text, and is an error. In text, it is a piece of its own like every reference, so the space around it is trimmed |

The name of a reference is like the name of an attribute. It can also have letters above U+00BF, and digits above it after the first character. A byte that is not valid in UTF-8 counts as the character with this number here, but stays as it is, also in an attribute value.

## Errors

An error makes the input `Malformed`, and reading goes on. Besides those above, these are errors:

- an element that is not in HTML 4: all names but `a` `abbr` `acronym` `address` `applet` `area` `b` `base` `basefont` `bdo` `big` `blockquote` `body` `br` `button` `caption` `center` `cite` `code` `col` `colgroup` `dd` `del` `dfn` `dir` `div` `dl` `dt` `em` `embed` `fieldset` `font` `form` `frame` `frameset` `h1` `h2` `h3` `h4` `h5` `h6` `head` `hr` `html` `i` `iframe` `img` `input` `ins` `isindex` `kbd` `label` `legend` `li` `link` `map` `menu` `meta` `noframes` `noscript` `object` `ol` `optgroup` `option` `p` `param` `pre` `q` `s` `samp` `script` `select` `small` `span` `strike` `strong` `style` `sub` `sup` `table` `tbody` `td` `textarea` `tfoot` `th` `thead` `title` `tr` `tt` `u` `ul` `var`,
- an end tag that closes one of these elements early, because it belongs to an element around it: `b` `big` `center` `em` `font` `i` `s` `small` `strike` `strong` `sub` `sup` `tt` `u`,
- an attribute for the second time in a tag, which is not reported,
- bytes in a tag that begin no attribute, which are skipped up to the next space, `>` or `/>`,
- anything but space between the name in an end tag and the `>`, which is skipped,
- `<!` that begins neither a comment nor a `DOCTYPE`, which is skipped up to the next `>`,
- a tag, comment or attribute value that the end of the input cuts off,
- a NUL in text, which becomes a space, and other control characters except tab, LF and CR, which are left out,
- a byte that is not valid in UTF-8. In text it stays as it is. In an attribute value it becomes the character with this number, except in the name of a reference.

## Examples

Each line has the values in the order of the report. In strings, `\xNN` is one byte, `\n`, `\r` and `\t` are line feed, carriage return and tab, `\\` is a backslash and `\"` a quote. A line ends with `Malformed` if the decoder reports that, else it is `Complete`. `[html-structure]` marks the lines where C++ gives other values, or no error where the decoder reports one.

```text
"<p>x</p>" => "x"
"<html><body><p>x</p></body></html>" => "x"
"<div>a<b>c</b>d</div>" => "c", "ad"
"plain text" => "plain text"
"text <b>x</b>" => "x", "text"
"<b>x</b>" => "x"
"<p k=\"v\">x</p>" => "v", "x"
"<p k>x</p>" => "", "x"
"<p k=v>x</p>" => "v", "x"
"<input type=text value=\"a&lt;b\">" => "text", "a<b", ""
"<p k=\"&amp;&foo;&eacute;\">x</p>" => "&&foo;\xc3\xa9", "x"
"<p>&lt;b&gt; &amp; &foo; &eacute; &copy;</p>" => "<b>&&foo;\xc3\xa9\xc2\xa9"
"<p>&#60;x&#x3e;</p>" => "<x>"
"<p>a & b</p>" => "a&b"; Malformed
"<p>a<br>b</p>" => "", "ab"
"<p>a<p>b" => "a", "b"
"<ul><li>a<li>b</ul>" => "a", "b"
"<table><tr><td>a<td>b<tr><td>c</table>" => "a", "b", "c"
"<div><p>a</div>" => "a"
"<b><i>x</b></i>" => "x"; Malformed
"<foo>x</foo>" => "x"; Malformed
"<svg>x</svg>" => "x"; Malformed
"<script>a<b</script>" => "a<b"
"<script>a</b></script>" => "a</b>"; Malformed
"<script>\nx\n</script>" => "x"
"<style>a{}</style>" => "a{}"
"<p><script>x</script></p>" => "x"
"<!DOCTYPE html><p>x</p>" => "x"
"<!-- c --><p>x</p>" => "x"
"<p><!-- c -->x</p>" => "x"
"<p><![CDATA[x]]></p>" => ""; Malformed
"<?php x ?><p>y</p>" => "y"
"<p a=\"1\" a=\"2\">x</p>" => "1", "x"; Malformed
"<P K=\"V\">x</P>" => "V", "x"
"<head><title>t</title></head><body>x</body>" => "t", "x"
"<title>t</title>x" => "t", "x"
"<p>x</p></p>" => "x", ""; Malformed  [html-structure]
"<p>  a\r\n b </p>" => "a\r\n b"
"<p>a \xc3\xa4b</p>" => "a \xc3\xa4b"
"<p>\xe4</p>" => "\xe4"; Malformed
"<p>x\x00y</p>" => "x y"; Malformed
"<p>\x01x</p>" => "x"; Malformed
"<a href=\"x\">y</a>" => "x", "y"
"<a href=\"1\">x<a href=\"2\">y</a></a>" => "1", "x", "2", "y"; Malformed
"<form><input name=a><select><option>1<option selected>2</select></form>" => "a", "", "1", "", "2"
"<img src=x onerror=\"a()\">" => "x", "a()", ""
"< p>x</p>" => "p>x"; Malformed  [html-structure]
"<textarea><b>x</b></textarea>" => "x"
"<h1>a<h2>b</h2></h1>" => "b", "a"
"<body a=1><body b=2>x</body>" => "1", "x"; Malformed
"<html a=1><html b=2>x</html>" => "1", "x"; Malformed
"<meta charset=\"iso-8859-1\"><p>\xe4</p>" => "iso-8859-1", "", "\xe4"; Malformed
"<frameset><frame src=x></frameset>" => "x", ""
"<div><div>x</div>y</div>z" => "x", "y", "z"
"<table>x<tr><td>y</td></tr></table>" => "y", "x"
"<p>&#0;x</p>" => "x"; Malformed
"<p>&ltb</p>" => "&ltb"; Malformed
"<span>a</span> <span>b</span>" => "a", "b"
"<p>a</p>\n<p>b</p>" => "a", "b"
"<div\nclass=\"x\"\n>y</div>" => "x", "y"
"<p \"x\">y</p>" => "y"; Malformed
"<p k=\"a<b\">y</p>" => "a<b", "y"
"<p k='a\"b'>y</p>" => "a\"b", "y"
"<x:y>z</x:y>" => "z"; Malformed
"<body><td>x</td></body>" => "x"
"<dl><dt>a<dd>b</dl>" => "a", "b"
"<p>foo bar</p>" => "foo bar"
"<div>foo bar</div>" => "foo bar"
"<script>a</script>" => "a"
"<br/>" => ""
"<div>x" => "x"
"<p/>x" => "", "x"
"<p>x</p" => "x"; Malformed
"<p k=\"v" => "v", ""; Malformed
"<abcd" => ""; Malformed
"<p>x" => no field
"<br>" => no field
"</p>" => no field
"a<b" => no field
"" => no field
```
