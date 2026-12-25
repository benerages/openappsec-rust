# Differences in XML

## xml-attribute-ampersand

Reason: An `&` in an attribute value is reported as the character, like in text, not as a reference to it.

Example: `<a k="x&amp;y"/>` gives `a.k` = `x&y`, not `x&#38;y`.

## xml-cdata-end

Reason: Text with `]]>` stays whole. C++ leaves out the first bracket and the piece of text before it. The input still counts as malformed, as in C++.

Example: `<a>x]]></a>` gives `a` = `x]]>`, not `]>`.

## xml-reference-kept

Reason: Nothing of the text is left out. A reference to an entity that the document declares becomes its value, and one to an unknown entity stays as it is. References such as `&lt;` give their character also after an unknown entity or an error.

Example: `<a>x &foo; &lt;b&gt; y</a>` gives `a` = `x&foo;<b>y`, not `xby`.

## xml-text-300

Reason: Text that is not only ASCII is trimmed at its ends, however long it is. C++ cuts it into pieces of 300 bytes and trims each of them.

Example: `<a>ä`, letters up to 300 bytes and ` y</a>` give a text with the space before the `y`.

## xml-long-path

Reason: The path of an element depends only on the elements around it, also after a path of 1,024 bytes. C++ then removes only the part after the last dot of a name.

Example: In `<r><p.q>…</p.q><s>4</s></r>` with a long path inside `p.q`, the last field is `r.s` = `4`, not `r.p.s`.

## xml-encoding

Reason: Text is read also if the declared encoding does not fit it. The input still counts as malformed, as in C++.

Example: `<?xml version="1.0" encoding="utf-16"?><a>x</a>` in single bytes gives `a` = `x`, not nothing.

## xml-hidden-error

Reason: Every error counts. C++ reports none if the last thing that it noted is an unknown entity.

Example: `<n:a k="1" k="1">&foo;</n:a>` is malformed because of the second `k`.

## xml-after-error

Reason: After an error, reading goes on where the most of the content is found. A start tag that cannot be read ends at its next `>`, and its element is open. C++ goes on in the middle of the tag, stops there, or takes the next end tag for another element. The input still counts as malformed, as in C++.

Example: `<a k=v>x</a>` gives `a` = `x`, not nothing. For `<a>x<b</a>`, C++ gives a field `a.b`, which the decoder does not have.

Consent: open
