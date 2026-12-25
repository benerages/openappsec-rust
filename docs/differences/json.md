# Differences in JSON

## json-one-byte

Reason: JSON of one byte is decoded like any other JSON. It still counts as malformed, as in C++.

Example: `1` gives the value `1`.

## json-empty-name

Reason: Empty names add nothing to the path, also at the top.

Example: `{"":{"b":1}}` gives the path `b`, not `.b`.

## json-surrogate

Reason: A surrogate without its partner becomes U+FFFD, and what follows is decoded as usual. The value stays valid UTF-8.

Example: `"\ud800x"` gives U+FFFD and `x`, not `?`.

## json-cut-end

Reason: A comment or a string that has no end is an error, also after a complete value. So the whole text is examined too, with what the comment or the string has in it. C++ reports no error and leaves out what follows the last complete value.

Example: `{"a":1} "b` gives `a` = `1`, and the input counts as malformed.

## json-control-byte

Reason: Control characters in strings are passed on. The input still counts as malformed from the first of them on, as in C++.

Example: `{"a":"x` and `y"}` on two lines give `a` with a line break in its value.
