# Differences in percent encoding

## percent-cut-escape

Reason: An escape that is cut off by the end of the input stays as it is, and so do the bytes of the escapes before it.

Example: `%41%4` gives `A%4`.

## percent-raw-byte

Reason: Control characters and bytes from 0x80 on are decoded like any other byte. The input still counts as malformed from the first of them on, as in C++.

Example: `a` and `b` on two lines give both lines, not an empty value.
