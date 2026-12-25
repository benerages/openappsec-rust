# Differences in pairs

## pairs-name-space

Reason: Names keep all their white space and what stands before it.

Example: `a b=1` gives the name `a b`, not `b`.

## pairs-control-byte

Reason: Control characters belong to the text like any other byte, and the fields after them are reported too. The input still counts as malformed from the first of them on, as in C++.

Example: `a=x`, the byte 0x01 and `y&b=2` give `a` with all three bytes of its value, and `b` = `2`.
