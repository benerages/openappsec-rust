# Differences in URL-encoded fields

## url-raw-byte

Reason: Control characters and bytes above `~` are decoded like any other byte. The input still counts as malformed from the first of them on, as in C++.

Example: `a=1&b=ü&c=3`, sent without escapes, gives `a` = `1`, `b` = `ü` and `c` = `3`.

Every field is reported, also the one with this byte and also in a body of any length. C++ leaves this field out if the byte is not in the last piece of the body, or if the last piece has 16,384 bytes or more.

## url-cut-escape

Reason: An escape that is cut off by the end of the input stays as it is.

Example: `a=%41%4` gives `a` = `A%4`.

## url-percent-sign

Reason: A `%` that begins no escape does not change the meaning of the `&`, `=` or `+` after it.

Example: `a=%&b=2` gives `a` = `%` and `b` = `2`, not one field `a` = `%&b=2`.

## url-name-space

Reason: Names keep all their spaces, also those at the start and those after a `+` or an escape.

Example: `a+ b=1` gives a name with two spaces between `a` and `b`, not one.

## url-long-name

Reason: A name is reported whole, also from 64 KiB on.

Example: A name of 70,000 bytes without a value gives a field with the whole name, not one with an empty or shorter name.
