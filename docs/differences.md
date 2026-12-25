# Differences from the C++ parsers

`oas-eval compare` decodes the same inputs as the parsers of the C++ agent and compares the fields. This file lists the differences that are intended. In each of them the decoder reports the content of the whole input. Any other difference ends the comparison with exit code 3.

An entry has the id that `oas-eval` prints, a reason and an example of what the decoder reports. `oas-eval` accepts a difference only if the listed entries account for every field of the input. The fields of the decoder must be right for the input, and the fields of C++ must be exactly what the entries make of it.

An input over a limit of the decoder is no listed difference and not an equal input either. `oas-eval` counts it on its own as `over a limit`, and accepts it only if C++ reports the same fields in the same order up to the limit. If the limit cuts a field, the decoder reports its beginning, and the field of C++ must begin like that. If the input was malformed before the limit, C++ must report exactly the same fields.

## url-raw-byte

Reason: Control characters and bytes above `~` are decoded like any other byte.

Example: `a=1&b=ü&c=3`, sent without escapes, gives `a` = `1`, `b` = `ü` and `c` = `3`.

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

## json-one-byte

Reason: JSON of one byte is decoded like any other JSON.

Example: `1` gives the value `1`.

## json-empty-name

Reason: Empty names add nothing to the path, also at the top.

Example: `{"":{"b":1}}` gives the path `b`, not `.b`.

## json-surrogate

Reason: A surrogate without its partner becomes U+FFFD, and what follows is decoded as usual. The value stays valid UTF-8.

Example: `"\ud800x"` gives U+FFFD and `x`, not `?`.

## json-control-byte

Reason: Control characters in strings are passed on, although JSON does not allow them.

Example: `{"a":"x` and `y"}` on two lines give `a` with a line break in its value.
