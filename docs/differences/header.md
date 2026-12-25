# Differences in header values

These entries are for header values with parameters, for the header `Content-Type` and for the names of the parts in a multipart body.

## header-invalid-escape

Reason: An invalid or cut escape stays as it is. It changes neither the order nor the number of the bytes around it, and the byte after it keeps its meaning.

Example: `ab%zcd=1` gives `ab%zcd` = `1`, not `ab%zab%zcd` = `1`.

## header-quoted-semicolon

Reason: Quotes protect a `;`. It belongs to the value and does not begin another field.

Example: `a="b;c"` gives `a` = `b;c`, not the two fields `a` = `b` and `c"`.

Consent: open

## header-empty-field

Reason: Only a `;` begins another field. A closing quote or a decoded byte at the end adds no empty field.

Example: `a="b"` gives only the field `a` = `b`.

Consent: open

## header-boundary-plus

Reason: A `+` in the boundary stays a plus sign, because the body has it like that.

Example: `multipart/form-data; boundary="a+b"` gives the boundary `a+b`, not `a b`.

Consent: open
