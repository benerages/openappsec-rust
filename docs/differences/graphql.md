# Differences in GraphQL

## graphql-unicode

Reason: `\uXXXX` in a string gives the whole character in UTF-8, not one byte of its code.

Example: `{a(x:"\u0127")}` gives `x` = `ħ`, not `'`.

## graphql-nul

Reason: `\u0000` in a string belongs to the value, and what follows it stays. A NUL outside a string is a syntax error, so the document has no field and counts as malformed. The text is then examined as it is.

Example: `{a(x:"\u0000b")}` gives `x` = a NUL and `b`, not an empty value. `{a}`, a NUL and `junk` give no field, not `a`.

Consent: open
