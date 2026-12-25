# Differences in Confluence macros

## confluence-trailing-byte

Reason: Input is malformed if anything follows the closing brace, also if it is a single byte after an attribute without a value. C++ reports no error for that one case.

Example: `{a:b}x` gives `a.b` with an empty value, and the input counts as malformed.
