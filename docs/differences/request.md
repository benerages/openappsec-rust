# Differences in whole requests

## exception-union

Reason: All exceptions that apply to a field count. Their indicators are united. C++ does not count all of them.

Example: One exception ignores `select` in the field `words`, and another one ignores `from`. For `words=select a from b`, neither of the two counts.

## negotiate-prefix

Reason: The prefix `negotiate ` of the header `authorization` is compared as a whole, with its space. C++ does not compare all of it.

Example: `NegotiatX abc` is another kind of token and is not examined. `Negotiate <b>` is examined.

## query-nul

Reason: The rest of a URI is examined also if it begins with a NUL byte.

Example: a referer `https://a.example/b?` with a NUL byte and `c=1` after it gives a parameter with the value `1`. C++ has no parameter.
