# Differences in compressed data

## gzip-members

Reason: What follows the first end is read too. The data of further gzip members is joined to the data before it, and anything else makes the input malformed. C++ reports only the data of the first member.

Example: Two members with `hello` and ` world` give `gzip` = `hello world`, not `hello`.

## gzip-damaged

Reason: The data before an error is reported, and the input counts as malformed, as in C++. C++ reports an empty value if the error is in the compressed data or in a checksum or length after it. If the input is cut, C++ can leave out what its last byte gives beyond a multiple of 4096 bytes.

Example: `hello` with a wrong checksum gives `gzip` = `hello`, not an empty value.
