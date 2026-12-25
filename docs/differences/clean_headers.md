# Differences in headers that need no scan

## clean-header-length

Reason: A header value of more than 200 bytes is always scanned, also if it has the usual form of its header.

Example: `User-Agent` with 200 times `a` needs no scan, with 201 times `a` it is scanned.
