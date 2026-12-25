# Differences in the detection of formats

## utf16-high-byte

Reason: The two bytes of a UTF-16 unit are unsigned numbers. So a unit with a byte from 0x80 on gives its own character in UTF-8.

Example: `aécd` in UTF-16, little endian, gives `aécd` in UTF-8. C++ takes the two bytes as signed numbers and gives other bytes for `é`.
