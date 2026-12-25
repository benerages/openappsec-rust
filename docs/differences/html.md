# Differences in HTML

## html-structure

Reason: The parser of C++ builds a tree and adds elements that are missing. The decoder keeps only the open elements. So the same text can be divided into other values, and the decoder can report empty values and errors that C++ does not report. No word is lost: every word of every value of C++ is in a value of the decoder.

Example: `<p>x</p></p>` gives `x` and an empty value for the second `</p>`.
