# Differences in the score

## score-key-nul

Reason: A key of the model with a NUL byte counts as a whole, with everything after the NUL. If no other entry has the part before the NUL as its key, that part gets the first entry that begins with it, as in C++. So a keyword with a NUL byte gets the score that the model has for it, and no score is lower than in C++.

Example: the keywords `\x00` and `/etc/passwd` have the scores 10 and 10, and their pair has 8.558177360815987. The result is 6.061146807360763. C++ ends each key at its first NUL byte and uses the numbers for unknown keywords and pairs.
