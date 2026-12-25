# Differences in the patterns that run

## gate-repeated-word

Reason: Each occurrence of a word counts once. C++ can count one occurrence several times. From the third count on, it ignores the bytes before and after a word. So more words can become active in C++, never fewer.

Example: `aexb` has the word `ex` only as a part of a longer word, also if it is there twice as in `aexb aexb`. The third `aexb` makes `ex` active as a word of its own.
