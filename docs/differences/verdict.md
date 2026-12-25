# Differences in the verdict and the state

## bounded-state

Reason: Texts from requests are the keys of the maps, so the maps have a limit. Each one holds at most 100,000 entries: clients by source, by user agent and by both, counters of URIs and of names, and the pairs that were seen. The entry that was made first makes room for a new one, also if it was used since. The maps keep a digest of 128 bits in place of each text, so the memory does not depend on the length of the texts. All maps together take less than 200 MiB.

Example: After requests of 100,001 clients with different addresses, the first one is a new client again.

## mark-without-text

Reason: The mark for the cleanup depends only on when the entry was made, never on the text of its key. In C++, an event takes the mark away if the key contains the text `to_remove`.

Example: The entry of a client whose user agent contains `to_remove` goes at the second cleanup after it was made, like any other.

## one-cleanup-per-count

Reason: An event with an absolute reputation of at most 1 does not raise the count of events. While the count stays at the same multiple of 200,000, the cleanup runs only once. C++ runs it before each of these events. So the two cleanups that remove an entry are always at different counts.

Example: At the count 200,000, two such events of one client follow each other. The entries of the other clients get the mark, and stay until the count is 400,000.
