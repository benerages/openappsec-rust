# Differences in the verdict and the state

## bounded-state

Reason: Texts from requests are the keys of the maps, so the maps have a limit. Each one holds at most 100,000 entries: clients by source, by user agent and by both, counters of URIs and of names, and the pairs that were seen. The entry that was made first makes room for a new one, also if it was used since.

Example: After requests of 100,001 clients with different addresses, the first one is a new client again.
