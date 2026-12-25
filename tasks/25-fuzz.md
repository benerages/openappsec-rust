Task 25: fuzz the inspection of whole requests. Branch p2/25-fuzz.
Files: fuzz/fuzz_targets/{inspect,deep,scan}.rs, fuzz/src/lib.rs, new fuzz/{inspect,deep,scan}.dict, new crates/oas-engine/tests/hostile.rs. Nothing else, unless a finding needs a fix: then a test first, then the smallest fix, and a line in the pull request.
Step 1. Target `inspect` checks for any method, URI, headers, body, cut of the body, small limits and switches, with the model from testdata:
- it ends without a panic; `body` in pieces gives the same report as `inspect` in one piece; the counters are the same;
- each score is between 0 and 10 and finite; a report with a gap of the kind Limit is never complete;
- `evaluate` of oas-engine gives the same verdict twice and the final score is between 0 and 10; with exceptions made from the input (accept, reject, ignore, skip);
- the report with a trace equals the one without.
Target `scan`: both values of `ValueWork`, a `Scratch` used before gives the same as a new one, `scan_response`. Target `deep`: every cut gives the same leaves, also for small limits; if it is Complete, more layers give the same distinct leaf values. Keep what the targets check now. If the crate for the state (oas-learn) can be used without a new outside dependency, `inspect` also runs `process` and checks that `evaluate` changes nothing in the state.
Dictionaries: the words that decide which decoder is chosen (from select.md, deep.md and header.md): `{"`, `a:1:{`, `<?xml`, `;base64,`, `%25`, `&amp;`, `boundary=`, names of content types and headers, `|`, `;`. No attack texts.
Step 2. hostile.rs: 1 MiB each as body, query, cookie and header where it fits: `[`, `<a>`, `%25`, `&`, `;`, `|`, `a:1:{`, `&amp;`, Base64 in Base64, JSON in JSON, gzip of zeros, 10,000 fields, 20,000 headers, one long name with 16 parts of value, an object in a path with one long outer name. Each request ends; the report is complete or names its limit; the counted work is at most `work_bytes` plus what one step may add. The time is printed and compared only with a limit far above it (10 s for each request).
Step 3. Run each of the three targets for 15 minutes in the foreground, as three runs of 300 seconds.
Compare with C++: nothing. One commit: "Fuzz the inspection of whole requests".
