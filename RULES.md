You implement one task in the Rust rewrite of our own web application firewall (defensive software). You see only this public repository. Read README.md, docs/behaviour/README.md, docs/differences/README.md, testdata/README.md, the module docs of crates/oas-eval/src/compare/rules.rs and rules/url.rs (the pattern for rules), crates/oas-decode/src/{decoder,sink,limits}.rs and json.rs (the pattern for a decoder).

Rules
- Base branch is phase-2. Work on the branch named in the task, push it and open a pull request against phase-2 (not main). Do not merge. If your session forces another branch name, use that and say so. If you cannot open a pull request, push and say so.
- Test first: write the tests of the task, see them fail, then implement. Never weaken a test or a golden file to get green. Report failures honestly.
- Change only the files of your task, its stubs marked `// Stub: task NN`, its fuzz target and dictionary, its rule module, its file in docs/differences, and the dependencies it needs from the workspace. If another interface has to change, do not change it: say so in the pull request.
- If a text in docs/behaviour and a golden file disagree, the golden file is right unless the text marks the line with an entry. Correct the text in your pull request and say so.
- No unsafe code, no C libraries, no recursion over input, no panic in library code (the lints forbid unwrap, indexing and unchecked arithmetic there). Work is linear in the input. Every limit ends as Incomplete, never as "nothing found". If C++ reports an error, the decoder ends as Malformed.
- The result is the same for every way to cut the input into pieces, also with empty pieces.
- The rule module needs its own `find` that never uses the decoder. A difference counts as explained only if both sides are accounted for. Fields that only C++ finds need `Consent: open`.
- Required tests for a decoder besides those named: every_split_gives_the_same_fields, every_limit_ends_with_incomplete (each field of Limits once so small that it is hit), an_enter_has_a_leave. The golden test is crates/oas-eval/tests/golden_<name>.rs with check_decoder("<name>"): unexplained 0, at least 2000 inputs, and over_a_limit checked too.
- Everything here is public: plain, neutral English in short sentences. Say what our code does. Write nothing about crashes, weak points or ways around any engine. Test data is artificial and small; never add data from outside, no attack collections, no malware, nothing that breaks GitHub's rules.
- Before the pull request, all clean: cargo fmt --check; cargo clippy --all-targets --locked -- -D warnings; cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings; cargo test --workspace --release --locked; cargo deny check (install cargo-deny if it is missing); then the fuzz target for 15 minutes: cargo +nightly-2026-12-23 fuzz run --target x86_64-unknown-linux-gnu <name> -- -max_total_time=900
- Your session can stop while a background command runs, so never end your turn with one running. Run the fuzz target in the foreground, for example as three runs of 300 seconds. Push the branch before it.
- `cargo` uses the toolchain of rust-toolchain.toml only inside the repository. If GitHub has no gh command, use the GitHub tools of the session for the pull request.
- Commits end with: Co-Authored-By: Claude Code <noreply@anthropic.com>
- The pull request says: what it does, numbers of compared inputs (equal, per entry, over a limit), fuzz runs, decisions, open points. It ends with: 🤖 Generated with [Claude Code](https://claude.com/claude-code)

