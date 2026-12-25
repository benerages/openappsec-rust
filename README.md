# openappsec-rust

A rewrite of the parts of [open-appsec](https://github.com/openappsec/openappsec)'s agent that process requests, in Rust.

**Work in progress: this does not protect anything yet.** Use [the C++ agent](https://github.com/benerages/openappsec-agent) until a release here says otherwise.

Goals, in this order:

1. Detect and prevent at least what the C++ agent does, with memory-safe code and fixed limits for size, depth and work.
2. Be faster.
3. Use less memory.

It is built and tested on amd64 and arm64.

## Build

`rustup` installs the toolchain named in `rust-toolchain.toml`. The programs are static and use no C libraries.

```sh
rustup target add x86_64-unknown-linux-musl  # or aarch64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

[CI](.github/workflows/ci.yml) lists the checks every change must pass.

## License

Apache 2.0, see [LICENSE](LICENSE). Parts are ported from open-appsec, Copyright (C) 2022 Check Point Software Technologies Ltd.
