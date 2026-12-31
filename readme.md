# `base-quic`

A native QUIC transport ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html), [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html), [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html)) for Base, with a deterministic core driven by datagrams and time, and a driver over [`base-scheduler`](https://github.com/base-rs/base-scheduler) packet and timer capabilities. It is in development.

The workspace also holds [`base-quic-wire`](crates/wire/readme.md), the version-independent formats and routable connection identifiers that endpoints and the stateless router share, and `base-quic-simulator`, never published, which runs base-quic's connections and quinn's over an in-memory network with a seeded link model and a manual clock, so that a seed reproduces a run.

## Agent Context

Run `cargo bake agent:context:install` to install dependency context and skills under `.agents/`.

## Releases

<!-- bake-readme:releases:start -->
<!-- bake-readme:releases:end -->

## Contributing

Pull requests are welcome. Run `cargo bake test`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo bake test:coverage --all-targets true --all-features true` before opening one.
