# `base-quic-wire`

QUIC's formats that need no keys or connection state, shared by Base's QUIC endpoints and its stateless router: variable-length integers, the version-independent headers of [RFC 8999](https://www.rfc-editor.org/rfc/rfc8999.html), Version Negotiation packets, the fields of version 1 and 2 packets that header protection leaves readable, packet numbers, connection identifiers, and the routable connection identifiers of [QUIC-LB](https://datatracker.ietf.org/doc/draft-ietf-quic-load-balancers/), which servers issue and a stateless router reads. Encrypted identifiers with nonces of at least 8 bytes, as in the default configuration, carry a masked tick of the wall clock, so that a server restarted under the same server identifier and key, after its predecessor has stopped issuing, never repeats a nonce; instances that run at the same time need different server identifiers. It performs no I/O, allocates nothing and depends on no TLS implementation or scheduler, so it serves any I/O model.

## Usage

```sh
cargo add base-quic-wire
```

On x86 targets without SSE2, such as `x86_64-unknown-none` and the UEFI targets, build with `RUSTFLAGS='--cfg aes_backend="soft"'`, which selects the `aes` crate's software backend: its hardware backend does not build for soft-float targets, and the crate refuses every target without SSE2 rather than tell them apart.

The interface is experimental.
