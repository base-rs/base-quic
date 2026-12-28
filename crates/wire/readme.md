# `base-quic-wire`

QUIC's formats that need no keys or connection state, shared by Base's QUIC endpoints and its stateless router: variable-length integers, the version-independent headers of [RFC 8999](https://www.rfc-editor.org/rfc/rfc8999.html), Version Negotiation packets, and connection identifiers. It performs no I/O, allocates nothing and depends on no TLS implementation or scheduler, so it serves any I/O model.

## Usage

```sh
cargo add base-quic-wire
```

The interface is experimental.
