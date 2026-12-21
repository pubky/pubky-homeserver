# Agent instructions

See [README.md](README.md) for the repository layout and project overview.

## Scope

This repository is for running a homeserver and talking to one. Decide where a
change belongs before writing it:

- `pubky` ([pubky-sdk](pubky-sdk)) is the homeserver SDK: everything a user or
  app needs to manage an account and its data on a homeserver. Its JS/WASM
  bindings live in [pubky-sdk/bindings/js](pubky-sdk/bindings/js).
- [pubky-homeserver](pubky-homeserver) is the server that answers the SDK's
  account and storage requests. HTTP behaviour, storage and server-side auth
  are fixed here.
- [pubky-common](pubky-common) holds the protocol's formats and primitives that
  the two share. New code belongs there when another implementation would have
  to match it; otherwise prefer the crate that uses it.
- General key resolution (signed packets, DHT, relays) belongs in
  [pkarr](https://github.com/pubky/pkarr). The SDK only publishes and resolves
  which homeserver a key uses.

## Principles

- Code should never prevent the user from exercising the
  [credible exit](https://pubky.org/explore/concepts/credible-exit/).
- Keep changes small and focused. Reuse existing code and libraries, and avoid
  abstractions for problems we don't have.

## Code and documentation

- Follow neighboring code, crate lints, and workspace dependency conventions.
- Keep Rust imports at module scope, not inside functions. Use `#[cfg]` on
  imports that only apply to specific targets or features.
- Keep modules focused. Organise services around capabilities, and give each
  one direct access to the dependencies it needs, such as its own database
  handle. The `services` module doc in
  [services/mod.rs](pubky-homeserver/src/services/mod.rs) explains the layering.
- Use clear names and existing types and errors. Add comments where the reason
  for a choice isn't obvious.
- Keep Rust and JS/WASM APIs consistent, accounting for platform differences.
  Preserve compatibility; call out intentional API, protocol, or storage changes
  and document migration steps when needed.
- Define configuration defaults explicitly in
  [config.default.toml](pubky-homeserver/src/data_directory/config.default.toml)
  rather than relying on Serde defaults.
- Update the relevant OpenAPI specs when changing HTTP APIs:
  [client](pubky-homeserver/openapi-client.yml) and
  [admin](pubky-homeserver/openapi-admin.yml).
- Document public APIs and update affected examples. Keep docs concise and link
  to detailed guides. Keep unrelated refactors out of the change.

## Validation

For Rust changes, run formatting, Clippy, and tests for the affected crates:

```sh
cargo fmt --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test -p pubky --all-features
```

Replace `pubky` (the SDK) in the test command with the affected package.
For SDK or JS/WASM bindings changes, also lint the WASM bindings and tests:

```sh
rustup target add wasm32-unknown-unknown
cargo clippy -p pubky-wasm --lib --tests \
  --target wasm32-unknown-unknown -- -D warnings
```

See [TESTING.md](docs/TESTING.md)
for PostgreSQL setup and database cleanup with `#[pubky_testnet::test]`.
Use `pubky-testnet` for integration tests; cover bug reproductions and relevant
failure paths. For SDK changes, check native and WASM behavior using the
[JS bindings guide](pubky-sdk/bindings/js/README.md) and applicable
CI checks: [Lint](.github/workflows/lint.yml),
[Build](.github/workflows/build.yml), and [Test](.github/workflows/test.yml).

Review the diff. Report what you tested, what changed for callers, and anything
you couldn't verify.
