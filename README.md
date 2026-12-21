<h1 align="center"><a href="https://pubky.org/"><img alt="Pubky" src="./.svg/pubky-homeserver-logo.svg" width="200" /></a></h1>

<div align="center">
  <h3>
    <a href="https://pubky.org/">Docs</a>
    <span> | </span>
    <a href="https://docs.rs/pubky">Rust SDK</a>
    <span> | </span>
    <a href="https://www.npmjs.com/package/@synonymdev/pubky">JavaScript SDK</a>
  </h3>
  <a href="https://github.com/pubky/pubky-homeserver/blob/main/LICENSE"><img src="https://img.shields.io/github/license/pubky/pubky-homeserver" alt="GitHub License" /></a>
  <a href="https://github.com/pubky/pubky-homeserver/releases/latest/"><img src="https://img.shields.io/github/v/release/pubky/pubky-homeserver" alt="GitHub Release" /></a>
  <a href="https://crates.io/crates/pubky"><img src="https://img.shields.io/crates/v/pubky" alt="Crates.io Version" /></a>
  <a href="https://www.npmjs.com/package/@synonymdev/pubky"><img src="https://img.shields.io/npm/v/@synonymdev/pubky" alt="npm Version" /></a>
  <br/>
  <a href="https://t.me/pubkycore"><img src="https://img.shields.io/badge/Chat-Telegram-violet" alt="Telegram Chat Group" /></a>
  <a href="https://deepwiki.com/pubky/pubky-homeserver"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki" /></a>
</div>

<br/>

[Pubky](https://pubky.org) is an open protocol for building censorship-resistant applications where users own their identity, data, and connections. No platform lock-in, no losing everything when a service shuts down. Your keys are your identity, and you choose where your data lives.

To learn more about the vision, see [What is Pubky?](https://pubky.org/tldr/), [Censorship Resistance](https://pubky.org/explore/concepts/censorship/), and [Credible Exit](https://pubky.org/explore/concepts/credible-exit/).

This repository holds everything for running a homeserver and talking to one: the homeserver itself, the homeserver SDK that apps use for all their account and data management needs, the protocol formats the two share, and a local testnet.

General key resolution (signed packets, DHT, relays) lives in [pkarr](https://github.com/pubky/pkarr). The SDK's JavaScript bindings are here; bindings for mobile and other languages live in [pubky-core-ffi](https://github.com/pubky/pubky-core-ffi).

## Who Is This For?

- **Operators**: [Install and run a homeserver](./docs/INSTALL.md), then [deploy it publicly](./docs/DEPLOY.md).
- **App developers**: See the [Developer Guide](https://pubky.org/explore/pubky-protocol/getting-started/) for a walk-through of the [SDK](https://pubky.org/explore/pubky-protocol/sdk/) usage. Learn to build apps that read and write user data on homeservers.

## What Is a Homeserver?

A Pubky homeserver stores and serves user data. Users choose which homeserver holds their data, and can move to another at any time. The homeserver exposes HTTP APIs for authenticated storage and public reads, and publishes [PKARR](https://github.com/pubky/pkarr) records so other clients can discover where a user's data lives.

- Public-key based sign-up, sign-in and third-party app authorization.
- File storage via HTTP `PUT`, `GET`, `DELETE`, and listing APIs (WebDAV-like).
- An inbox where other users leave small pings for the homeserver's users.
- PKARR/PKDNS publishing for homeserver discovery.
- Admin and metrics endpoints for operators.

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`pubky-homeserver`](./pubky-homeserver) | The homeserver: stores and serves user data, and answers the SDK's account and storage requests. Binary and library crate. |
| [`pubky-sdk`](./pubky-sdk) | The homeserver SDK (crate `pubky`): sign up, sign in, sessions, auth grants, storage, events, and publishing which homeserver a key uses. Plus its JS/WASM bindings. |
| [`pubky-common`](./pubky-common) | Protocol formats and primitives the SDK and homeserver share. |
| [`pubky-testnet`](./pubky-testnet) | A local network (homeservers, a DHT, a pkarr relay, an optional HTTP relay) for testing code built on either side. |
| [`homeservercli`](./homeservercli) | Command-line tool for administering a homeserver. |
| [`examples`](./examples) | Rust and JavaScript examples for signup, auth, storage, and requests. |
| [`e2e`](./e2e) | End-to-end tests covering cross-crate workflows. |
| [`docs`](./docs) | Install guides, local development, and testing docs. |
