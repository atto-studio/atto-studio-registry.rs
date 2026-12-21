# atto-studio-registry.rs

Extension and skill registry for [Atto Studio](https://github.com/atto-studio), a native Rust IDE and model-independent AI coding harness.

## Status

> Status: local hardened scaffold of the signed package registry library, with archive, resolver, revocation and verification tests. Nothing is published; Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.

## Implementation status

- Ed25519 publisher signatures over release content digests and metadata; keys are supplied by callers.
- Bounded ustar archive encoder/decoder rejects links, absolute paths, traversal and oversized entries.
- Scoped `publisher/package` dependencies reject unscoped names to defend against dependency confusion.
- Semver requirements (`VersionReq`) and API versions with a bounded backtracking resolver.
- Publisher and release revocation blocks publishing, resolution and download; downloads re-verify digest and signature.

## Build and test

Use a current stable Rust toolchain (verified with rustc/cargo 1.98.0):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

## Verification record

- Date: 2026-12-20
- Platform: macOS 26.6.2 arm64 (Apple Silicon)
- Toolchain: rustc 1.98.0 (88d9e12ae 2026-08-18), cargo 1.98.0 (797e8a9bc 2026-08-05)
- Implementation revision: `335fa6453773425272f3e4479c96040dd03acf32` (this README status update is the following documentation-only commit)
- Source audit: no `LICENSE` file added (licensing pending); `#![forbid(unsafe_code)]`; crate lints deny `clippy::all` and `missing_docs`; shell-interpolation greps clean; `src` has no `unwrap`/`expect` (test code uses `expect` only in tests).
- Evidence labels: `VERIFIED` = command executed locally with the stated outcome; `FAILED` = executed and failed (none at final verification); `NOT_EXECUTED` = not run or not available.

| Check | Outcome |
| --- | --- |
| Formatting: `cargo fmt --all -- --check` | VERIFIED (pass) |
| Lints: `cargo clippy --all-targets --all-features -- -D warnings` | VERIFIED (pass) |
| Tests: `cargo test --all-targets --all-features` | VERIFIED (10 passed, 0 failed) |
| GitHub Actions CI on `ubuntu-latest` | VERIFIED (run 50699903003 passed for revision `ea93727b97b854cb1aa12240e5c1f3df8dbf1751`) |
| Windows builds/tests | NOT_EXECUTED (no Windows runner configured) |

## Known limitations and non-claims

- In-process library only: no HTTP registry service, remote fetch, persistent database or transparency log is implemented.
- Publishing workflows, live network downloads and third-party registry interoperability are NOT_EXECUTED.
- Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.


## Scope and ownership

Owns package metadata and distribution.

## Planned capabilities

- Versioned manifests and dependency resolution
- Integrity verification and publisher identity
- Revocation and compatibility metadata

## Security and correctness requirements

Validate package digests, publisher identity and version compatibility; defend against dependency confusion and archive traversal.

## Qualification criteria

Reject tampered packages, revoked publishers and incompatible manifests. Record exact revisions, commands, platform and actual outcomes. Unexecuted checks remain NOT_EXECUTED.

## First implementation milestone

Publish and resolve a fixture package; reject tampered content.

## Ecosystem

- [Desktop IDE](https://github.com/atto-studio/atto-studio.rs): first-class source, agent chat and terminal tabs.
- [Harness](https://github.com/atto-studio/atto-harness.rs) and [agent runtime](https://github.com/atto-studio/atto-agent.rs): reusable headless execution.
- [Protocol](https://github.com/atto-studio/atto-studio-protocol.rs): versioned internal contracts.
- [Atto language and tooling](https://github.com/atto-lang): canonical syntax, compiler, indexing and developer services.

## Engineering principles

Local-first, model-independent, explicit permissions, bounded resources, recoverable state and reproducible evidence. Keep desktop components in one Rust workspace. Target macOS, Linux and Windows where applicable; platform support must be demonstrated by tests.

## Development roadmap

1. Establish repository documentation (this pass).
2. Define interfaces, architecture, fixtures and minimal buildable scaffolding.
3. Implement and qualify the first milestone with executable positive and negative tests.

## Contributing

Use focused pull requests with tests and documented limitations. Do not claim support without execution evidence. Licensing and contribution policies will be established separately. Public visibility is not a license grant. Report suspected vulnerabilities privately to maintainers; a dedicated disclosure channel is pending. Never commit credentials or private source.
