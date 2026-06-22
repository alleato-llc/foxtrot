# Versions

foxtrot is versioned **per component**, not as one monolith: a change to one port
does not move the others. Each component carries its own
[semantic version](https://semver.org/) and its own changelog; this table is the
index. A change is recorded in the changelog of whatever it touches, per the routing
rule in [CLAUDE.md](CLAUDE.md).

The **Core** row covers the cross-cutting pieces: the project-wide docs (`README.md`,
`CLAUDE.md`, this file) and cross-port decisions recorded once and pointed to from each
port (for example the variant set and the CLI output framing, which every port must
agree on).

| Component | Version | Changelog | Covers |
| --- | --- | --- | --- |
| Core | 0.1.0 | [CHANGELOG.md](CHANGELOG.md) | `README.md`, `CLAUDE.md`, cross-port decisions |
| Rust port | 0.1.0 | [rust/CHANGELOG.md](rust/CHANGELOG.md) | `rust/` (the reference implementation) |
| Go port | 0.1.0 | [go/CHANGELOG.md](go/CHANGELOG.md) | `go/` |
| TypeScript port | 0.1.0 | [ts/CHANGELOG.md](ts/CHANGELOG.md) | `ts/` |
| C port | 0.1.0 | [c/CHANGELOG.md](c/CHANGELOG.md) | `c/` |
| Python port | 0.1.0 | [python/CHANGELOG.md](python/CHANGELOG.md) | `python/` |
| Zig port | 0.1.0 | [zig/CHANGELOG.md](zig/CHANGELOG.md) | `zig/` |
| Java port | 0.1.0 | [java/CHANGELOG.md](java/CHANGELOG.md) | `java/` |
| C++ port | 0.1.0 | [cpp/CHANGELOG.md](cpp/CHANGELOG.md) | `cpp/` |
| Haskell port | 0.1.0 | [haskell/CHANGELOG.md](haskell/CHANGELOG.md) | `haskell/` |
| Web landing page | 0.1.0 | [web/CHANGELOG.md](web/CHANGELOG.md) | `web/` (the Astro site and its `rust/wasm` demo build) |

All components are at `0.1.0` and unreleased (no dated release has been cut yet);
their current work sits in each changelog's `Unreleased` section. When the first
release is cut, the `Unreleased` entries get a dated `0.1.0` heading and this table
tracks each component from there.

## Versioning rules

- **MAJOR** - a breaking change to a port's public SDK/CLI surface that a consumer
  must adapt to, or a change to the AEAD output framing that breaks
  cross-compatibility.
- **MINOR** - backward-compatible additions (a new SDK capability, a new CLI flag, a
  new optional feature).
- **PATCH** - fixes and doc-only changes that do not alter behavior or output.

A port's version moves independently, but the **variant set and the AEAD output
framing** are the shared contract: the four variants (`chacha8`, `chacha12`,
`chacha20`, `xchacha20`) must agree byte-for-byte, and the `foxtrot` CLI writes
ciphertext followed by the 16-byte tag, so a file written by any port's CLI must
decrypt with every other port's CLI. That cross-compatibility is the one thing no port
may break on its own. ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305/HChaCha20
(`draft-irtf-cfrg-xchacha-03`) are pinned to published vectors; the reduced-round
ChaCha8/12 variants have no official vectors, so the Rust reference defines their
canonical bytes and every port asserts the same bytes (see each port's tests).
