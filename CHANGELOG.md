# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0]

### Added

- Initial release. From-scratch ChaCha20-Poly1305 AEAD (RFC 8439), with the
  ChaCha20 stream cipher and Poly1305 one-time MAC, in Rust, Go, and TypeScript.
  Each port is verified against the RFC 8439 test vectors. Extracted from the
  dorado project, where these modules originated.
