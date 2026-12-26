# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package uses [Semantic Versioning](https://semver.org/).

## [0.1.0]  2026-12-26

### Added

- First release: Mozilla's TLS server roots as swift-webpki trust anchors, from webpki-roots 1.0.12 (112 roots; one, TUBITAK, with Mozilla's `.tr` name constraint). RFC-0060, Phase 67.
- `WebPKIRoots.tlsServerRoots` and `WebPKIRoots.sourceVersion`.
- `scripts/generate-roots.py` translates the crate's `src/lib.rs`; `scripts/generate-fixtures.py` makes the name-constraint test certificates.
- 5 tests: the crate's two (`name_constraints`, `tubitak_name_constraint_works`), and checks that every anchor matches its Mozilla certificate and SHA-256 fingerprint.
