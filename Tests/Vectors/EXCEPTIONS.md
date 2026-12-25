# Test-parity exceptions

Per [RFC-0002](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0002-test-parity-policy.md), this file records how the tests differ from upstream.

## Source: `webpki-roots` 1.0.12

### `tests/verify.rs` (2)

Both ported, in `WebPKIRootsTests.swift`:
- **`name_constraints`** makes a test CA with each constrained root's name constraints, and end entities inside and outside them, with `rcgen` at run time. The port loads the same certificates from `Fixtures/name_constraints/`, made by `scripts/generate-fixtures.py`. The test also checks that the CA's constraints are byte-for-byte the root's.
- **`tubitak_name_constraint_works`**: as upstream, with the crate's three certificates.

### `tests/codegen.rs` (1)

**`new_generated_code_is_fresh`** is not ported. It downloads Mozilla's list from the CCADB, regenerates `src/lib.rs` and fails if it changed: a freshness check for the crate's maintainers, and it needs the network. This package takes the crate's checked-in `src/lib.rs` as its source instead. In its place:
- **`anchorsMatchCertificates`** decodes each root's certificate (the PEM the crate keeps beside each anchor), checks its SHA-256 fingerprint against the CCADB's, and checks that a trust anchor made from it has the same subject and public key as the generated data.
- **`rootCount`** checks the number of roots and the source version.

## Added tests

- **`sha256KnownAnswer`** checks the small SHA-256 the fingerprint test uses (FIPS 180-4 examples).
