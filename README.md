# swift-webpki-roots

Mozilla's TLS server root certificates for Swift, as [swift-webpki](https://github.com/bare-swift/swift-webpki) trust anchors. It's translated from the Rust [`webpki-roots`](https://crates.io/crates/webpki-roots) crate (1.0.12), which is generated from Mozilla's root list in the Common CA Database (CCADB).

Part of the [bare-swift](https://github.com/bare-swift) ecosystem. The design is [RFC-0060](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0060-tls-client.md). It depends only on swift-webpki's `WebPKI` module and doesn't import Foundation.

## Install

```swift
.package(url: "https://github.com/bare-swift/swift-webpki-roots.git", from: "0.1.0")
```

```swift
.product(name: "WebPKIRoots", package: "swift-webpki-roots")
```

## Usage

```swift
import WebPKI
import WebPKICrypto
import WebPKIRoots

let leaf = try EndEntityCertificate(der: peerChain[0])
let path = try leaf.verify(
    supportedAlgorithms: WebPKICrypto.allVerificationAlgorithms,
    trustAnchors: WebPKIRoots.tlsServerRoots,
    intermediates: Array(peerChain.dropFirst()),
    time: UnixTime(secondsSinceUnixEpoch: now),
    usage: KeyUsage.serverAuth
)
try leaf.verifyIsValid(for: try ServerName("example.com"))
```

`WebPKIRoots.tlsServerRoots` has 112 roots. One, TUBITAK's, carries the name constraint Mozilla applies (`.tr` names only), and path building enforces it.

## Updating

The list is fixed when your program is built. When webpki-roots publishes a new list, run:

```sh
python3 scripts/generate-roots.py path/to/webpki-roots-X.Y.Z/src/lib.rs X.Y.Z
python3 scripts/generate-fixtures.py   # only if the name-constrained roots changed
```

A program that can't be updated quickly when Mozilla removes a root may want its platform's root store instead.

## Tests

5 tests: the crate's two (`name_constraints`, `tubitak_name_constraint_works`), and checks that every anchor matches its Mozilla certificate and the CCADB's SHA-256 fingerprint. See [`Tests/Vectors/EXCEPTIONS.md`](Tests/Vectors/EXCEPTIONS.md).

## License

The code is Apache 2.0 with LLVM exceptions (see [LICENSE](LICENSE)). The root data is under the Community Data License Agreement - Permissive 2.0, as webpki-roots provides it (see [LICENSE-CDLA-Permissive-2.0](LICENSE-CDLA-Permissive-2.0) and [NOTICE](NOTICE)).
