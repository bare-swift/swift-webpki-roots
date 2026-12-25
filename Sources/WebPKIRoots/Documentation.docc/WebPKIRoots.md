# ``WebPKIRoots``

Mozilla's TLS server root certificates, as swift-webpki trust anchors.

## Overview

The roots are the `webpki-roots` crate's, generated from Mozilla's root list in the
Common CA Database, with the name constraints Mozilla applies to some of them. Pass
them to swift-webpki as the trust anchors:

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
```

The list is fixed when your program is built. A program that can't be updated quickly
when Mozilla removes a root may want its platform's root store instead.

## Topics

### Roots

- ``WebPKIRoots/tlsServerRoots``
- ``WebPKIRoots/sourceVersion``
