// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import WebPKI

/// The root certificates Mozilla trusts for TLS servers, as trust anchors.
/// The crate's `webpki_roots`.
///
/// The list is the `webpki-roots` crate's, which is generated from Mozilla's
/// root list in the CCADB, including the name constraints Mozilla applies to
/// some roots. It is fixed when this package is built, so an application
/// that can't be updated quickly may want its platform's root store instead.
public enum WebPKIRoots {
    /// Every root, ready to pass to `EndEntityCertificate.verify` as its
    /// trust anchors.
    public static let tlsServerRoots: [TrustAnchor] = encoded.map { entry in
        TrustAnchor(
            subject: hexDecode(entry.subject),
            subjectPublicKeyInfo: hexDecode(entry.spki),
            nameConstraints: entry.nameConstraints.map(hexDecode)
        )
    }

    private static func hexDecode(_ text: StaticString) -> [UInt8] {
        text.withUTF8Buffer { hex in
            precondition(hex.count % 2 == 0, "odd hex length")
            var bytes: [UInt8] = []
            bytes.reserveCapacity(hex.count / 2)
            var i = 0
            while i < hex.count {
                bytes.append(nibble(hex[i]) << 4 | nibble(hex[i + 1]))
                i += 2
            }
            return bytes
        }
    }

    private static func nibble(_ c: UInt8) -> UInt8 {
        switch c {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): c - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): c - UInt8(ascii: "a") + 10
        default: preconditionFailure("not a lowercase hex digit")
        }
    }
}
