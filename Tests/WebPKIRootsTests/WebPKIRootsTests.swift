// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

// Ports of webpki-roots 1.0.12 tests/verify.rs, plus checks of the generated
// data in place of tests/codegen.rs, which regenerates the list from the
// CCADB over the network.

import Testing
import WebPKI
import WebPKICrypto
import WebPKIRoots

private func base64Decode(_ text: String) -> [UInt8] {
    var table = [UInt8](repeating: 0xFF, count: 256)
    for (i, c) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8.enumerated() {
        table[Int(c)] = UInt8(i)
    }
    var out: [UInt8] = []
    var buffer: UInt32 = 0
    var bits = 0
    for c in text.utf8 where c != UInt8(ascii: "=") {
        buffer = buffer << 6 | UInt32(table[Int(c)])
        bits += 6
        if bits >= 8 {
            bits -= 8
            out.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
        }
    }
    return out
}

/// FIPS 180-4 SHA-256, for checking the fingerprints. Test use only.
private func sha256(_ message: [UInt8]) -> [UInt8] {
    let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]
    var h: [UInt32] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    var data = message + [0x80]
    while data.count % 64 != 56 { data.append(0) }
    let bitLength = UInt64(message.count) * 8
    for shift in stride(from: 56, through: 0, by: -8) { data.append(UInt8(truncatingIfNeeded: bitLength >> UInt64(shift))) }
    func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { x >> n | x << (32 - n) }
    var w = [UInt32](repeating: 0, count: 64)
    for chunk in stride(from: 0, to: data.count, by: 64) {
        for i in 0..<16 {
            w[i] = (0..<4).reduce(UInt32(0)) { $0 << 8 | UInt32(data[chunk + i * 4 + $1]) }
        }
        for i in 16..<64 {
            let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
        }
        var (a, b, c, d, e, f, g, hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7])
        for i in 0..<64 {
            let t1 = hh &+ (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) &+ ((e & f) ^ (~e & g)) &+ k[i] &+ w[i]
            let t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) &+ ((a & b) ^ (a & c) ^ (b & c))
            (hh, g, f, e, d, c, b, a) = (g, f, e, d &+ t1, c, b, a, t1 &+ t2)
        }
        for (i, v) in [a, b, c, d, e, f, g, hh].enumerated() { h[i] = h[i] &+ v }
    }
    return h.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32(24 - $0 * 8)) } }
}

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
}

private let allAlgorithms: [any SignatureVerificationAlgorithm] = [
    WebPKICrypto.ecdsaP256SHA256,
    WebPKICrypto.ecdsaP256SHA384,
    WebPKICrypto.ecdsaP384SHA256,
    WebPKICrypto.ecdsaP384SHA384,
    WebPKICrypto.rsaPKCS1_2048_8192SHA256,
    WebPKICrypto.rsaPKCS1_2048_8192SHA384,
    WebPKICrypto.rsaPKCS1_2048_8192SHA512,
    WebPKICrypto.rsaPKCS1_3072_8192SHA384,
    WebPKICrypto.rsaPSS_2048_8192SHA256LegacyKey,
    WebPKICrypto.rsaPSS_2048_8192SHA384LegacyKey,
    WebPKICrypto.rsaPSS_2048_8192SHA512LegacyKey,
]

@Suite("Mozilla roots")
struct WebPKIRootsTests {
    @Test func rootCount() {
        #expect(WebPKIRoots.sourceVersion == "1.0.12")
        #expect(WebPKIRoots.tlsServerRoots.count == 112)
        #expect(rootCertificates.count == WebPKIRoots.tlsServerRoots.count)
    }

    @Test func sha256KnownAnswer() {
        #expect(hex(sha256(Array("abc".utf8))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        #expect(hex(sha256([])) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    }

    /// Each anchor is the subject and public key of the Mozilla certificate it
    /// came from, and each certificate has the fingerprint the CCADB gives.
    @Test func anchorsMatchCertificates() throws {
        for (root, anchor) in zip(rootCertificates, WebPKIRoots.tlsServerRoots) {
            let der = base64Decode(root.pem)
            #expect(hex(sha256(der)) == root.sha256, "\(root.label)")
            let fromCertificate = try TrustAnchor(trustedCertificate: der)
            #expect(fromCertificate.subject == anchor.subject, "\(root.label)")
            #expect(fromCertificate.subjectPublicKeyInfo == anchor.subjectPublicKeyInfo, "\(root.label)")
        }
    }

    @Test func nameConstraints() throws {
        let time = UnixTime(secondsSinceUnixEpoch: 0x4000_0000)  // matches rcgen's default validity
        var checked = 0
        for (index, root) in WebPKIRoots.tlsServerRoots.enumerated() where root.nameConstraints != nil {
            let stem = "name_constraints/root\(index)"
            let anchors = [try TrustAnchor(trustedCertificate: fixture("\(stem).ca.der"))]
            let ca = try Certificate(der: fixture("\(stem).ca.der"))
            #expect(Array(try #require(root.nameConstraints)) == nameConstraintsValue(ca), "root \(index)")

            let permitted = try EndEntityCertificate(der: fixture("\(stem).permitted0.der"))
            _ = try permitted.verify(
                supportedAlgorithms: allAlgorithms, trustAnchors: anchors, intermediates: [],
                time: time, usage: KeyUsage.serverAuth)

            let forbidden = try EndEntityCertificate(der: fixture("\(stem).forbidden0.der"))
            #expect(throws: WebPKIError.nameConstraintViolation) {
                try forbidden.verify(
                    supportedAlgorithms: allAlgorithms, trustAnchors: anchors, intermediates: [],
                    time: time, usage: KeyUsage.serverAuth)
            }
            checked += 1
        }
        #expect(checked == 1)
    }

    @Test func tubitakNameConstraintWorks() throws {
        let root = fixture("tubitak/root.der")
        let inter = fixture("tubitak/inter.der")
        let subj = fixture("tubitak/subj.der")
        let roots = [try TrustAnchor(trustedCertificate: root)]
        let cert = try EndEntityCertificate(der: subj)
        _ = try cert.verify(
            supportedAlgorithms: allAlgorithms, trustAnchors: roots, intermediates: [inter, root],
            time: UnixTime(secondsSinceUnixEpoch: 1_493_668_479), usage: KeyUsage.serverAuth)
        try cert.verifyIsValid(for: try ServerName("testssl.kamusm.gov.tr"))
    }
}

/// The test CA's name constraints, as a trust anchor made from it holds them.
private func nameConstraintsValue(_ ca: Certificate) -> [UInt8]? {
    (try? TrustAnchor(trustedCertificate: ca.der))?.nameConstraints
}
