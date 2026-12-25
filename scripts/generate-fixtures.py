#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Copyright (c) 2026 The bare-swift Project Authors.
"""Makes the certificates webpki-roots' `name_constraints` test (tests/verify.rs)
builds at run time with rcgen.

For each root with Mozilla-applied name constraints (root N in the list), it
writes a test CA with the same permitted DNS subtrees, and for each subtree
base B an end entity for `validB` (permitted) and `validB.invalid`
(forbidden), as rcgen would: ECDSA P-256, validity 1975 to 4096, the name as
both subjectAltName and common name.

Run from the package root after scripts/generate-roots.py:
  python3 scripts/generate-fixtures.py
Needs the `cryptography` package.
"""

import datetime
import os
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

OUT = os.path.join("Tests", "WebPKIRootsTests", "Fixtures", "name_constraints")
NOT_BEFORE = datetime.datetime(1975, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(4096, 1, 1, tzinfo=datetime.timezone.utc)


def read_tlv(data, i):
    tag = data[i]
    length = data[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + length], i + length


def permitted_dns_bases(nc):
    """The DNS names in a [0] permittedSubtrees value, as in the crate's test."""
    tag, subtrees, _ = read_tlv(nc, 0)
    assert tag == 0xA0, "expected permitted subtrees only"
    bases = []
    i = 0
    while i < len(subtrees):
        _, subtree, i = read_tlv(subtrees, i)
        gtag, name, _ = read_tlv(subtree, 0)
        assert gtag == 0x82, "expected a dNSName base"
        bases.append(name.decode("ascii"))
    return bases


def build(subject, key, issuer_name, signing_key, extensions):
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
    )
    for ext, critical in extensions:
        b = b.add_extension(ext, critical=critical)
    return b.sign(signing_key, hashes.SHA256())


def write(name, cert):
    with open(os.path.join(OUT, name + ".der"), "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.DER))


def main():
    os.makedirs(OUT, exist_ok=True)
    src = open(os.path.join("Sources", "WebPKIRoots", "Roots.swift")).read()
    entries = re.findall(r'\("[0-9a-f]+",\n\s+"[0-9a-f]+",\n\s+(nil|"[0-9a-f]+")\)', src)
    for index, nc in enumerate(entries):
        if nc == "nil":
            continue
        bases = permitted_dns_bases(bytes.fromhex(nc.strip('"')))
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Name Constraint Test CA")])
        ca = build(ca_name, ca_key, ca_name, ca_key, [
            (x509.BasicConstraints(ca=True, path_length=None), True),
            (x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                           data_encipherment=False, key_agreement=False, key_cert_sign=True,
                           crl_sign=False, encipher_only=False, decipher_only=False), True),
            (x509.NameConstraints(permitted_subtrees=[x509.DNSName(b) for b in bases], excluded_subtrees=None), True),
        ])
        write(f"root{index}.ca", ca)
        for n, base in enumerate(bases):
            for kind, suffix in [("permitted", ""), ("forbidden", ".invalid")]:
                name = f"valid{base}{suffix}"
                key = ec.generate_private_key(ec.SECP256R1())
                ee = build(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), key, ca_name, ca_key, [
                    (x509.SubjectAlternativeName([x509.DNSName(name)]), False),
                ])
                write(f"root{index}.{kind}{n}", ee)
        print(f"root {index}: {bases}")


if __name__ == "__main__":
    main()
