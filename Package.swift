// swift-tools-version: 6.4
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import PackageDescription

let package = Package(
    name: "swift-webpki-roots",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "WebPKIRoots", targets: ["WebPKIRoots"]),
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin.git", from: "1.4.0"),
        .package(url: "https://github.com/bare-swift/swift-webpki.git", from: "0.1.0"),
    ],
    targets: [
        .target(
            name: "WebPKIRoots",
            dependencies: [.product(name: "WebPKI", package: "swift-webpki")]
        ),
        .testTarget(
            name: "WebPKIRootsTests",
            dependencies: [
                "WebPKIRoots",
                .product(name: "WebPKI", package: "swift-webpki"),
                .product(name: "WebPKICrypto", package: "swift-webpki"),
            ],
            exclude: ["Fixtures"]
        ),
    ]
)
