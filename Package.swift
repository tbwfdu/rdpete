// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "RDPete",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "RDPete", targets: ["RDPete"]),
        .executable(name: "rdpete-probe", targets: ["RDPProbe"]),
    ],
    targets: [
        .target(name: "CPrivate", path: "Sources/CPrivate"),
        .target(name: "RDPCore", path: "Sources/RDPCore"),
        .target(
            name: "RDPServer",
            dependencies: ["RDPCore", "CPrivate"],
            path: "Sources/RDPServer"
        ),
        .executableTarget(
            name: "RDPete",
            dependencies: ["RDPServer", "RDPCore"],
            path: "Sources/RDPete"
        ),
        .executableTarget(
            name: "RDPProbe",
            dependencies: ["RDPServer", "RDPCore"],
            path: "Sources/RDPProbe"
        ),
        .testTarget(
            name: "RDPServerTests",
            dependencies: ["RDPServer"],
            path: "Tests/RDPServerTests"
        ),
        .testTarget(
            name: "RDPCoreTests",
            dependencies: ["RDPCore"],
            path: "Tests/RDPCoreTests"
        ),
    ],
    swiftLanguageModes: [.v5]
)
