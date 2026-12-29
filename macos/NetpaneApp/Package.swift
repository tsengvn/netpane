// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NetpaneApp",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "NetpaneCore", targets: ["NetpaneCore"]),
        .executable(name: "Netpane", targets: ["Netpane"]),
    ],
    targets: [
        .systemLibrary(
            name: "CNetpaneFFI",
            path: "Sources/CNetpaneFFI"
        ),
        .target(
            name: "NetpaneCore",
            dependencies: ["CNetpaneFFI"],
            path: "Sources/NetpaneCore",
            linkerSettings: [
                .unsafeFlags(["-L../../target/release"]),
                .linkedLibrary("netpane_ffi"),
                .linkedLibrary("bsm"),
                .linkedFramework("Network"),
                .linkedFramework("NetworkExtension"),
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("CoreFoundation"),
            ]
        ),
        .executableTarget(
            name: "Netpane",
            dependencies: ["NetpaneCore", "CNetpaneFFI"],
            path: "Sources/Netpane",
            linkerSettings: [
                .unsafeFlags(["-L../../target/release"]),
                .linkedLibrary("netpane_ffi"),
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("Security"),
                .linkedFramework("ServiceManagement"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .testTarget(
            name: "NetpaneCoreTests",
            dependencies: ["NetpaneCore"],
            path: "Tests/NetpaneCoreTests"
        ),
    ]
)
