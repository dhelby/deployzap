// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DeployZap",
    platforms: [
        .macOS("26.0")
    ],
    products: [
        .library(name: "DeployZapCore", targets: ["DeployZapCore"]),
        .executable(name: "DeployZap", targets: ["DeployZapApp"])
    ],
    targets: [
        .target(
            name: "DeployZapCore",
            path: "Sources/DeployZapCore"
        ),
        .executableTarget(
            name: "DeployZapApp",
            dependencies: ["DeployZapCore"],
            path: "Sources/DeployZapApp"
        ),
        .testTarget(
            name: "DeployZapCoreTests",
            dependencies: ["DeployZapCore"],
            path: "Tests/DeployZapCoreTests"
        )
    ]
)
