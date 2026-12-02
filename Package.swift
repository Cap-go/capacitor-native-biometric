// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CapgoCapacitorNativeBiometric",
    platforms: [.iOS(.v16)],
    products: [
        .library(
            name: "CapgoCapacitorNativeBiometric",
            targets: ["NativeBiometricPlugin"])
    ],
    dependencies: [
        .package(url: "https://github.com/ionic-team/capacitor.git", from: "9.0.0")
    ],
    targets: [
        .target(
            name: "NativeBiometricPlugin",
            dependencies: [
                .product(name: "Capacitor", package: "capacitor")
            ],
            path: "ios/Sources/NativeBiometricPlugin"),
        .testTarget(
            name: "NativeBiometricPluginTests",
            dependencies: ["NativeBiometricPlugin"],
            path: "ios/Tests/CapgoNativeBiometricPluginTests")
    ]
)
