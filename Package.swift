// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AppAttest",
    products: [.library(name: "AppAttest", targets: ["AppAttest"])],
    targets: [
        .target(name: "AppAttest"),
        .testTarget(name: "AppAttestTests", dependencies: ["AppAttest"], path: "tests/AppAttestTests"),
    ]
)
