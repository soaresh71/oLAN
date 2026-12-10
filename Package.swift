// swift-tools-version:5.7
import PackageDescription

let package = Package(
    name: "oLAN",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(
            name: "oLAN",
            path: "Sources/oLAN",
            linkerSettings: [
                .linkedFramework("CoreWLAN"),
                .linkedFramework("CoreLocation"),
                .linkedFramework("UserNotifications")
            ]
        )
    ]
)
