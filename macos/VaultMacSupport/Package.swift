// swift-tools-version:6.3
//
// The Mac app's update and feedback plumbing, kept out of the app target so the
// optional feedback dependency is decided in one place.
//
// FeedbackKit is a private package, and this repository is public. Only the release
// build adds it: release.sh exports a checkout and sets VAULT_FEEDBACK_KIT_PATH to it.
// Every other build (CI, Xcode, build.sh) resolves without it, and the feedback menu
// items stay hidden.

import PackageDescription

let feedbackKitPath = Context.environment["VAULT_FEEDBACK_KIT_PATH"].flatMap { $0.isEmpty ? nil : $0 }

var dependencies: [Package.Dependency] = [
	// Keep in step with SPARKLE_VERSION in ../sparkle-tools.sh, which signs the feed.
	.package(url: "https://github.com/sparkle-project/Sparkle", exact: "2.10.1"),
]
var targetDependencies: [Target.Dependency] = [
	.product(name: "Sparkle", package: "Sparkle"),
]
if let feedbackKitPath {
	dependencies.append(.package(path: feedbackKitPath))
	targetDependencies.append(.product(name: "FeedbackKit", package: "feedback-kit"))
}

let package = Package(
	name: "VaultMacSupport",
	platforms: [.macOS(.v26)],
	products: [
		.library(name: "VaultMacSupport", targets: ["VaultMacSupport"]),
	],
	dependencies: dependencies,
	targets: [
		.target(name: "VaultMacSupport", dependencies: targetDependencies),
	]
)
