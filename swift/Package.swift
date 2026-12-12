// swift-tools-version:6.3
//
// Swift local stack (vault.spec.md §15.2–§15.3): portable VaultCore + CLI +
// thin per-OS platform modules. The Cloudflare relay stays TypeScript.

import PackageDescription

// The iPhone app (../ios) links VaultCommands in-process like the Mac app, so the Darwin
// pieces build for iOS too.
let unixOnly = TargetDependencyCondition.when(platforms: [.macOS, .iOS, .linux])
let darwin = TargetDependencyCondition.when(platforms: [.macOS, .iOS])

// Apple SDKs ship sqlite3. pkg-config on a Mac with Homebrew's sqlite links that library
// instead, so a shipped app would load a dylib only the build Mac has, and the iOS link fails on
// that macOS-only library; only Linux asks pkg-config.
#if os(Linux)
	let sqlitePkgConfig: String? = "sqlite3"
#else
	let sqlitePkgConfig: String? = nil
#endif

let package = Package(
	name: "vault",
	platforms: [.macOS(.v26), .iOS(.v26)],
	products: [
		.library(name: "VaultCore", targets: ["VaultCore"]),
		.library(name: "VaultCommands", targets: ["VaultCommands"]),
		// The iPhone app shares one verified Face ID context across in-process commands.
		.library(name: "VaultPlatformDarwin", targets: ["VaultPlatformDarwin"]),
		.executable(name: "vault", targets: ["VaultCLI"]),
	],
	dependencies: [
		.package(url: "https://github.com/apple/swift-crypto.git", from: "5.2.0"),
		.package(url: "https://github.com/apple/swift-nio.git", from: "2.70.0"),
		.package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.27.0"),
		.package(url: "https://github.com/swift-server/async-http-client.git", from: "1.21.0"),
		.package(url: "https://github.com/apple/swift-certificates.git", from: "1.5.0"),
		.package(url: "https://github.com/apple/swift-asn1.git", from: "1.0.0"),
	],
	targets: [
		.systemLibrary(
			name: "CSQLite",
			path: "Sources/CSQLite",
			pkgConfig: sqlitePkgConfig,
			providers: [.apt(["libsqlite3-dev"]), .brew(["sqlite3"])]
		),
		// Windows has no system sqlite3: build the vendored amalgamation (3.53.4, sqlite.org
		// sqlite-amalgamation-3530400.zip, SHA3-256 628a44cf…7934e) into the binary instead.
		.target(
			name: "CSQLiteBundled",
			path: "Sources/CSQLiteBundled",
			cSettings: [
				.define("SQLITE_DQS", to: "0"),
				.define("SQLITE_OMIT_LOAD_EXTENSION"),
				.define("SQLITE_THREADSAFE", to: "1"),
			]
		),
		.target(
			name: "VaultCore",
			dependencies: [
				.target(name: "CSQLite", condition: unixOnly),
				.target(name: "CSQLiteBundled", condition: .when(platforms: [.windows])),
				.product(name: "Crypto", package: "swift-crypto"),
				.product(name: "CryptoExtras", package: "swift-crypto"),
			]
		),
		// Networking: direct-peer server, tailnet sync, credential-injecting proxy.
		// Kept out of VaultCore so the portable engine stays dependency-light. Empty on
		// Windows: swift-nio-extras (via AsyncHTTPClient) doesn't build there, so relay /
		// serve / proxy / sync --tailnet are macOS + Linux only (sources are `#if !os(Windows)`).
		.target(
			name: "VaultNet",
			dependencies: [
				"VaultCore",
				.product(name: "NIOCore", package: "swift-nio", condition: unixOnly),
				.product(name: "NIOPosix", package: "swift-nio", condition: unixOnly),
				.product(name: "NIOHTTP1", package: "swift-nio", condition: unixOnly),
				.product(name: "NIOTLS", package: "swift-nio", condition: unixOnly),
				.product(name: "NIOSSL", package: "swift-nio-ssl", condition: unixOnly),
				.product(name: "AsyncHTTPClient", package: "async-http-client", condition: unixOnly),
				.product(name: "X509", package: "swift-certificates", condition: unixOnly),
				.product(name: "SwiftASN1", package: "swift-asn1", condition: unixOnly),
			]
		),
		.target(
			name: "VaultPlatformDarwin",
			dependencies: ["VaultCore"]
		),
		.target(
			name: "VaultPlatformLinux",
			dependencies: ["VaultCore"]
		),
		.target(
			name: "VaultPlatformWindows",
			dependencies: ["VaultCore"]
		),
		// The command layer (`init add get … sync serve proxy run`), usable both by the
		// `vault` executable and IN-PROCESS by an embedding app such as Vault.app.
		.target(
			name: "VaultCommands",
			dependencies: [
				"VaultCore",
				"VaultNet",
				.target(name: "VaultPlatformDarwin", condition: darwin),
				.target(name: "VaultPlatformLinux", condition: .when(platforms: [.linux])),
				.target(name: "VaultPlatformWindows", condition: .when(platforms: [.windows])),
			]
		),
		.executableTarget(
			name: "VaultCLI",
			dependencies: ["VaultCommands"]
		),
		.testTarget(
			name: "VaultCoreTests",
			dependencies: [
				"VaultCore", "VaultNet", "VaultCommands",
				.target(name: "VaultPlatformDarwin", condition: darwin),
			]
		),
	]
)
