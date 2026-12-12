#if DEBUG
	import Foundation

	// Debug builds only: `-VaultDemoSeed <passphrase>` creates a throwaway "demo" vault
	// with made-up items on a phone that has no vaults, then leaves it locked, so a
	// Simulator run can start at the unlock screen. Every value here is fake; the TOTP
	// secret is the RFC 6238 example key.
	enum DemoSeed {
		static func runIfRequested() async {
			guard let pass = UserDefaults.standard.string(forKey: "VaultDemoSeed"), !pass.isEmpty else { return }
			let cli = VaultCLI(vaultName: "demo")
			guard let existing = try? await cli.run(["vaults"], as: VaultsResponse.self), existing.vaults.isEmpty else { return }
			do {
				_ = try await cli.run(["init"], secrets: [pass], as: InitResponse.self)
				for item in items {
					let lines = item.fields.map { "\($0.key)=\($0.value)" }
					var args = ["add", "--type", item.kind.rawValue, "--field-stdin", String(lines.count)]
					var secrets = [pass] + lines
					if let password = item.password {
						args.append("--password")
						secrets.append(password)
					}
					try await cli.run(args + ["--", item.title], secrets: secrets)
				}
			} catch {
				print("demo seed failed: \(error)")
			}
		}

		private struct Item {
			let title: String
			let kind: ItemKind
			let fields: [(key: String, value: String)]
			let password: String?
		}

		private static let items: [Item] = [
			Item(
				title: "Example Git host", kind: .login,
				fields: [("username", "demo-user"), ("url", "https://git.example.com"), ("totp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")],
				password: "fake-password-1"),
			Item(
				title: "Example mail", kind: .login, fields: [("username", "demo@example.com")], password: "fake-password-2"),
			Item(title: "Home Wi-Fi", kind: .note, fields: [("network", "Example-5G"), ("notes", "Fake network for the demo")], password: nil),
			Item(
				title: "Test card", kind: .card,
				fields: [("number", "4242 4242 4242 4242"), ("expiry", "12/30"), ("name", "Demo User")], password: nil),
			Item(title: "Demo identity", kind: .identity, fields: [("name", "Demo User"), ("city", "Exampletown")], password: nil),
		]
	}
#endif
