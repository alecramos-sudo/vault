// The bridge to the vault engine, as in the Mac app: every action is a
// `vault --json --passphrase-stdin <cmd>` command run IN-PROCESS through the linked
// VaultCommands, so secrets (the account passphrase, item values) are handed over as
// values, never through a pipe, argv or the environment. The JSON envelope is the
// app/engine contract. Relay credentials cross as a per-command environment overlay
// because they gate reachability and metadata (§8.3), not confidentiality.

import Foundation
import VaultCommands

struct CLIError: LocalizedError {
	let message: String
	var errorDescription: String? { message }
}

// The success/failure envelope shared by every --json response.
private struct Envelope: Decodable {
	let ok: Bool
	let error: String?
}

final class VaultCLI {
	var vaultName: String?
	// Overlaid on every command. Empty in the app (the engine then uses the app
	// container); tests point VAULT_HOME at a temp directory per simulated device.
	private let environment: [String: String]

	init(vaultName: String? = nil, environment: [String: String] = [:]) {
		self.vaultName = vaultName
		self.environment = environment
	}

	// Run a command and return its single JSON line (throws on ok:false or no JSON).
	// Secrets are consumed one per prompt, in the order the command asks (account
	// passphrase first, then --field-stdin lines, then an item password).
	private func raw(_ args: [String], secrets: [String], extraEnv: [String: String]) async throws -> Data {
		var full = ["--json", "--passphrase-stdin"]
		if let v = vaultName { full += ["--vault", v] }
		let env = environment.merging(extraEnv) { $1 }
		let result = await VaultCommands.execute(full + args, secrets: secrets, environment: env)
		guard let firstLine = result.stdout.split(separator: "\n", omittingEmptySubsequences: true).first else {
			let msg = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
			throw CLIError(message: msg.isEmpty ? "vault produced no output" : msg)
		}
		let lineData = Data(firstLine.utf8)
		let envelope: Envelope
		do { envelope = try JSONDecoder().decode(Envelope.self, from: lineData) } catch {
			throw CLIError(message: "could not parse vault output")
		}
		guard envelope.ok else { throw CLIError(message: envelope.error ?? "unknown error") }
		return lineData
	}

	func run<T: Decodable>(
		_ args: [String], secrets: [String] = [], extraEnv: [String: String] = [:], as type: T.Type
	) async throws -> T {
		let data = try await raw(args, secrets: secrets, extraEnv: extraEnv)
		return try JSONDecoder().decode(T.self, from: data)
	}

	// A command whose success is all we need (add, edit, rm).
	func run(_ args: [String], secrets: [String] = [], extraEnv: [String: String] = [:]) async throws {
		_ = try await raw(args, secrets: secrets, extraEnv: extraEnv)
	}
}
