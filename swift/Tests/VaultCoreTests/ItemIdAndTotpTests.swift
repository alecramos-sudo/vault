import Foundation
import Testing

@testable import VaultCommands
@testable import VaultCore

@Suite struct ItemIdAndTotpTests {
	private func tempHome() -> String {
		FileManager.default.temporaryDirectory.appendingPathComponent("vault-id-totp-\(UUID().uuidString)").path
	}

	private func dbFile(_ home: String) -> String {
		URL(fileURLWithPath: home).appendingPathComponent("vaults").appendingPathComponent("personal.db").path
	}

	private func opCount(_ home: String) throws -> Int {
		let store = try Store(path: dbFile(home))
		defer { store.close() }
		return try store.allOps().count
	}

	private func runJSON(
		_ home: String, _ args: [String], _ secrets: [String] = ["pw"],
		nowMillis: @escaping @Sendable () -> Int64 = { HLCCodec.nowMillis() }
	) async -> (Int32, JSONValue?) {
		let r = await VaultCommands.execute(
			["--json", "--passphrase-stdin"] + args, secrets: secrets, environment: ["VAULT_HOME": home],
			nowMillis: nowMillis)
		let firstLine = r.stdout.split(separator: "\n", maxSplits: 1).first.map(String.init) ?? ""
		return (r.exitCode, try? JSONValue.parse(firstLine))
	}

	// RFC 6238 SHA-1 test secret ("12345678901234567890" in base32).
	private let rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	// Distinct base32 secret for duplicate-title disambiguation.
	private let secondSecret = "JBSWY3DPEHPK3PXP"

	@Test func idSelectsExactItemForGetEditRmAndTotp() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }
		let fixedMs: Int64 = 1_700_000_029_500

		let (cInit, _) = await runJSON(h, ["init"], ["pw"])
		#expect(cInit == 0)

		// Add two items with the same title so --id must disambiguate them.
		let (cAdd1, add1) = await runJSON(
			h, ["add", "--field", "username=first", "--field", "password=pw1", "--field", "totp=\(rfcSecret)", "--", "github"], ["pw"])
		let (cAdd2, add2) = await runJSON(
			h, ["add", "--field", "username=second", "--field", "password=pw2", "--field", "totp=\(secondSecret)", "--field", "alt=\(rfcSecret)", "--", "github"], ["pw"])
		#expect(cAdd1 == 0 && cAdd2 == 0)
		let id1 = try #require(add1?["itemId"]?.string)
		let id2 = try #require(add2?["itemId"]?.string)
		#expect(id1 != id2)

		// list --json reports both stable itemIds.
		let (cList, listJson) = await runJSON(h, ["list"])
		#expect(cList == 0)
		let listedIds = Set(listJson?["items"]?.array?.compactMap { $0["itemId"]?.string } ?? [])
		#expect(listedIds == Set([id1, id2]))

		// get --id targets each item specifically, including --field.
		let (cGet1, get1) = await runJSON(h, ["get", "--id", id1], nowMillis: { fixedMs })
		let (cGet2, get2) = await runJSON(h, ["get", "--id", id2], nowMillis: { fixedMs })
		#expect(cGet1 == 0 && get1?["itemId"]?.string == id1 && get1?["fields"]?["username"]?.string == "first")
		#expect(cGet2 == 0 && get2?["itemId"]?.string == id2 && get2?["fields"]?["username"]?.string == "second")
		#expect(get2?["passwords"]?.array?.first?.string == "pw2")

		let (cField2, field2) = await runJSON(h, ["get", "--id", id2, "--field", "username"])
		#expect(cField2 == 0 && field2?["value"]?.string == "second" && field2?["field"]?.string == "username")

		// totp --id selects the exact item's secret (and supports --name).
		let expected1 = try TOTP.generate(rfcSecret, atMs: fixedMs)
		let expected2 = try TOTP.generate(secondSecret, atMs: fixedMs)
		#expect(expected1.code != expected2.code)

		let (cTotp1, totp1) = await runJSON(h, ["totp", "--id", id1], nowMillis: { fixedMs })
		let (cTotp2, totp2) = await runJSON(h, ["totp", "--id", id2], nowMillis: { fixedMs })
		let (cTotp2Alt, totp2Alt) = await runJSON(h, ["totp", "--id", id2, "--name", "alt"], nowMillis: { fixedMs })
		#expect(cTotp1 == 0 && totp1?["code"]?.string == expected1.code)
		#expect(cTotp2 == 0 && totp2?["code"]?.string == expected2.code)
		#expect(cTotp2Alt == 0 && totp2Alt?["code"]?.string == expected1.code)

		// edit --id updates only the targeted item, leaving the sibling with the same title intact.
		let (cEdit2, edit2) = await runJSON(
			h, ["edit", "--id", id2, "--type", "card", "--field", "username=second-edited", "--field-stdin", "1"],
			["pw", "password=pw2-new"])
		#expect(cEdit2 == 0 && edit2?["ok"] == .bool(true) && edit2?["title"]?.string == "github" && edit2?["itemType"]?.string == "card")

		let (_, check1) = await runJSON(h, ["get", "--id", id1])
		let (_, check2) = await runJSON(h, ["get", "--id", id2])
		#expect(check1?["fields"]?["username"]?.string == "first" && check1?["passwords"]?.array == [.string("pw1")] && check1?["itemType"]?.string == "login")
		#expect(check2?["fields"]?["username"]?.string == "second-edited" && check2?["passwords"]?.array == [.string("pw2-new")] && check2?["itemType"]?.string == "card")

		// rm --id tombstones only the targeted item, leaving the sibling alive.
		let (cRm2, rm2) = await runJSON(h, ["rm", "--id", id2])
		#expect(cRm2 == 0 && rm2?["ok"] == .bool(true) && rm2?["title"]?.string == "github")

		let (_, listAfter) = await runJSON(h, ["list"])
		let remainingIds = listAfter?["items"]?.array?.compactMap { $0["itemId"]?.string } ?? []
		#expect(remainingIds == [id1])
	}

	@Test func titleLookupContinuesToWorkUnchanged() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }
		let fixedMs: Int64 = 1_700_000_029_500

		#expect(await runJSON(h, ["init"]).0 == 0)
		let (cAdd, add) = await runJSON(
			h, ["add", "--field", "username=octo", "--field", "password=s3cr3t", "--field", "totp=\(rfcSecret)", "--", "github"])
		#expect(cAdd == 0)
		let itemId = try #require(add?["itemId"]?.string)

		// get <title>
		let (cGet, getJson) = await runJSON(h, ["get", "github"], nowMillis: { fixedMs })
		#expect(cGet == 0)
		#expect(getJson?.members?.map(\.key) == ["ok", "title", "itemId", "itemType", "fields", "passwords", "otp"])
		#expect(getJson?["title"]?.string == "github")
		#expect(getJson?["itemId"]?.string == itemId)
		#expect(getJson?["itemType"]?.string == "login")
		#expect(getJson?["fields"]?["username"]?.string == "octo")
		#expect(getJson?["passwords"]?.array == [.string("s3cr3t")])

		// get <title> --field
		let (cField, fieldJson) = await runJSON(h, ["get", "github", "--field", "username"])
		#expect(cField == 0)
		#expect(fieldJson?.members?.map(\.key) == ["ok", "title", "field", "value"])
		#expect(fieldJson?["title"]?.string == "github" && fieldJson?["field"]?.string == "username" && fieldJson?["value"]?.string == "octo")

		// totp <title>
		let (cTotp, totpJson) = await runJSON(h, ["totp", "github"], nowMillis: { fixedMs })
		#expect(cTotp == 0)
		#expect(totpJson?.members?.map(\.key) == ["ok", "title", "code", "expiresIn", "expiresAt", "period", "digits", "algorithm"])
		#expect(totpJson?["title"]?.string == "github")

		// edit <title>
		let (cEdit, editJson) = await runJSON(h, ["edit", "github", "--field", "username=octocat"])
		#expect(cEdit == 0)
		#expect(editJson?.members?.map(\.key) == ["ok", "title"])
		#expect(editJson?["title"]?.string == "github")

		// rm <title>
		let (cRm, rmJson) = await runJSON(h, ["rm", "github"])
		#expect(cRm == 0)
		#expect(rmJson?.members?.map(\.key) == ["ok", "title"])
		#expect(rmJson?["title"]?.string == "github")

		// Missing title still reports the original message.
		let (cMissing, missingJson) = await runJSON(h, ["get", "github"])
		#expect(cMissing == 1 && missingJson?["error"]?.string == "no item titled \"github\"")
	}

	@Test func idAndTitleAreMutuallyExclusiveAndRequireOne() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }

		let commands: [(String, [String])] = [
			("get", []),
			("edit", ["--field", "a=b"]),
			("rm", []),
			("totp", []),
		]

		for (cmd, extra) in commands {
			// Neither title nor --id.
			let (cNone, jNone) = await runJSON(h, [cmd] + extra, [])
			#expect(cNone == 1, "\(cmd) with neither")
			#expect(jNone?["ok"] == .bool(false))
			#expect(jNone?["error"]?.string?.contains("usage:") == true, "\(cmd) neither error: \(jNone?.stringify() ?? "")")

			// Both title and --id (title first).
			let (cBoth1, jBoth1) = await runJSON(h, [cmd, "github", "--id", "abc123"] + extra, [])
			#expect(cBoth1 == 1, "\(cmd) with title then --id")
			#expect(jBoth1?["ok"] == .bool(false))
			#expect(jBoth1?["error"]?.string?.contains("cannot specify both") == true, "\(cmd) both error: \(jBoth1?.stringify() ?? "")")

			// Both --id and title (--id first).
			let (cBoth2, jBoth2) = await runJSON(h, [cmd, "--id", "abc123", "github"] + extra, [])
			#expect(cBoth2 == 1, "\(cmd) with --id then title")
			#expect(jBoth2?["ok"] == .bool(false))
			#expect(jBoth2?["error"]?.string?.contains("cannot specify both") == true)

			// Empty --id value.
			let (cEmpty, jEmpty) = await runJSON(h, [cmd, "--id", ""] + extra, [])
			#expect(cEmpty == 1, "\(cmd) with empty --id")
			#expect(jEmpty?["ok"] == .bool(false))
			#expect(jEmpty?["error"]?.string?.contains("--id") == true)

			// Missing value after --id.
			let (cDangling, jDangling) = await runJSON(h, [cmd] + extra + ["--id"], [])
			#expect(cDangling == 1, "\(cmd) with dangling --id")
			#expect(jDangling?["ok"] == .bool(false))
			#expect(jDangling?["error"]?.string?.contains("requires a value") == true)
		}
	}

	@Test func unknownAndDeletedIdsErrorWithoutModifyingVault() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }

		#expect(await runJSON(h, ["init"]).0 == 0)
		let (cAdd, add) = await runJSON(
			h, ["add", "--field", "username=alice", "--field", "totp=\(rfcSecret)", "--", "alive"])
		let (cAddDel, addDel) = await runJSON(
			h, ["add", "--field", "username=bob", "--field", "totp=\(rfcSecret)", "--", "doomed"])
		#expect(cAdd == 0 && cAddDel == 0)
		let aliveId = try #require(add?["itemId"]?.string)
		let deletedId = try #require(addDel?["itemId"]?.string)

		#expect(await runJSON(h, ["rm", "--id", deletedId]).0 == 0)

		let opsBefore = try opCount(h)
		let bogusId = "0000000000000000000000000000dead"

		for targetId in [bogusId, deletedId] {
			let expectedError = "no item with id \"\(targetId)\""

			let (cGet, jGet) = await runJSON(h, ["get", "--id", targetId])
			#expect(cGet == 1 && jGet?["ok"] == .bool(false) && jGet?["error"]?.string == expectedError)

			let (cEdit, jEdit) = await runJSON(h, ["edit", "--id", targetId, "--field", "username=tampered"])
			#expect(cEdit == 1 && jEdit?["ok"] == .bool(false) && jEdit?["error"]?.string == expectedError)

			let (cRm, jRm) = await runJSON(h, ["rm", "--id", targetId])
			#expect(cRm == 1 && jRm?["ok"] == .bool(false) && jRm?["error"]?.string == expectedError)

			let (cTotp, jTotp) = await runJSON(h, ["totp", "--id", targetId])
			#expect(cTotp == 1 && jTotp?["ok"] == .bool(false) && jTotp?["error"]?.string == expectedError)
		}

		// Nothing was written to the store and the surviving item is untouched.
		#expect(try opCount(h) == opsBefore)
		let (cAlive, jAlive) = await runJSON(h, ["get", "--id", aliveId])
		#expect(cAlive == 0 && jAlive?["fields"]?["username"]?.string == "alice")
	}

	@Test func totpExpiresAtMatchesPeriodStartPlusPeriodForFixedClock() async throws {
		let h = tempHome()
		defer { try? FileManager.default.removeItem(atPath: h) }

		#expect(await runJSON(h, ["init"]).0 == 0)
		let (cAdd30, add30) = await runJSON(h, ["add", "--field", "totp=\(rfcSecret)", "--", "std30"])
		let (cAdd60, add60) = await runJSON(
			h, ["add", "--field", "totp=otpauth://totp/Test:a?secret=\(rfcSecret)&period=60&digits=8&algorithm=SHA256", "--", "custom60"])
		#expect(cAdd30 == 0 && cAdd60 == 0)
		let id30 = try #require(add30?["itemId"]?.string)
		let id60 = try #require(add60?["itemId"]?.string)

		// 1) Just before a 30s period boundary: 59,999 ms -> period [30s, 60s), expiresAt = 60,000 ms.
		let justBeforeBoundary: Int64 = 59_999
		let directBefore = try TOTP.generate(rfcSecret, atMs: justBeforeBoundary)
		#expect(directBefore.code == "287082")  // RFC 6238 SHA-1 @ t=59s (6 digits)
		#expect(directBefore.expiresInSec == 1)
		#expect(directBefore.expiresAtMs == 60_000)

		let (c1, j1) = await runJSON(h, ["totp", "--id", id30], nowMillis: { justBeforeBoundary })
		#expect(c1 == 0)
		#expect(j1?["ok"] == .bool(true))
		#expect(j1?["title"]?.string == "std30")
		#expect(j1?["code"]?.string == "287082")
		#expect(j1?["expiresIn"] == .int(1))
		#expect(j1?["expiresAt"] == .int(60_000))
		#expect(j1?["period"] == .int(30))
		#expect(j1?["digits"] == .int(6))
		#expect(j1?["algorithm"]?.string == "sha1")

		// 2) Exactly at the 30s period boundary: 60,000 ms -> period [60s, 90s), expiresAt = 90,000 ms.
		let atBoundary: Int64 = 60_000
		let (c2, j2) = await runJSON(h, ["totp", "std30"], nowMillis: { atBoundary })
		#expect(c2 == 0)
		#expect(j2?["code"]?.string != "287082")
		#expect(j2?["expiresIn"] == .int(30))
		#expect(j2?["expiresAt"] == .int(90_000))

		// 3) Modern Unix-epoch timestamp just before a boundary (1,700,000,039,999 ms -> period [1700000010s, 1700000040s)).
		let modernBefore: Int64 = 1_700_000_039_999
		let modernAfter: Int64 = 1_700_000_040_000
		let (c3, j3) = await runJSON(h, ["totp", "--id", id30], nowMillis: { modernBefore })
		let (c4, j4) = await runJSON(h, ["totp", "--id", id30], nowMillis: { modernAfter })
		#expect(c3 == 0 && j3?["expiresIn"] == .int(1) && j3?["expiresAt"] == .int(1_700_000_040_000))
		#expect(c4 == 0 && j4?["expiresIn"] == .int(30) && j4?["expiresAt"] == .int(1_700_000_070_000))
		#expect(j3?["code"]?.string != j4?["code"]?.string)

		// `get --json`'s inline otp object uses the same timestamp and includes expiresAt.
		let (cGet, jGet) = await runJSON(h, ["get", "--id", id30], nowMillis: { modernBefore })
		#expect(cGet == 0)
		#expect(jGet?["otp"]?["code"] == j3?["code"])
		#expect(jGet?["otp"]?["expiresIn"] == .int(1))
		#expect(jGet?["otp"]?["expiresAt"] == .int(1_700_000_040_000))

		// 4) Custom 60s period via otpauth:// URI, 1ms before boundary (119,999 ms -> period [60s, 120s)).
		let customBefore: Int64 = 119_999
		let (c5, j5) = await runJSON(h, ["totp", "--id", id60], nowMillis: { customBefore })
		#expect(c5 == 0)
		#expect(j5?["expiresIn"] == .int(1))
		#expect(j5?["expiresAt"] == .int(120_000))
		#expect(j5?["period"] == .int(60))
		#expect(j5?["digits"] == .int(8))
		#expect(j5?["algorithm"]?.string == "sha256")
	}
}
