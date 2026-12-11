import AuthenticationServices
import SwiftUI
import VaultCore

// Measurement probe, not the AutoFill feature: it fills nothing. Picked from the password
// bar, it shows how much memory iOS lets this extension use and whether one vault-unlock
// KDF fits (ios/docs/autofill.md, "Measuring on the phone").
final class CredentialProviderViewController: ASCredentialProviderViewController {
	override func viewDidLoad() {
		super.viewDidLoad()
		let host = UIHostingController(rootView: MemoryProbeView { [weak self] in
			self?.extensionContext.cancelRequest(
				withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
		})
		addChild(host)
		host.view.frame = view.bounds
		host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
		view.addSubview(host.view)
		host.didMove(toParent: self)
	}

	override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
		extensionContext.cancelRequest(
			withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
	}
}

struct MemoryProbeView: View {
	let onDone: () -> Void

	@State private var launch = MemoryReading.now()
	@State private var results: [String] = []
	@State private var running = false
	@State private var previous = MemoryProbeView.loadPrevious()

	private static let pendingKey = "probe.pending"
	private static let historyKey = "probe.history"

	var body: some View {
		NavigationStack {
			Form {
				if let previous {
					Section("Previous attempt") {
						Text(previous).font(.callout)
					}
				}
				Section("At launch") {
					LabeledContent("Headroom left", value: launch.availableText)
					LabeledContent("Using now", value: launch.footprintText)
					LabeledContent("Cap (using + headroom)", value: launch.capText)
				}
				Section {
					Button("Run unlock KDF, 128 MiB (engine default)") { run(n: 1 << 17, label: "128 MiB") }
					Button("Run lighter KDF, 32 MiB") { run(n: 1 << 15, label: "32 MiB") }
				} footer: {
					Text("Uses a made-up passphrase. If the sheet disappears, iOS stopped the extension for using too much memory; open it again to see that recorded.")
				}
				.disabled(running)
				if !results.isEmpty {
					Section("Results") {
						ForEach(results, id: \.self) { Text($0).font(.callout.monospacedDigit()) }
					}
				}
				Section {
					LabeledContent("Device", value: MemoryReading.deviceModel)
					LabeledContent("iOS", value: UIDevice.current.systemVersion)
				}
			}
			.navigationTitle("AutoFill memory probe")
			.navigationBarTitleDisplayMode(.inline)
			.toolbar {
				ToolbarItem(placement: .cancellationAction) { Button("Done", action: onDone) }
			}
		}
	}

	private func run(n: Int, label: String) {
		running = true
		let defaults = UserDefaults.standard
		defaults.set("\(label) KDF started with \(MemoryReading.now().availableText) headroom and did not finish: the extension was stopped.", forKey: Self.pendingKey)
		Task {
			let started = Date()
			let ok = await Task.detached(priority: .userInitiated) {
				let params = KdfParams.scrypt(salt: Data(repeating: 7, count: 16), n: n, r: 8, p: 1, length: 32)
				return (try? PasswordKDF.deriveKeys(password: Data("made-up-probe-passphrase".utf8), params: params)) != nil
			}.value
			let after = MemoryReading.now()
			let line = "\(label): \(ok ? "finished" : "failed") in \(String(format: "%.2f", Date().timeIntervalSince(started))) s; peak \(after.peakText), headroom now \(after.availableText)"
			results.append(line)
			defaults.removeObject(forKey: Self.pendingKey)
			defaults.set(line, forKey: Self.historyKey)
			running = false
		}
	}

	private static func loadPrevious() -> String? {
		let defaults = UserDefaults.standard
		if let crashed = defaults.string(forKey: pendingKey) {
			defaults.removeObject(forKey: pendingKey)
			defaults.set(crashed, forKey: historyKey)
			return crashed
		}
		return defaults.string(forKey: historyKey)
	}
}

struct MemoryReading {
	let available: UInt64
	let footprint: UInt64
	let peak: UInt64

	static func now() -> MemoryReading {
		var info = task_vm_info_data_t()
		var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
		let status = withUnsafeMutablePointer(to: &info) {
			$0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
				task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
			}
		}
		let ok = status == KERN_SUCCESS
		return MemoryReading(
			available: UInt64(os_proc_available_memory()),
			footprint: ok ? UInt64(info.phys_footprint) : 0,
			peak: ok ? UInt64(info.ledger_phys_footprint_peak) : 0)
	}

	private static func mb(_ bytes: UInt64) -> String { String(format: "%.1f MB", Double(bytes) / 1_000_000) }

	var availableText: String { Self.mb(available) }
	var footprintText: String { Self.mb(footprint) }
	var peakText: String { Self.mb(peak) }
	var capText: String { Self.mb(available + footprint) }

	static var deviceModel: String {
		var system = utsname()
		uname(&system)
		return withUnsafeBytes(of: &system.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
	}
}
