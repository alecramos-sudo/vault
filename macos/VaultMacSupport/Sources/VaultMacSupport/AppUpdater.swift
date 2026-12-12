import Foundation
import Observation
import Sparkle

/// The app's one Sparkle updater, held for the app's lifetime.
///
/// It exists only when the bundle carries a real https feed and a 32-byte EdDSA key and
/// the caller allows it (release builds). Ad-hoc signed dev builds can't install signed
/// updates, so they get no updater and the menu item stays hidden.
@MainActor
@Observable
public final class AppUpdater {
	// Both mirror Sparkle's own properties, which `@Observable` can't see.
	public private(set) var canCheckForUpdates = false
	public var automaticallyChecksForUpdates = false {
		didSet { controller?.updater.automaticallyChecksForUpdates = automaticallyChecksForUpdates }
	}

	@ObservationIgnored private let controller: SPUStandardUpdaterController?
	@ObservationIgnored private var observation: NSKeyValueObservation?

	public init(enabled: Bool, bundle: Bundle = .main) {
		guard enabled, Self.isConfigured(bundle) else {
			controller = nil
			return
		}
		controller = SPUStandardUpdaterController(
			startingUpdater: false, updaterDelegate: nil, userDriverDelegate: nil)
	}

	public var isAvailable: Bool { controller != nil }

	/// Call once from `applicationDidFinishLaunching`; starting during `App.init` races
	/// the SwiftUI lifecycle.
	public func start() {
		guard let controller, observation == nil else { return }
		controller.startUpdater()
		automaticallyChecksForUpdates = controller.updater.automaticallyChecksForUpdates
		// SPUUpdater is main-actor isolated, so this KVO change arrives on the main thread.
		observation = controller.updater.observe(\.canCheckForUpdates, options: [.initial, .new]) {
			[weak self] updater, _ in
			let value = updater.canCheckForUpdates
			Task { @MainActor in self?.canCheckForUpdates = value }
		}
	}

	public func checkForUpdates() {
		controller?.checkForUpdates(nil)
	}

	static func isConfigured(_ bundle: Bundle) -> Bool {
		guard
			let feed = bundle.object(forInfoDictionaryKey: "SUFeedURL") as? String,
			let url = URL(string: feed), url.scheme == "https",
			let key = bundle.object(forInfoDictionaryKey: "SUPublicEDKey") as? String,
			let keyData = Data(base64Encoded: key), keyData.count == 32
		else { return false }
		return true
	}
}
