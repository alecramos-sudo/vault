import LocalAuthentication
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import VaultCore

enum ProtectedStorage {
	// The engine keeps replicas and enclave blobs under <container>/Library/Application
	// Support/vault. Complete protection makes them unreadable while the phone is locked;
	// files created later inherit the class from their directory.
	static func prepare() {
		let root = VaultPaths.configDir()
		let fm = FileManager.default
		for dir in [root, root + "/vaults", root + "/se"] {
			try? fm.createDirectory(
				atPath: dir, withIntermediateDirectories: true,
				attributes: [.posixPermissions: 0o700, .protectionKey: FileProtectionType.complete])
			try? fm.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: dir)
			for name in (try? fm.contentsOfDirectory(atPath: dir)) ?? [] {
				try? fm.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: dir + "/" + name)
			}
		}
	}
}

enum Clipboard {
	static let secretLifetime: TimeInterval = 30

	// Local only (no Universal Clipboard to other devices) and gone after 30 seconds.
	static func copySecret(_ value: String) {
		UIPasteboard.general.setItems(
			[[UTType.utf8PlainText.identifier: value]],
			options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(secretLifetime)])
	}

	// Enrollment tokens may need Universal Clipboard to reach the Mac when a QR is too
	// dense to scan, so they are not local-only; they still expire.
	static func copyToken(_ value: String) {
		UIPasteboard.general.setItems(
			[[UTType.utf8PlainText.identifier: value]], options: [.expirationDate: Date.now.addingTimeInterval(120)])
	}
}

enum Biometry {
	static var name: String {
		let context = LAContext()
		_ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
		switch context.biometryType {
		case .touchID: return "Touch ID"
		case .opticID: return "Optic ID"
		default: return "Face ID"
		}
	}
}

// Sees every touch in the window without taking part in gesture recognition, so the
// idle lock counts scrolling and typing taps as activity.
struct ActivityTracker: UIViewRepresentable {
	let onActivity: () -> Void

	func makeUIView(context: Context) -> TrackerView { TrackerView(onActivity: onActivity) }
	func updateUIView(_ uiView: TrackerView, context: Context) {}

	final class TrackerView: UIView {
		private let recognizer: TouchRecognizer

		init(onActivity: @escaping () -> Void) {
			recognizer = TouchRecognizer(onTouch: onActivity)
			super.init(frame: .zero)
			isUserInteractionEnabled = false
		}

		required init?(coder: NSCoder) { fatalError("init(coder:) unused") }

		override func didMoveToWindow() {
			super.didMoveToWindow()
			recognizer.view?.removeGestureRecognizer(recognizer)
			window?.addGestureRecognizer(recognizer)
		}
	}

	final class TouchRecognizer: UIGestureRecognizer {
		private let onTouch: () -> Void

		init(onTouch: @escaping () -> Void) {
			self.onTouch = onTouch
			super.init(target: nil, action: nil)
			cancelsTouchesInView = false
			delaysTouchesBegan = false
			delaysTouchesEnded = false
		}

		override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
			onTouch()
			state = .failed
		}

		override func canPrevent(_ preventedGestureRecognizer: UIGestureRecognizer) -> Bool { false }
	}
}

// Replaces the UI whenever the scene is not active, so the app switcher snapshot and
// anyone glancing at a backgrounding phone see no items.
struct PrivacyCover: View {
	var body: some View {
		ZStack {
			Color(uiColor: .systemBackground)
			VStack(spacing: 12) {
				Image(systemName: "lock.shield")
					.font(.system(size: 56))
					.foregroundStyle(.tint)
				Text("Vault")
					.font(.title2.bold())
			}
		}
		.ignoresSafeArea()
		.accessibilityHidden(true)
	}
}
