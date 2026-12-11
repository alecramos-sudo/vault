import AVFoundation
import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

enum QRCode {
	static func image(from string: String, scale: CGFloat = 8) -> UIImage? {
		let filter = CIFilter.qrCodeGenerator()
		filter.message = Data(string.utf8)
		filter.correctionLevel = "M"
		guard let output = filter.outputImage else { return nil }
		let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
		guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
		return UIImage(cgImage: cg)
	}
}

// Token B can exceed practical QR density, so the raw text is always offered too.
struct TokenQRView: View {
	let token: String
	@State private var copied = false

	var body: some View {
		VStack(spacing: 12) {
			if let image = QRCode.image(from: token) {
				Image(uiImage: image)
					.interpolation(.none)
					.resizable()
					.scaledToFit()
					.frame(maxWidth: 280, maxHeight: 280)
					.padding(12)
					.background(.white, in: .rect(cornerRadius: 12))
					.accessibilityLabel("Enrollment token QR code")
			} else {
				Text("Token too large to render as a QR — copy the text below")
					.foregroundStyle(.secondary)
			}
			Text(token)
				.font(.caption2.monospaced())
				.lineLimit(3)
				.truncationMode(.middle)
				.foregroundStyle(.secondary)
			Button(copied ? "Copied" : "Copy token", systemImage: copied ? "checkmark" : "doc.on.doc") {
				Clipboard.copyToken(token)
				copied = true
			}
			.buttonStyle(.bordered)
		}
		.frame(maxWidth: .infinity)
		.padding(.vertical, 8)
	}
}

// Camera preview with a paste fallback: the camera may be missing (Simulator),
// denied, or the token too dense to scan.
struct ScanOrPaste: View {
	let prompt: String
	let onToken: (String) -> Void

	@State private var cameraDown = false
	@State private var pasted = ""

	var body: some View {
		Section {
			if cameraDown {
				Label("Camera unavailable — paste the token text below", systemImage: "video.slash")
					.foregroundStyle(.secondary)
			} else {
				CameraScanner(onScan: onToken, onUnavailable: { cameraDown = true })
					.frame(height: 280)
					.clipShape(.rect(cornerRadius: 12))
					.listRowInsets(EdgeInsets())
			}
		} header: {
			Text(prompt).textCase(nil)
		}
		Section("Paste token instead") {
			TextField("Token text", text: $pasted, axis: .vertical)
				.font(.caption.monospaced())
				.lineLimit(3...6)
				.textInputAutocapitalization(.never)
				.autocorrectionDisabled()
			PasteButton(payloadType: String.self) { strings in
				if let first = strings.first { pasted = first }
			}
			Button("Use pasted token") {
				let token = pasted.trimmingCharacters(in: .whitespacesAndNewlines)
				if !token.isEmpty { onToken(token) }
			}
			.disabled(pasted.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
		}
	}
}

// Live QR scanning: an AVCaptureSession feeding a metadata output filtered to .qr; the
// first payload is handed back once. Needs NSCameraUsageDescription.
struct CameraScanner: UIViewRepresentable {
	let onScan: (String) -> Void
	var onUnavailable: () -> Void = {}

	func makeUIView(context: Context) -> ScannerView {
		ScannerView(onScan: onScan, onUnavailable: onUnavailable)
	}

	func updateUIView(_ uiView: ScannerView, context: Context) {}

	static func dismantleUIView(_ uiView: ScannerView, coordinator: ()) { uiView.stop() }

	final class ScannerView: UIView, AVCaptureMetadataOutputObjectsDelegate {
		override static var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

		private let capture = CaptureSession()
		private var session: AVCaptureSession { capture.session }
		private let onScan: (String) -> Void
		private let onUnavailable: () -> Void
		private var handled = false

		init(onScan: @escaping (String) -> Void, onUnavailable: @escaping () -> Void) {
			self.onScan = onScan
			self.onUnavailable = onUnavailable
			super.init(frame: .zero)
			backgroundColor = .black
			Task { await start() }
		}

		required init?(coder: NSCoder) { fatalError("init(coder:) unused") }

		private func start() async {
			guard await AVCaptureDevice.requestAccess(for: .video),
				let device = AVCaptureDevice.default(for: .video),
				let input = try? AVCaptureDeviceInput(device: device),
				session.canAddInput(input)
			else {
				onUnavailable()
				return
			}
			session.addInput(input)
			let output = AVCaptureMetadataOutput()
			guard session.canAddOutput(output) else {
				onUnavailable()
				return
			}
			session.addOutput(output)
			output.setMetadataObjectsDelegate(self, queue: .main)
			output.metadataObjectTypes = [.qr]
			let preview = layer as? AVCaptureVideoPreviewLayer
			preview?.session = session
			preview?.videoGravity = .resizeAspectFill
			capture.start()
		}

		nonisolated func metadataOutput(
			_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection
		) {
			guard let value = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
			Task { @MainActor [weak self] in self?.deliver(value) }
		}

		private func deliver(_ value: String) {
			guard !handled else { return }
			handled = true
			stop()
			onScan(value)
		}

		func stop() { capture.stop() }
	}
}

// startRunning blocks, so start and stop run on one serial queue off the main thread,
// as Apple's capture samples do. AVCaptureSession is not annotated Sendable.
private nonisolated final class CaptureSession: @unchecked Sendable {
	let session = AVCaptureSession()
	private let queue = DispatchQueue(label: "vault.camera")

	func start() { queue.async { self.session.startRunning() } }

	func stop() { queue.async { if self.session.isRunning { self.session.stopRunning() } } }
}
