// Renders an enrollment/sharing token as a QR plus its raw base64 text.
// Large bundles (Token B / Join Token) may exceed practical QR
// density, so the raw text is always shown for copy/paste as a fallback.

import SwiftUI
import VaultCommands

struct TokenQRView: View {
	let token: String

	private var qrImage: NSImage? {
		// PQ TokenA uses compact 1,345-byte binary QR framing so it fits QR level M
		// (2,331-byte cap); base64-JSON remains in the copy/paste box below.
		if let binary = TokenQR.encodeTokenA(token) {
			return QRCode.image(from: binary)
		}
		return QRCode.image(from: token)
	}

	var body: some View {
		VStack(spacing: 8) {
			if let image = qrImage {
				Image(nsImage: image)
					.interpolation(.none)
					.resizable()
					.scaledToFit()
					.frame(width: 240, height: 240)
			} else {
				Text("Token too large to render as a QR — copy the text below")
					.foregroundStyle(.secondary)
			}
			ScrollView {
				Text(token)
					.font(.system(.caption2, design: .monospaced))
					.textSelection(.enabled)
					.frame(maxWidth: .infinity, alignment: .leading)
			}
			.frame(height: 60)
			Button("Copy token") {
				let pb = NSPasteboard.general
				pb.clearContents()
				pb.setString(token, forType: .string)
				// Mark the entry concealed (org.nspasteboard.ConcealedType convention) so
				// clipboard-history managers skip archiving it — an enrollment token is
				// key-carrying material the SAS ceremony assumes is ephemeral.
				pb.setString(token, forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
			}
			.font(.caption)
		}
	}
}
