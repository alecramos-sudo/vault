import Foundation

#if canImport(Darwin)
	import Darwin
#elseif canImport(Glibc)
	import Glibc
#elseif canImport(Musl)
	import Musl
#elseif canImport(WinSDK)
	import WinSDK
#endif

// In-process FIFO async mutex so concurrent Tasks on the same store (including
// `:memory:` stores and multiple `Store` handles to one file) serialize without
// blocking Swift's cooperative thread pool.
private actor KeyWrapLockRegistry {
	static let shared = KeyWrapLockRegistry()
	private var held: Set<String> = []
	private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]

	func acquire(_ key: String) async {
		if !held.contains(key) {
			held.insert(key)
			return
		}
		await withCheckedContinuation { cont in
			waiters[key, default: []].append(cont)
		}
	}

	func release(_ key: String) {
		if var queue = waiters[key], !queue.isEmpty {
			let next = queue.removeFirst()
			if queue.isEmpty { waiters.removeValue(forKey: key) } else { waiters[key] = queue }
			next.resume()
		} else {
			held.remove(key)
		}
	}
}

#if os(Windows)
	private struct FileLockHandle: @unchecked Sendable {
		let handle: HANDLE
	}

	private func acquireFileLock(_ lockPath: String) async throws -> FileLockHandle {
		try await withCheckedThrowingContinuation { cont in
			DispatchQueue.global(qos: .userInitiated).async {
				let wide = Array(lockPath.utf16) + [0]
				let h = wide.withUnsafeBufferPointer {
					CreateFileW(
						$0.baseAddress,
						DWORD(GENERIC_READ) | DWORD(GENERIC_WRITE),
						DWORD(FILE_SHARE_READ | FILE_SHARE_WRITE),
						nil,
						DWORD(OPEN_ALWAYS),
						DWORD(FILE_ATTRIBUTE_NORMAL),
						nil)
				}
				guard let h, h != INVALID_HANDLE_VALUE else {
					cont.resume(throwing: StoreError(description: "cannot open key lock \(lockPath)"))
					return
				}
				var ov = OVERLAPPED()
				guard LockFileEx(h, DWORD(LOCKFILE_EXCLUSIVE_LOCK), 0, 1, 0, &ov) else {
					CloseHandle(h)
					cont.resume(throwing: StoreError(description: "cannot acquire key lock \(lockPath)"))
					return
				}
				cont.resume(returning: FileLockHandle(handle: h))
			}
		}
	}

	private func releaseFileLock(_ token: FileLockHandle) {
		var ov = OVERLAPPED()
		_ = UnlockFileEx(token.handle, 0, 1, 0, &ov)
		_ = CloseHandle(token.handle)
	}
#else
	private struct FileLockHandle: Sendable {
		let fd: Int32
	}

	private func acquireFileLock(_ lockPath: String) async throws -> FileLockHandle {
		try await withCheckedThrowingContinuation { cont in
			DispatchQueue.global(qos: .userInitiated).async {
				let fd = open(lockPath, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
				guard fd >= 0 else {
					let err = errno
					cont.resume(
						throwing: StoreError(
							description: "cannot open key lock \(lockPath): \(String(cString: strerror(err)))"))
					return
				}
				_ = fchmod(fd, 0o600)
				while true {
					if flock(fd, LOCK_EX) == 0 {
						cont.resume(returning: FileLockHandle(fd: fd))
						return
					}
					let err = errno
					if err == EINTR { continue }
					close(fd)
					cont.resume(
						throwing: StoreError(
							description: "cannot acquire key lock \(lockPath): \(String(cString: strerror(err)))"))
					return
				}
			}
		}
	}

	private func releaseFileLock(_ token: FileLockHandle) {
		_ = flock(token.fd, LOCK_UN)
		close(token.fd)
	}
#endif

private func canonicalDatabasePath(_ path: String) -> String {
	#if !os(Windows)
		if let resolved = realpath(path, nil) {
			defer { free(resolved) }
			return String(cString: resolved)
		}
	#endif
	return URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath().path
}

extension Store {
	// Sidecar advisory lock path next to the canonical vault DB (nil for `:memory:` or URI stores).
	public var keyWrapLockPath: String? {
		guard !path.isEmpty, path != ":memory:", !path.lowercased().hasPrefix("file:") else { return nil }
		return canonicalDatabasePath(path) + ".keylock"
	}

	// Cross-process + in-process exclusive lock for private-key snapshot/re-wrap flows
	// (`pqUpgrade`, `setKeystore`), held from wrap-key open through DB commit so concurrent
	// writers cannot overwrite `encPrivKeys` under a stale keystore binding or drop keys.
	public func withKeyWrapLock<T>(_ body: () async throws -> T) async throws -> T {
		let lockPath = keyWrapLockPath
		let key = lockPath.map { "file:" + $0 } ?? "mem:\(ObjectIdentifier(self))"
		await KeyWrapLockRegistry.shared.acquire(key)
		let fileHandle: FileLockHandle?
		do {
			fileHandle = if let lockPath { try await acquireFileLock(lockPath) } else { nil }
		} catch {
			await KeyWrapLockRegistry.shared.release(key)
			throw error
		}
		do {
			let result = try await body()
			if let fileHandle { releaseFileLock(fileHandle) }
			await KeyWrapLockRegistry.shared.release(key)
			return result
		} catch {
			if let fileHandle { releaseFileLock(fileHandle) }
			await KeyWrapLockRegistry.shared.release(key)
			throw error
		}
	}
}
