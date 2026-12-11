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

// What the key-wrap lock is keyed on: the identity of the database file SQLite opened
// (device + inode on POSIX, volume serial + file index on Windows), captured once when
// the `Store` opens it. Two handles that reach one file by different paths (symlinks,
// hard links, bind mounts, a renamed directory) get the same identity, so they serialize.
//
// Cross-process exclusion uses a sidecar `.vault-keylock-<identity>` in the database's
// directory. Naming it by identity covers every alias that lands in that directory.
// A hard link in a *different* directory gets a different sidecar; the in-process
// registry still serializes it, and across processes the commit-time checks in
// `pqUpgrade` and `setKeystore` refuse to write over a change they did not read.
public final class KeyWrapLockTarget: @unchecked Sendable {
	public let identity: String
	// Directory of the database as resolved at open time; diagnostic only on POSIX,
	// where the sidecar is opened relative to `dirFd`.
	public let directory: String
	public var lockName: String { ".vault-keylock-" + identity }
	public var lockPath: String { URL(fileURLWithPath: directory).appendingPathComponent(lockName).path }

	#if os(Windows)
		init(identity: String, directory: String) {
			self.identity = identity
			self.directory = directory
		}
	#else
		fileprivate let dirFd: Int32

		init(identity: String, directory: String, dirFd: Int32) {
			self.identity = identity
			self.directory = directory
			self.dirFd = dirFd
		}

		deinit { close(dirFd) }
	#endif

	// nil when the file cannot be identified; `withKeyWrapLock` then fails closed.
	static func capture(databasePath path: String) -> KeyWrapLockTarget? {
		#if os(Windows)
			let wide = Array(path.utf16) + [0]
			// Zero access rights: metadata only. Closing this handle does not affect the
			// byte-range locks SQLite holds through its own handle.
			let h = wide.withUnsafeBufferPointer {
				CreateFileW(
					$0.baseAddress, 0,
					DWORD(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE),
					nil, DWORD(OPEN_EXISTING), DWORD(FILE_FLAG_BACKUP_SEMANTICS), nil)
			}
			guard let h, h != INVALID_HANDLE_VALUE else { return nil }
			defer { CloseHandle(h) }
			var info = BY_HANDLE_FILE_INFORMATION()
			guard GetFileInformationByHandle(h, &info) else { return nil }
			let index = UInt64(info.nFileIndexHigh) << 32 | UInt64(info.nFileIndexLow)
			let dir = URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath()
				.deletingLastPathComponent().path
			return KeyWrapLockTarget(identity: "\(info.dwVolumeSerialNumber)-\(index)", directory: dir)
		#else
			// stat, not open+fstat: closing any descriptor on the database file would drop
			// the POSIX record locks SQLite holds on it in this process.
			var st = stat()
			guard stat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
			guard let resolved = realpath(path, nil) else { return nil }
			let real = String(cString: resolved)
			free(resolved)
			let dir = URL(fileURLWithPath: real).deletingLastPathComponent().path
			let fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
			guard fd >= 0 else { return nil }
			let dev = UInt64(truncatingIfNeeded: st.st_dev), ino = UInt64(truncatingIfNeeded: st.st_ino)
			return KeyWrapLockTarget(identity: "\(dev)-\(ino)", directory: dir, dirFd: fd)
		#endif
	}
}

#if os(Windows)
	private struct FileLockHandle: @unchecked Sendable {
		let handle: HANDLE
	}

	private func acquireFileLock(_ target: KeyWrapLockTarget) async throws -> FileLockHandle {
		let lockPath = target.lockPath
		return try await withCheckedThrowingContinuation { cont in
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

	private func acquireFileLock(_ target: KeyWrapLockTarget) async throws -> FileLockHandle {
		let lockPath = target.lockPath
		return try await withCheckedThrowingContinuation { cont in
			DispatchQueue.global(qos: .userInitiated).async {
				let fd = openat(target.dirFd, target.lockName, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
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

extension Store {
	// Sidecar advisory lock file for this database (nil for `:memory:` stores).
	public var keyWrapLockPath: String? { keyWrapLockTarget?.lockPath }

	// Cross-process + in-process exclusive lock for private-key snapshot/re-wrap flows
	// (`pqUpgrade`, `setKeystore`), held from wrap-key open through DB commit so concurrent
	// writers cannot overwrite `encPrivKeys` under a stale keystore binding or drop keys.
	public func withKeyWrapLock<T>(_ body: () async throws -> T) async throws -> T {
		let target = keyWrapLockTarget
		if target == nil, isFileBacked {
			throw StoreError(description: "cannot identify database file \(path) for the key lock")
		}
		let key = target.map { "file:" + $0.identity } ?? "mem:\(ObjectIdentifier(self))"
		await KeyWrapLockRegistry.shared.acquire(key)
		let fileHandle: FileLockHandle?
		do {
			fileHandle = if let target { try await acquireFileLock(target) } else { nil }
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
