import AppKit
import Darwin
import Foundation

struct MountedShareState: Equatable {
    var targetId: UUID
    var name: String
    var mountPoint: String
    var activeHost: String
    var port: UInt16
    var isMounted: Bool
    var lastCheckMessage: String
    var remountCount: Int
    var lastUpdatedAt: Date
}

@MainActor
final class MountManager: ObservableObject {
    @Published var mountedStates: [UUID: MountedShareState] = [:]
    @Published var isWorking: Bool = false

    private let workerQueue = DispatchQueue(label: "io.github.mofinnear.dropcraft.mount", qos: .utility)
    private var watchdogTimer: Timer?
    private var wakeObserver: NSObjectProtocol?
    private var trackedTargets: [SavedMountTarget] = []

    var mountsBaseDir: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("DropCraftMounts", isDirectory: true)
    }

    init() {
        try? FileManager.default.createDirectory(at: mountsBaseDir, withIntermediateDirectories: true)
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.triggerWatchdogSweep(forceHealthCheck: true)
            }
        }
        watchdogTimer = Timer.scheduledTimer(withTimeInterval: 10.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.triggerWatchdogSweep(forceHealthCheck: false)
            }
        }
    }

    deinit {
        watchdogTimer?.invalidate()
        if let obs = wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
    }

    func updateTrackedTargets(_ targets: [SavedMountTarget]) {
        trackedTargets = targets
    }

    nonisolated static func safeMountFolderName(name: String, fallbackHost: String) -> String {
        let clean: (String) -> String = { raw in
            raw.replacingOccurrences(of: "/", with: "-")
                .replacingOccurrences(of: "\\", with: "-")
                .replacingOccurrences(of: ":", with: "-")
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let sanitized = clean(name)
        if !sanitized.isEmpty && sanitized != "." && sanitized != ".." {
            return sanitized
        }
        let fallback = clean(fallbackHost)
        if !fallback.isEmpty && fallback != "." && fallback != ".." {
            return fallback
        }
        return "DropCraftShare"
    }

    func mountPointURL(for target: SavedMountTarget) -> URL {
        let folder = Self.safeMountFolderName(name: target.name, fallbackHost: target.primaryHost)
        return mountsBaseDir.appendingPathComponent(folder, isDirectory: true)
    }

    func mount(target: SavedMountTarget, forceRemount: Bool = false, openInFinder: Bool = false) {
        let mp = mountPointURL(for: target)
        isWorking = true
        let prevCount = mountedStates[target.id]?.remountCount ?? 0

        workerQueue.async { [weak self] in
            guard let self else { return }
            let result = Self.performMountSync(target: target, mountPoint: mp, forceRemount: forceRemount)
            Task { @MainActor in
                self.isWorking = false
                let newCount = result.remounted ? (prevCount + 1) : prevCount
                self.mountedStates[target.id] = MountedShareState(
                    targetId: target.id,
                    name: target.name,
                    mountPoint: mp.path,
                    activeHost: result.activeHost ?? target.primaryHost,
                    port: target.port,
                    isMounted: result.mounted,
                    lastCheckMessage: result.message,
                    remountCount: newCount,
                    lastUpdatedAt: Date()
                )
                if openInFinder && result.mounted {
                    NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: mp.path)
                }
            }
        }
    }

    func unmount(target: SavedMountTarget) {
        let mp = mountPointURL(for: target)
        isWorking = true
        workerQueue.async { [weak self] in
            let ok = Self.forceUnmountSync(mountPoint: mp.path)
            Task { @MainActor in
                self?.isWorking = false
                if ok {
                    self?.mountedStates.removeValue(forKey: target.id)
                } else if var st = self?.mountedStates[target.id] {
                    st.lastCheckMessage = "断开失败，文件夹可能正被访达占用"
                    st.lastUpdatedAt = Date()
                    self?.mountedStates[target.id] = st
                }
            }
        }
    }

    func triggerWatchdogSweep(forceHealthCheck: Bool) {
        let activeList = trackedTargets.filter { t in
            t.autoKeepAlive && mountedStates[t.id] != nil
        }
        guard !activeList.isEmpty else { return }

        for target in activeList {
            let currentState = mountedStates[target.id]
            let mp = mountPointURL(for: target)
            workerQueue.async { [weak self] in
                guard let self else { return }
                let mountedNow = Self.isWebDAVMountedSync(at: mp.path)
                let bestHost = Self.probeReachableHostSync(hosts: target.allHosts, port: target.port)

                let needsRemount: Bool
                if !mountedNow && bestHost != nil {
                    needsRemount = true
                } else if forceHealthCheck && bestHost != nil {
                    needsRemount = !mountedNow || (currentState?.activeHost != bestHost)
                } else if let curHost = currentState?.activeHost, let live = bestHost, curHost != live {
                    needsRemount = true
                } else {
                    needsRemount = false
                }

                if needsRemount {
                    let res = Self.performMountSync(target: target, mountPoint: mp, forceRemount: mountedNow)
                    Task { @MainActor in
                        let prev = self.mountedStates[target.id]?.remountCount ?? 0
                        self.mountedStates[target.id] = MountedShareState(
                            targetId: target.id,
                            name: target.name,
                            mountPoint: mp.path,
                            activeHost: res.activeHost ?? target.primaryHost,
                            port: target.port,
                            isMounted: res.mounted,
                            lastCheckMessage: res.mounted ? "保活守护已自动重挂 (\(res.activeHost ?? ""))" : res.message,
                            remountCount: res.mounted ? prev + 1 : prev,
                            lastUpdatedAt: Date()
                        )
                    }
                } else if !mountedNow && bestHost == nil {
                    Task { @MainActor in
                        if var st = self.mountedStates[target.id] {
                            st.isMounted = false
                            st.lastCheckMessage = "等待远端主机恢复连通…"
                            st.lastUpdatedAt = Date()
                            self.mountedStates[target.id] = st
                        }
                    }
                }
            }
        }
    }

    // MARK: - Synchronous Background Helpers

    nonisolated static func probeReachableHostSync(hosts: [String], port: UInt16) -> String? {
        for host in hosts {
            guard let url = URL(string: "http://\(host):\(port)/health") else { continue }
            let sema = DispatchSemaphore(value: 0)
            var ok = false
            var req = URLRequest(url: url)
            req.timeoutInterval = 1.4
            URLSession.shared.dataTask(with: req) { data, resp, _ in
                if let data,
                   let http = resp as? HTTPURLResponse,
                   http.statusCode == 200,
                   let health = try? JSONDecoder().decode(HealthPayload.self, from: data),
                   health.app == "dropcraft-agent" {
                    ok = true
                }
                sema.signal()
            }.resume()
            _ = sema.wait(timeout: .now() + 1.6)
            if ok {
                return host
            }
        }
        return nil
    }

    nonisolated static func isWebDAVMountedSync(at mountPath: String) -> Bool {
        let out = runProcessSync("/sbin/mount", args: [])
        guard out.code == 0 else { return false }
        let needle = " on \(mountPath) ("
        return out.stdout.contains(needle)
    }

    nonisolated static func forceUnmountSync(mountPoint: String) -> Bool {
        if !isWebDAVMountedSync(at: mountPoint) { return true }
        let r1 = runProcessSync("/usr/sbin/diskutil", args: ["unmount", "force", mountPoint])
        if r1.code == 0 { return true }
        let r2 = runProcessSync("/sbin/umount", args: ["-f", mountPoint])
        return r2.code == 0
    }

    private struct MountAttemptResult {
        var mounted: Bool
        var remounted: Bool
        var activeHost: String?
        var message: String
    }

    private nonisolated static func performMountSync(
        target: SavedMountTarget,
        mountPoint: URL,
        forceRemount: Bool
    ) -> MountAttemptResult {
        try? FileManager.default.createDirectory(at: mountPoint, withIntermediateDirectories: true)

        guard let liveHost = probeReachableHostSync(hosts: target.allHosts, port: target.port) else {
            return MountAttemptResult(
                mounted: isWebDAVMountedSync(at: mountPoint.path),
                remounted: false,
                activeHost: nil,
                message: "无法连通目标主机 (\(target.allHosts.joined(separator: " / ")):\(target.port))"
            )
        }

        if isWebDAVMountedSync(at: mountPoint.path) {
            if !forceRemount {
                return MountAttemptResult(
                    mounted: true,
                    remounted: false,
                    activeHost: liveHost,
                    message: "WebDAV 已挂载 · 路由 \(liveHost)"
                )
            }
            _ = forceUnmountSync(mountPoint: mountPoint.path)
            try? FileManager.default.createDirectory(at: mountPoint, withIntermediateDirectories: true)
        }

        let encodedPin = ConnectionStringParser.encodeRFC3986(target.pin)
        let davURL = "http://dropcraft:\(encodedPin)@\(liveHost):\(target.port)/dav/"
        let res = runProcessSync(
            "/sbin/mount_webdav",
            args: ["-S", "-v", target.name, davURL, mountPoint.path]
        )
        if res.code == 0 {
            return MountAttemptResult(
                mounted: true,
                remounted: true,
                activeHost: liveHost,
                message: "已挂载到 \(mountPoint.path) (路由: \(liveHost))"
            )
        } else {
            let errText = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            let friendlyErr = errText.isEmpty
                ? "错误码 \(res.code)"
                : DropCraftErrorTranslator.friendlySystemText(errText)
            return MountAttemptResult(
                mounted: false,
                remounted: false,
                activeHost: liveHost,
                message: "挂载失败：\(friendlyErr)"
            )
        }
    }

    private final class LockedPipeBuffer: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()
        private var closed = false

        func appendOrFinish(_ chunk: Data, group: DispatchGroup) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if chunk.isEmpty {
                if !closed {
                    closed = true
                    group.leave()
                }
                return true
            }
            data.append(chunk)
            return false
        }

        func markClosedIfNeeded(group: DispatchGroup) {
            lock.lock()
            if !closed {
                closed = true
                group.leave()
            }
            lock.unlock()
        }

        func snapshotString() -> String {
            lock.lock()
            let copy = data
            lock.unlock()
            return String(data: copy, encoding: .utf8) ?? ""
        }
    }

    nonisolated static func runProcessSync(
        _ path: String,
        args: [String],
        timeout: TimeInterval = 15.0
    ) -> (code: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        proc.standardInput = FileHandle.nullDevice
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        let outBuf = LockedPipeBuffer()
        let errBuf = LockedPipeBuffer()
        let ioGroup = DispatchGroup()
        let exitSema = DispatchSemaphore(value: 0)

        ioGroup.enter()
        outPipe.fileHandleForReading.readabilityHandler = { handle in
            let chunk = handle.availableData
            if outBuf.appendOrFinish(chunk, group: ioGroup) {
                handle.readabilityHandler = nil
            }
        }

        ioGroup.enter()
        errPipe.fileHandleForReading.readabilityHandler = { handle in
            let chunk = handle.availableData
            if errBuf.appendOrFinish(chunk, group: ioGroup) {
                handle.readabilityHandler = nil
            }
        }

        proc.terminationHandler = { _ in
            exitSema.signal()
        }

        do {
            try proc.run()
        } catch {
            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            outBuf.markClosedIfNeeded(group: ioGroup)
            errBuf.markClosedIfNeeded(group: ioGroup)
            return (-1, "", DropCraftErrorTranslator.friendly(error))
        }

        var timedOut = false
        if exitSema.wait(timeout: .now() + timeout) == .timedOut {
            timedOut = true
            proc.terminate()
            if exitSema.wait(timeout: .now() + 1.5) == .timedOut, proc.isRunning {
                Darwin.kill(proc.processIdentifier, SIGKILL)
                _ = exitSema.wait(timeout: .now() + 1.0)
            }
        }

        _ = ioGroup.wait(timeout: .now() + 1.0)
        outPipe.fileHandleForReading.readabilityHandler = nil
        errPipe.fileHandleForReading.readabilityHandler = nil

        let outStr = outBuf.snapshotString()
        let errStr = errBuf.snapshotString()

        if timedOut {
            let msg = errStr.isEmpty ? "命令执行超时 (\(Int(timeout))s)" : errStr
            return (-1, outStr, msg)
        }
        return (proc.terminationStatus, outStr, errStr)
    }
}
