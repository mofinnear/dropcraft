import AppKit
import Foundation
import SwiftUI
import UniformTypeIdentifiers

// MARK: - DropCraft Central Store

@MainActor
final class DropCraftStore: ObservableObject {
    static let shared = DropCraftStore()

    @Published var mainTab: Int = 0 // 0 = Host Share, 1 = Mount & Remote Workbench

    // Host Config
    @Published var shareDir: String
    @Published var hostPort: UInt16 = DROPCRAFT_DEFAULT_PORT
    @Published var hostPin: String
    @Published var lanIP: String? = nil
    @Published var tailscaleIP: String? = nil
    @Published var hasTunProxy: Bool = false

    // Client / Mount Form
    @Published var tokenInput: String = ""
    @Published var targetNameInput: String = ""
    @Published var connectHost: String = ""
    @Published var connectAltHosts: [String] = []
    @Published var connectPort: String = "\(DROPCRAFT_DEFAULT_PORT)"
    @Published var connectPin: String = ""
    @Published var savedTargets: [SavedMountTarget] = []
    @Published var statusToast: String? = nil

    let hostRunner = HostRunner()
    let mountManager = MountManager()
    let remoteClient = RemoteWorkspaceClient()

    private var toastId = UUID()
    private let savedTargetsKey = "dropcraft.savedTargets.v1"
    private let shareDirKey = "dropcraft.shareDir.v1"

    init() {
        let defaultShare = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("DropCraftShare", isDirectory: true).path
        self.shareDir = UserDefaults.standard.string(forKey: shareDirKey) ?? defaultShare
        self.hostPin = Self.generateRandomPin()
        loadSavedTargets()
        refreshNetwork()
        mountManager.updateTrackedTargets(savedTargets)
    }

    static func generateRandomPin() -> String {
        String(format: "%06d", Int.random(in: 100_000...999_999))
    }

    func toast(_ msg: String) {
        let tid = UUID()
        toastId = tid
        statusToast = msg
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.4) { [weak self] in
            if self?.toastId == tid { self?.statusToast = nil }
        }
    }

    func refreshNetwork() {
        let addrs = LocalNetworkAddresses.detect()
        lanIP = addrs.lanIP
        tailscaleIP = addrs.tailscaleIP
        hasTunProxy = addrs.hasTunProxy
    }

    func regeneratePin() {
        hostPin = Self.generateRandomPin()
        if hostRunner.isRunning {
            hostRunner.start(shareDir: shareDir, port: hostPort, pin: hostPin)
        }
        toast("🔑 已刷新 6 位访问码")
    }

    func chooseShareDirectory() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "选择唯一共享目录"
        if panel.runModal() == .OK, let url = panel.url {
            shareDir = url.path
            UserDefaults.standard.set(shareDir, forKey: shareDirKey)
            if hostRunner.isRunning {
                hostRunner.start(shareDir: shareDir, port: hostPort, pin: hostPin)
            }
            toast("📁 已锁定共享目录：\(url.lastPathComponent)")
        }
    }

    func toggleHosting() {
        if hostRunner.isRunning {
            hostRunner.stop()
            toast("⏹ 已停止本机共享服务")
        } else {
            refreshNetwork()
            if !FileManager.default.fileExists(atPath: shareDir) {
                try? FileManager.default.createDirectory(atPath: shareDir, withIntermediateDirectories: true)
            }
            hostRunner.start(shareDir: shareDir, port: hostPort, pin: hostPin)
            toast("✅ 正在开启 DropCraft 单目录共享")
        }
    }

    func applySmartTokenInput(_ raw: String) {
        tokenInput = raw
        guard let parsed = ConnectionStringParser.parse(raw) else { return }
        connectHost = parsed.host
        connectAltHosts = parsed.altHosts
        if let p = parsed.port { connectPort = String(p) }
        if let pin = parsed.pin { connectPin = pin }
        if targetNameInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            targetNameInput = "DropCraft-\(parsed.host)"
        }
    }

    func upsertAndConnect(mountDisk: Bool, openWorkbench: Bool) {
        if !tokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && connectHost.isEmpty {
            applySmartTokenInput(tokenInput)
        }
        let host = connectHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let pin = connectPin.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = UInt16(connectPort.trimmingCharacters(in: .whitespacesAndNewlines)) ?? DROPCRAFT_DEFAULT_PORT
        guard !host.isEmpty else {
            toast("⚠️ 请输入对方地址或粘贴一键连接口令")
            return
        }
        guard !pin.isEmpty else {
            toast("⚠️ 请输入 6 位访问码 (PIN)")
            return
        }

        let nameClean = targetNameInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = nameClean.isEmpty ? "DropCraft-\(host)" : nameClean

        let target: SavedMountTarget
        if let idx = savedTargets.firstIndex(where: { $0.primaryHost == host && $0.port == port }) {
            var existing = savedTargets[idx]
            existing.name = displayName
            existing.altHosts = connectAltHosts
            existing.pin = pin
            savedTargets[idx] = existing
            target = existing
        } else {
            target = SavedMountTarget(
                name: displayName,
                primaryHost: host,
                altHosts: connectAltHosts,
                port: port,
                pin: pin,
                autoKeepAlive: true
            )
            savedTargets.insert(target, at: 0)
        }
        saveTargets()
        mountManager.updateTrackedTargets(savedTargets)

        if mountDisk {
            mountManager.mount(target: target, forceRemount: true)
            toast("💽 正在挂载并启动防掉线守护…")
        }
        if openWorkbench {
            remoteClient.connect(hosts: target.allHosts, port: target.port, pin: target.pin)
        }
    }

    func removeTarget(_ target: SavedMountTarget) {
        mountManager.unmount(target: target)
        savedTargets.removeAll { $0.id == target.id }
        saveTargets()
        mountManager.updateTrackedTargets(savedTargets)
    }

    func toggleKeepAlive(for targetId: UUID) {
        guard let idx = savedTargets.firstIndex(where: { $0.id == targetId }) else { return }
        savedTargets[idx].autoKeepAlive.toggle()
        saveTargets()
        mountManager.updateTrackedTargets(savedTargets)
    }

    private func loadSavedTargets() {
        guard let data = UserDefaults.standard.data(forKey: savedTargetsKey),
              let list = try? JSONDecoder().decode([SavedMountTarget].self, from: data) else { return }
        savedTargets = list
    }

    private func saveTargets() {
        if let data = try? JSONEncoder().encode(savedTargets) {
            UserDefaults.standard.set(data, forKey: savedTargetsKey)
        }
    }

    static func copyToPasteboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    static let clashDirectRulesSnippet: String = """
    # Clash Verge / Mihomo 直连规则（避免 DropCraft 走代理绕远）
    - PROCESS-NAME,DropCraft,DIRECT
    - PROCESS-NAME,dropcraft-agent,DIRECT
    - PROCESS-NAME,dropcraft-agent.exe,DIRECT
    - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
    - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
    - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
    - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
    """
}

// MARK: - SwiftUI Darkroom Root View

struct DropCraftRootView: View {
    @ObservedObject var store: DropCraftStore
    @ObservedObject var hostRunner: HostRunner
    @ObservedObject var mountManager: MountManager
    @ObservedObject var remoteClient: RemoteWorkspaceClient

    @State private var newFolderName: String = ""
    @State private var showNewFolderSheet: Bool = false
    @State private var msgSender: String = Host.current().localizedName ?? "Mac"
    @State private var msgInput: String = ""
    @State private var msgCodeMode: Bool = false

    private let bgCanvas = Color(red: 0.055, green: 0.062, blue: 0.078)
    private let bgChrome = Color(red: 0.092, green: 0.102, blue: 0.125)
    private let bgElevated = Color(red: 0.122, green: 0.135, blue: 0.165)
    private let bgInput = Color(red: 0.067, green: 0.075, blue: 0.094)
    private let strokeSubtle = Color.white.opacity(0.08)
    private let strokeInput = Color.white.opacity(0.12)
    private let accent = Color(red: 0.13, green: 0.78, blue: 0.85)

    var body: some View {
        ZStack {
            bgCanvas.ignoresSafeArea()

            VStack(spacing: 0) {
                topBar
                Rectangle().fill(strokeSubtle).frame(height: 1)
                if store.mainTab == 0 {
                    hostShareDashboard
                } else {
                    mountAndWorkbenchDashboard
                }
            }

            if let msg = store.statusToast {
                VStack {
                    Spacer()
                    HStack(spacing: 7) {
                        Circle().fill(accent).frame(width: 6, height: 6)
                        Text(msg)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(.white)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(bgElevated.opacity(0.96))
                    .overlay(Capsule().stroke(Color.white.opacity(0.15), lineWidth: 1))
                    .clipShape(Capsule())
                    .shadow(color: .black.opacity(0.45), radius: 14, y: 6)
                    .padding(.bottom, 20)
                }
                .allowsHitTesting(false)
            }
        }
        .preferredColorScheme(.dark)
        .frame(minWidth: 980, minHeight: 640)
        .sheet(isPresented: $showNewFolderSheet) {
            VStack(spacing: 14) {
                Text("新建远程文件夹").font(.headline)
                TextField("文件夹名称", text: $newFolderName)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 280)
                HStack(spacing: 10) {
                    Button("取消") { showNewFolderSheet = false }
                    Button("创建") {
                        remoteClient.createFolder(name: newFolderName)
                        newFolderName = ""
                        showNewFolderSheet = false
                    }
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding(22)
        }
    }

    // MARK: Top Bar

    private var topBar: some View {
        HStack(spacing: 14) {
            HStack(spacing: 8) {
                if let icns = Bundle.main.url(forResource: "DropCraft", withExtension: "icns"),
                   let img = NSImage(contentsOf: icns) {
                    Image(nsImage: img).resizable().frame(width: 24, height: 24)
                }
                Text("DropCraft")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(.white)
                Text("v\(DROPCRAFT_VERSION)")
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundColor(.white.opacity(0.45))
            }

            Spacer()

            HStack(spacing: 4) {
                modeTab("本机共享 (服务端)", icon: "externaldrive.badge.wifi", active: store.mainTab == 0) {
                    store.mainTab = 0
                    store.refreshNetwork()
                }
                modeTab("挂载与工作台 (客户端)", icon: "externaldrive.connected.to.line.below", active: store.mainTab == 1) {
                    store.mainTab = 1
                }
            }
            .padding(3)
            .background(bgInput)
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).stroke(strokeInput, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))

            Spacer()

            let activeMountCount = mountManager.mountedStates.values.filter(\.isMounted).count
            HStack(spacing: 6) {
                Circle()
                    .fill(hostRunner.isRunning ? Color.green : Color.white.opacity(0.25))
                    .frame(width: 7, height: 7)
                Text(hostRunner.isRunning ? "共享在线" : "共享待机")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(.white.opacity(0.8))
                if activeMountCount > 0 {
                    Text("· \(activeMountCount) 盘已挂")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(accent)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(bgElevated.opacity(0.75))
            .clipShape(Capsule())
        }
        .padding(.horizontal, 18)
        .frame(height: 48)
        .background(bgChrome)
    }

    @ViewBuilder
    private func modeTab(_ title: String, icon: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon).font(.system(size: 11, weight: .semibold))
                Text(title).font(.system(size: 12, weight: .semibold))
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(active ? accent : Color.clear)
            .foregroundColor(active ? Color.black : Color.white.opacity(0.72))
            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    // MARK: Tab 1 - Host Share Dashboard

    private var hostShareDashboard: some View {
        ScrollView {
            HStack(alignment: .top, spacing: 16) {
                // Left: Sandbox Dir + PIN + One-Click Token
                VStack(alignment: .leading, spacing: 14) {
                    darkCard {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("1. 唯一共享目录（严格沙盒隔离）")
                                .font(.system(size: 13, weight: .bold))
                                .foregroundColor(.white)

                            HStack(spacing: 8) {
                                Text(store.shareDir)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.9))
                                    .lineLimit(2)
                                    .padding(9)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(bgInput)
                                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(strokeInput, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 8))

                                Button("选择目录") { store.chooseShareDirectory() }
                                    .buttonStyle(DarkPillButton(accent: false))
                            }

                            HStack(spacing: 12) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("服务端口").font(.caption).foregroundColor(.white.opacity(0.55))
                                    TextField("17910", value: $store.hostPort, format: .number)
                                        .textFieldStyle(.plain)
                                        .padding(7)
                                        .frame(width: 96)
                                        .background(bgInput)
                                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(strokeInput, lineWidth: 1))
                                        .clipShape(RoundedRectangle(cornerRadius: 7))
                                }

                                VStack(alignment: .leading, spacing: 4) {
                                    Text("6 位访问码 (PIN)").font(.caption).foregroundColor(.white.opacity(0.55))
                                    HStack(spacing: 8) {
                                        Text(store.hostPin)
                                            .font(.system(size: 22, weight: .heavy, design: .monospaced))
                                            .foregroundColor(accent)
                                        Button("换一个") { store.regeneratePin() }
                                            .buttonStyle(DarkPillButton(accent: false))
                                    }
                                }
                            }

                            HStack(spacing: 10) {
                                Button(hostRunner.isRunning ? "停止共享" : "开启单目录共享") {
                                    store.toggleHosting()
                                }
                                .buttonStyle(DarkPillButton(accent: true))

                                if hostRunner.isRunning {
                                    Button("在浏览器打开工作台") {
                                        if let url = URL(string: "http://127.0.0.1:\(store.hostPort)/") {
                                            NSWorkspace.shared.open(url)
                                        }
                                    }
                                    .buttonStyle(DarkPillButton(accent: false))
                                }
                            }

                            Text(hostRunner.statusMessage)
                                .font(.system(size: 11.5))
                                .foregroundColor(.white.opacity(0.62))
                        }
                    }

                    darkCard {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text("2. 一键连接口令与 WebDAV 地址")
                                    .font(.system(size: 13, weight: .bold))
                                Spacer()
                                Button("刷新网卡") { store.refreshNetwork() }
                                    .buttonStyle(DarkPillButton(accent: false))
                            }

                            let primaryHost = store.lanIP ?? store.tailscaleIP ?? "127.0.0.1"
                            let smartToken = hostRunner.liveInfo?.oneClickUrl
                                ?? ConnectionStringParser.buildSmartToken(
                                    lanIP: store.lanIP,
                                    tailscaleIP: store.tailscaleIP,
                                    port: store.hostPort,
                                    pin: store.hostPin
                                )
                                ?? "http://127.0.0.1:\(store.hostPort)/?pin=\(store.hostPin)"
                            let davUrl = hostRunner.liveInfo?.webdavUrl
                                ?? ConnectionStringParser.buildWebDAVUrl(host: primaryHost, port: store.hostPort, pin: store.hostPin)

                            endpointRow(label: "一键连接口令（粘贴到另一台电脑 DropCraft 或浏览器）", value: smartToken)
                            endpointRow(label: "WebDAV 挂载地址（Finder ⌘K / Windows 映射驱动器）", value: davUrl)

                            if let lan = store.lanIP {
                                endpointRow(label: "局域网直连", value: "http://\(lan):\(store.hostPort)/?pin=\(store.hostPin)")
                            }
                            if let ts = store.tailscaleIP {
                                endpointRow(label: "Tailscale 异地直连", value: "http://\(ts):\(store.hostPort)/?pin=\(store.hostPin)")
                            }

                            if store.hasTunProxy {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text("⚠️ 检测到 Clash / Meta TUN 虚拟网卡，如跨设备连接绕远可复制直连规则：")
                                        .font(.system(size: 11.5))
                                        .foregroundColor(.yellow.opacity(0.9))
                                    Button("复制 Clash / Mihomo DIRECT 规则") {
                                        DropCraftStore.copyToPasteboard(DropCraftStore.clashDirectRulesSnippet)
                                        store.toast("📋 已复制代理直连规则")
                                    }
                                    .buttonStyle(DarkPillButton(accent: false))
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity)

                // Right: Live Logs & Mount Guide
                VStack(alignment: .leading, spacing: 14) {
                    darkCard {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("为什么用 DropCraft WebDAV 取代 SMB？")
                                .font(.system(size: 13, weight: .bold))
                            Text("• 底层走无状态 HTTP：合盖休眠唤醒、Wi-Fi 切 Tailscale 不会像 SMB 那样把 Finder 卡死转圈。\n• 严格单目录沙盒：所有路径经 canonicalize + 前缀校验 + 软链接逃逸拦截。\n• Mac 端原生后台守护：掉盘自动静默重挂（mount_webdav -S 无弹窗）。")
                                .font(.system(size: 12))
                                .foregroundColor(.white.opacity(0.7))
                                .lineSpacing(4)
                        }
                    }

                    darkCard {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("内核运行日志 (dropcraft-agent)")
                                .font(.system(size: 13, weight: .bold))
                            ScrollView {
                                LazyVStack(alignment: .leading, spacing: 4) {
                                    if hostRunner.logs.isEmpty {
                                        Text("尚未启动共享服务…")
                                            .font(.system(size: 11.5, design: .monospaced))
                                            .foregroundColor(.white.opacity(0.45))
                                    } else {
                                        ForEach(Array(hostRunner.logs.enumerated()), id: \.offset) { _, line in
                                            Text(line)
                                                .font(.system(size: 11, design: .monospaced))
                                                .foregroundColor(.white.opacity(0.82))
                                                .textSelection(.enabled)
                                        }
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .frame(height: 290)
                            .padding(8)
                            .background(bgInput)
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(strokeInput, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }
                .frame(width: 400)
            }
            .padding(18)
        }
    }

    // MARK: Tab 2 - Mount Keep-Alive & Remote Workbench

    private var mountAndWorkbenchDashboard: some View {
        HStack(spacing: 0) {
            // Left Sidebar: Paste Token + Saved Mounts + Watchdog
            VStack(alignment: .leading, spacing: 12) {
                darkCard {
                    VStack(alignment: .leading, spacing: 9) {
                        Text("连接远端电脑（口令自动选路）")
                            .font(.system(size: 12.5, weight: .bold))

                        TextField("粘贴一键口令 (http://ip:17910/?pin=...&alt=...)", text: Binding(
                            get: { store.tokenInput },
                            set: { store.applySmartTokenInput($0) }
                        ))
                        .textFieldStyle(.plain)
                        .padding(8)
                        .background(bgInput)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(strokeInput, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 7))

                        HStack(spacing: 6) {
                            TextField("别名 (如 公司电脑)", text: $store.targetNameInput)
                                .textFieldStyle(.plain)
                                .padding(7)
                                .background(bgInput)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(strokeInput, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                            TextField("PIN", text: $store.connectPin)
                                .textFieldStyle(.plain)
                                .padding(7)
                                .frame(width: 82)
                                .background(bgInput)
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(strokeInput, lineWidth: 1))
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                        }

                        HStack(spacing: 8) {
                            Button("挂载磁盘 + 打开工作台") {
                                store.upsertAndConnect(mountDisk: true, openWorkbench: true)
                            }
                            .buttonStyle(DarkPillButton(accent: true))

                            Button("仅连工作台") {
                                store.upsertAndConnect(mountDisk: false, openWorkbench: true)
                            }
                            .buttonStyle(DarkPillButton(accent: false))
                        }
                    }
                }

                Text("已保存设备（休眠唤醒 / 断网自动保活重挂）")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundColor(.white.opacity(0.6))
                    .padding(.horizontal, 4)

                ScrollView {
                    VStack(spacing: 8) {
                        if store.savedTargets.isEmpty {
                            Text("粘贴上方一键口令即可自动保存并挂载为 macOS 本地磁盘。")
                                .font(.system(size: 12))
                                .foregroundColor(.white.opacity(0.45))
                                .padding(14)
                        } else {
                            ForEach(store.savedTargets) { target in
                                savedTargetCard(target)
                            }
                        }
                    }
                }
            }
            .frame(width: 340)
            .padding(14)
            .background(bgChrome.opacity(0.5))

            Rectangle().fill(strokeSubtle).frame(width: 1)

            // Right Main Area: Native File Explorer + Live Message Board
            if remoteClient.isConnected {
                VStack(spacing: 0) {
                    // Status Header
                    HStack(spacing: 10) {
                        Circle().fill(Color.green).frame(width: 7, height: 7)
                        Text(remoteClient.shareInfo?.hostName ?? remoteClient.activeHost)
                            .font(.system(size: 13, weight: .bold))
                        Text("· \(remoteClient.activeHost):\(remoteClient.activePort)")
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundColor(.white.opacity(0.6))
                        if !remoteClient.uploadStatus.isEmpty {
                            Text(remoteClient.uploadStatus)
                                .font(.system(size: 11.5))
                                .foregroundColor(accent)
                        }
                        Spacer()
                        Button("断开") { remoteClient.disconnect() }
                            .buttonStyle(DarkPillButton(accent: false))
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 9)
                    .background(bgChrome)

                    Rectangle().fill(strokeSubtle).frame(height: 1)

                    HStack(spacing: 0) {
                        // Remote Files Pane
                        remoteFilesPane
                        Rectangle().fill(strokeSubtle).frame(width: 1)
                        // Live Messages Pane
                        remoteMessagesPane
                            .frame(width: 330)
                    }
                }
            } else {
                VStack(spacing: 12) {
                    Image(systemName: "externaldrive.badge.checkmark")
                        .font(.system(size: 40))
                        .foregroundColor(accent.opacity(0.8))
                    Text("选择左侧设备或粘贴口令连接工作台")
                        .font(.system(size: 15, weight: .semibold))
                    Text(remoteClient.statusMessage)
                        .font(.system(size: 12.5))
                        .foregroundColor(.white.opacity(0.55))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    @ViewBuilder
    private func savedTargetCard(_ target: SavedMountTarget) -> some View {
        let mstate = mountManager.mountedStates[target.id]
        let mounted = mstate?.isMounted ?? false
        darkCard {
            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Circle()
                        .fill(mounted ? Color.green : Color.white.opacity(0.25))
                        .frame(width: 7, height: 7)
                    Text(target.name)
                        .font(.system(size: 12.5, weight: .bold))
                        .lineLimit(1)
                    Spacer()
                    Button(role: .destructive) {
                        store.removeTarget(target)
                    } label: {
                        Image(systemName: "trash").font(.system(size: 11))
                    }
                    .buttonStyle(.plain)
                    .foregroundColor(.white.opacity(0.45))
                }

                Text("路由: \(mstate?.activeHost ?? target.allHosts.joined(separator: " / ")):\(target.port)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.white.opacity(0.6))
                    .lineLimit(1)

                if let st = mstate {
                    Text("\(st.lastCheckMessage)\(st.remountCount > 0 ? " (重挂 \(st.remountCount) 次)" : "")")
                        .font(.system(size: 11))
                        .foregroundColor(st.isMounted ? accent : .orange)
                        .lineLimit(2)
                }

                HStack(spacing: 6) {
                    Button(mounted ? "重挂" : "挂载磁盘") {
                        mountManager.mount(target: target, forceRemount: mounted)
                    }
                    .buttonStyle(DarkPillButton(accent: !mounted))

                    if mounted, let mp = mstate?.mountPoint {
                        Button("在 Finder 打开") {
                            NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: mp)
                        }
                        .buttonStyle(DarkPillButton(accent: false))

                        Button("卸载") {
                            mountManager.unmount(target: target)
                        }
                        .buttonStyle(DarkPillButton(accent: false))
                    }

                    Button("工作台") {
                        remoteClient.connect(hosts: target.allHosts, port: target.port, pin: target.pin)
                    }
                    .buttonStyle(DarkPillButton(accent: false))
                }

                Toggle("断线 / 休眠唤醒自动保活重挂", isOn: Binding(
                    get: { target.autoKeepAlive },
                    set: { _ in store.toggleKeepAlive(for: target.id) }
                ))
                .font(.system(size: 11))
                .foregroundColor(.white.opacity(0.7))
            }
        }
    }

    private var remoteFilesPane: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Button("根目录") { remoteClient.refreshFiles(dir: "") }
                    .buttonStyle(DarkPillButton(accent: false))
                if !remoteClient.currentDir.isEmpty {
                    Text("/ \(remoteClient.currentDir)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.white.opacity(0.75))
                        .lineLimit(1)
                }
                Spacer()
                Button("+ 新建文件夹") { showNewFolderSheet = true }
                    .buttonStyle(DarkPillButton(accent: false))
                Button("上传文件") {
                    let panel = NSOpenPanel()
                    panel.canChooseFiles = true
                    panel.canChooseDirectories = false
                    panel.allowsMultipleSelection = true
                    if panel.runModal() == .OK {
                        for url in panel.urls {
                            remoteClient.uploadFile(localURL: url)
                        }
                    }
                }
                .buttonStyle(DarkPillButton(accent: true))
                Button("刷新") { remoteClient.refreshFiles() }
                    .buttonStyle(DarkPillButton(accent: false))
            }
            .padding(10)
            .background(bgChrome.opacity(0.4))

            ScrollView {
                LazyVStack(spacing: 4) {
                    if !remoteClient.currentDir.isEmpty {
                        Button {
                            let parts = remoteClient.currentDir.split(separator: "/").dropLast()
                            remoteClient.refreshFiles(dir: parts.joined(separator: "/"))
                        } label: {
                            HStack {
                                Image(systemName: "arrow.uturn.backward")
                                Text("返回上级目录")
                                Spacer()
                            }
                            .font(.system(size: 12.5))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(bgElevated.opacity(0.5))
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                        }
                        .buttonStyle(.plain)
                    }

                    ForEach(remoteClient.entries) { entry in
                        HStack(spacing: 10) {
                            Image(systemName: entry.isDir ? "folder.fill" : "doc.fill")
                                .foregroundColor(entry.isDir ? accent : .white.opacity(0.7))
                            Text(entry.name)
                                .font(.system(size: 12.5))
                                .lineLimit(1)
                            Spacer()
                            if !entry.isDir {
                                Text(ByteCountFormatter.string(fromByteCount: Int64(entry.size), countStyle: .file))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.5))
                                Button("下载") {
                                    let panel = NSSavePanel()
                                    panel.nameFieldStringValue = entry.name
                                    if panel.runModal() == .OK, let dst = panel.url {
                                        remoteClient.downloadFile(remotePath: entry.path, to: dst) { ok, msg in
                                            store.toast(ok ? "✅ 已保存到 \(dst.lastPathComponent)" : "❌ \(msg)")
                                        }
                                    }
                                }
                                .buttonStyle(DarkPillButton(accent: false))
                            }
                            Button("删") {
                                remoteClient.deleteEntry(path: entry.path)
                            }
                            .buttonStyle(DarkPillButton(accent: false))
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(bgElevated.opacity(0.45))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .contentShape(Rectangle())
                        .onTapGesture {
                            if entry.isDir {
                                remoteClient.refreshFiles(dir: entry.path)
                            }
                        }
                    }
                }
                .padding(10)
            }
            .onDrop(of: [UTType.fileURL], isTargeted: nil) { providers in
                for p in providers {
                    p.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                        if let data = item as? Data, let url = URL(dataRepresentation: data, relativeTo: nil) {
                            Task { @MainActor in
                                remoteClient.uploadFile(localURL: url)
                            }
                        }
                    }
                }
                return true
            }
        }
    }

    private var remoteMessagesPane: some View {
        VStack(spacing: 0) {
            HStack {
                Text("💬 实时消息 & 剪贴板")
                    .font(.system(size: 12.5, weight: .bold))
                Spacer()
                Button("刷新") { remoteClient.refreshMessages() }
                    .buttonStyle(DarkPillButton(accent: false))
            }
            .padding(10)
            .background(bgChrome.opacity(0.4))

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(remoteClient.messages) { msg in
                        VStack(alignment: .leading, spacing: 5) {
                            HStack {
                                Text(msg.sender)
                                    .font(.system(size: 11, weight: .bold))
                                    .foregroundColor(accent)
                                Spacer()
                                Button("复制") {
                                    DropCraftStore.copyToPasteboard(msg.content)
                                    store.toast("📋 已复制消息")
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 11))
                                .foregroundColor(.white.opacity(0.7))
                            }
                            Text(msg.content)
                                .font(msg.kind == "code" ? .system(size: 11.5, design: .monospaced) : .system(size: 12.5))
                                .textSelection(.enabled)
                                .padding(msg.kind == "code" ? 7 : 0)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(msg.kind == "code" ? bgInput : Color.clear)
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                        .padding(9)
                        .background(bgElevated)
                        .overlay(RoundedRectangle(cornerRadius: 9).stroke(strokeSubtle, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 9))
                    }
                }
                .padding(10)
            }

            Rectangle().fill(strokeSubtle).frame(height: 1)

            VStack(spacing: 7) {
                HStack(spacing: 6) {
                    TextField("设备名", text: $msgSender)
                        .textFieldStyle(.plain)
                        .padding(5)
                        .background(bgInput)
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(strokeInput, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    Toggle("代码", isOn: $msgCodeMode)
                        .font(.system(size: 11.5))
                }
                HStack(spacing: 6) {
                    TextField("输入文字或代码片段…", text: $msgInput)
                        .textFieldStyle(.plain)
                        .padding(7)
                        .background(bgInput)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(strokeInput, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                        .onSubmit {
                            remoteClient.sendMessage(sender: msgSender, kind: msgCodeMode ? "code" : "text", content: msgInput)
                            msgInput = ""
                        }
                    Button("发送") {
                        remoteClient.sendMessage(sender: msgSender, kind: msgCodeMode ? "code" : "text", content: msgInput)
                        msgInput = ""
                    }
                    .buttonStyle(DarkPillButton(accent: true))
                }
            }
            .padding(10)
            .background(bgChrome.opacity(0.6))
        }
    }

    @ViewBuilder
    private func endpointRow(label: String, value: String) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label).font(.system(size: 10.5)).foregroundColor(.white.opacity(0.55))
                Text(value)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundColor(.white)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer()
            Button("复制") {
                DropCraftStore.copyToPasteboard(value)
                store.toast("📋 已复制到剪贴板")
            }
            .buttonStyle(DarkPillButton(accent: false))
        }
        .padding(8)
        .background(bgInput)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(strokeInput, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    @ViewBuilder
    private func darkCard<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        content()
            .padding(14)
            .background(bgElevated)
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(strokeSubtle, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

struct DarkPillButton: ButtonStyle {
    var accent: Bool
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 11.5, weight: .semibold))
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(accent ? Color(red: 0.13, green: 0.78, blue: 0.85) : Color.white.opacity(0.08))
            .foregroundColor(accent ? Color.black : Color.white)
            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            .opacity(configuration.isPressed ? 0.75 : 1.0)
    }
}

// MARK: - App Delegate & CLI Entry

final class DropCraftAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated {
            DropCraftStore.shared.hostRunner.stop()
            DropCraftStore.shared.remoteClient.disconnect()
        }
    }
}

struct DropCraftApp: App {
    @NSApplicationDelegateAdaptor(DropCraftAppDelegate.self) var appDelegate
    @ObservedObject private var store = DropCraftStore.shared

    var body: some Scene {
        Window("DropCraft", id: "main") {
            DropCraftRootView(
                store: store,
                hostRunner: store.hostRunner,
                mountManager: store.mountManager,
                remoteClient: store.remoteClient
            )
        }
        .windowStyle(.titleBar)
    }
}

@main
enum DropCraftEntry {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.contains("--version") || args.contains("-v") {
            print("DropCraft \(DROPCRAFT_VERSION)")
            return
        }
        if args.contains("--self-test") {
            runSelfTest()
            return
        }
        DropCraftApp.main()
    }

    static func runSelfTest() {
        // 1. Smart Connection Token & WebDAV URL Parser
        let t1 = ConnectionStringParser.parse("http://192.168.1.88:17910/?pin=654321&alt=100.79.14.34")
        guard t1?.host == "192.168.1.88",
              t1?.altHosts == ["100.79.14.34"],
              t1?.port == 17910,
              t1?.pin == "654321" else {
            fputs("FAIL: smart token parse\n", stderr)
            exit(1)
        }
        let t2 = ConnectionStringParser.parse("http://dropcraft:482910@100.79.14.34:17910/dav/")
        guard t2?.host == "100.79.14.34", t2?.port == 17910, t2?.pin == "482910" else {
            fputs("FAIL: webdav url parse\n", stderr)
            exit(1)
        }

        // 2. Virtual NIC filtering
        let nicSample: [(name: String, ip: String)] = [
            ("Meta", "198.18.0.1"),
            ("utun4", "10.99.0.1"),
            ("VMware vmnet8", "192.168.159.1"),
            ("utun3", "100.79.14.34"),
            ("en0", "192.168.1.88"),
            ("lo0", "127.0.0.1"),
        ]
        let detected = LocalNetworkAddresses.classify(entries: nicSample)
        guard detected.hasTunProxy,
              detected.lanIP == "192.168.1.88",
              detected.tailscaleIP == "100.79.14.34" else {
            fputs("FAIL: virtual nic classification\n", stderr)
            exit(1)
        }

        // 3. JSON model round-trip
        let msg = DropMessage(id: "m1", sender: "Mac", kind: "code", content: "echo ok", timestampMs: 12345)
        let msgData = try! JSONEncoder().encode(msg)
        let msgBack = try! JSONDecoder().decode(DropMessage.self, from: msgData)
        guard msgBack == msg else {
            fputs("FAIL: DropMessage JSON round-trip\n", stderr)
            exit(1)
        }

        let target = SavedMountTarget(name: "Office", primaryHost: "192.168.1.88", altHosts: ["100.79.14.34"], port: 17910, pin: "654321", autoKeepAlive: true)
        let tData = try! JSONEncoder().encode(target)
        let tBack = try! JSONDecoder().decode(SavedMountTarget.self, from: tData)
        guard tBack == target else {
            fputs("FAIL: SavedMountTarget JSON round-trip\n", stderr)
            exit(1)
        }

        // 4. Verify bundled dropcraft-agent if running inside .app bundle
        var agentStatus = "not_bundled"
        if let exec = HostRunner.agentExecutableURL() {
            let p = Process()
            p.executableURL = exec
            p.arguments = ["--version"]
            let pipe = Pipe()
            p.standardOutput = pipe
            if (try? p.run()) != nil {
                p.waitUntilExit()
                let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                guard p.terminationStatus == 0, out.contains("dropcraft-agent") else {
                    fputs("FAIL: bundled dropcraft-agent --version failed: \(out)\n", stderr)
                    exit(1)
                }
                agentStatus = out
            }
        }

        print("SELF-TEST PASS: token_parse=ok, webdav_url_parse=ok, nic_filter=ok, json_models=ok, agent=\(agentStatus)")
    }
}
