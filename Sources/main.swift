import AppKit
import Foundation
import SwiftUI
import UniformTypeIdentifiers

// MARK: - DropCraft Central Store

@MainActor
final class DropCraftStore: ObservableObject {
    static let shared = DropCraftStore()

    @Published var mainTab: Int = 0 // 0 = 共享本机文件夹, 1 = 打开对方文件夹

    // Host Config
    @Published var shareDir: String
    @Published var hostPort: UInt16
    @Published var hostPin: String
    @Published var lanIP: String? = nil
    @Published var tailscaleIP: String? = nil
    @Published var hasTunProxy: Bool = false

    // Client / Mount Form
    @Published var tokenInput: String = ""
    @Published var savedTargets: [SavedMountTarget] = []
    @Published var statusToast: String? = nil
    @Published var launchAtLoginEnabled: Bool = false

    let hostRunner = HostRunner()
    let mountManager = MountManager()
    let remoteClient = RemoteWorkspaceClient()

    private var toastId = UUID()
    private let savedTargetsKey = "dropcraft.savedTargets.v1"
    private let shareDirKey = "dropcraft.shareDir.v1"
    private let hostPortKey = "dropcraft.hostPort.v1"

    init() {
        let defaultShare = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("DropCraftShare", isDirectory: true).path
        self.shareDir = UserDefaults.standard.string(forKey: shareDirKey) ?? defaultShare
        let savedPort = UserDefaults.standard.integer(forKey: hostPortKey)
        self.hostPort = (1...65535).contains(savedPort) ? UInt16(savedPort) : DROPCRAFT_DEFAULT_PORT
        self.hostPin = Self.generateRandomPin()
        loadSavedTargets()
        refreshNetwork()
        refreshLaunchAtLoginStatus()
        mountManager.updateTrackedTargets(savedTargets)
        remoteClient.onShareInfoLoaded = { [weak self] targetId, info in
            self?.updateFriendlyTargetName(targetId: targetId, info: info)
        }
    }

    var shareFolderName: String {
        let name = URL(fileURLWithPath: shareDir).lastPathComponent
        return name.isEmpty ? shareDir : name
    }

    var smartToken: String {
        if let liveUrl = hostRunner.liveInfo?.oneClickUrl, !liveUrl.isEmpty {
            return liveUrl
        }
        return ConnectionStringParser.buildSmartToken(
            lanIP: lanIP,
            tailscaleIP: tailscaleIP,
            port: hostPort,
            pin: hostPin
        ) ?? "http://127.0.0.1:\(hostPort)/?pin=\(hostPin)"
    }

    var webdavUrl: String {
        if let liveDav = hostRunner.liveInfo?.webdavUrl, !liveDav.isEmpty {
            return liveDav
        }
        let primaryHost = lanIP ?? tailscaleIP ?? "127.0.0.1"
        return ConnectionStringParser.buildWebDAVUrl(host: primaryHost, port: hostPort, pin: hostPin)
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
        toast("已刷新 6 位访问码")
    }

    func updatePort(_ rawText: String) -> Bool {
        let clean = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = UInt16(clean), parsed >= 1024 else {
            toast("⚠️ 请输入 1024~65535 之间的纯数字端口")
            return false
        }
        hostPort = parsed
        UserDefaults.standard.set(Int(parsed), forKey: hostPortKey)
        if hostRunner.isRunning {
            hostRunner.start(shareDir: shareDir, port: hostPort, pin: hostPin)
        }
        toast("已更新服务端口为 \(parsed)")
        return true
    }

    func chooseShareDirectory() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "选择共享文件夹"
        if panel.runModal() == .OK, let url = panel.url {
            shareDir = url.path
            UserDefaults.standard.set(shareDir, forKey: shareDirKey)
            if hostRunner.isRunning {
                hostRunner.start(shareDir: shareDir, port: hostPort, pin: hostPin)
            }
            toast("已切换共享文件夹：\(url.lastPathComponent)")
        }
    }

    func toggleHosting() {
        if hostRunner.isRunning {
            hostRunner.stop()
            toast("已停止文件夹共享")
        } else {
            refreshNetwork()
            if !FileManager.default.fileExists(atPath: shareDir) {
                try? FileManager.default.createDirectory(atPath: shareDir, withIntermediateDirectories: true)
            }
            hostRunner.start(shareDir: shareDir, port: hostPort, pin: hostPin)
            toast("已开启文件夹共享")
        }
    }

    nonisolated static func launchAgentPlistURL() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("LaunchAgents", isDirectory: true)
            .appendingPathComponent("io.github.mofinnear.dropcraft.plist")
    }

    func refreshLaunchAtLoginStatus() {
        launchAtLoginEnabled = FileManager.default.fileExists(atPath: Self.launchAgentPlistURL().path)
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        let plistURL = Self.launchAgentPlistURL()
        let label = "io.github.mofinnear.dropcraft"
        let uid = String(getuid())

        if enabled {
            let execPath = Bundle.main.executablePath ?? "/Applications/DropCraft.app/Contents/MacOS/DropCraft"
            let escapedExec = execPath
                .replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
            let plist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
              <key>Label</key>
              <string>\(label)</string>
              <key>ProgramArguments</key>
              <array>
                <string>\(escapedExec)</string>
              </array>
              <key>RunAtLoad</key>
              <true/>
              <key>KeepAlive</key>
              <dict>
                <key>Crashed</key>
                <true/>
              </dict>
            </dict>
            </plist>
            """
            do {
                try FileManager.default.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try plist.write(to: plistURL, atomically: true, encoding: .utf8)
                Self.runLaunchctl(args: ["bootout", "gui/\(uid)", plistURL.path])
                Self.runLaunchctl(args: ["bootstrap", "gui/\(uid)", plistURL.path])
                launchAtLoginEnabled = true
                toast("已开启开机自动启动")
            } catch {
                refreshLaunchAtLoginStatus()
                toast("⚠️ 开启开机自启失败：\(DropCraftErrorTranslator.friendly(error))")
            }
        } else {
            Self.runLaunchctl(args: ["bootout", "gui/\(uid)", plistURL.path])
            if FileManager.default.fileExists(atPath: plistURL.path) {
                do {
                    try FileManager.default.removeItem(at: plistURL)
                } catch {
                    refreshLaunchAtLoginStatus()
                    toast("⚠️ 关闭开机自启失败：\(DropCraftErrorTranslator.friendly(error))")
                    return
                }
            }
            launchAtLoginEnabled = false
            toast("已关闭开机自动启动")
        }
    }

    private static func runLaunchctl(args: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try? p.run()
        p.waitUntilExit()
    }

    func copySmartToken() {
        refreshNetwork()
        Self.copyToPasteboard(smartToken)
        toast("已复制，发给对方粘贴即可")
    }

    func pasteAndOpen() {
        var raw = tokenInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.isEmpty {
            if let clip = NSPasteboard.general.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !clip.isEmpty {
                raw = clip
                tokenInput = clip
            } else {
                toast("⚠️ 剪贴板为空，请先复制对方发来的连接口令")
                return
            }
        }

        guard let parsed = ConnectionStringParser.parse(raw), !parsed.host.isEmpty else {
            toast("⚠️ 连接口令格式无效，请检查后重试")
            return
        }
        guard let pin = parsed.pin?.trimmingCharacters(in: .whitespacesAndNewlines), !pin.isEmpty else {
            toast("⚠️ 连接口令中缺少访问码，请重新复制完整口令")
            return
        }

        let port = parsed.port ?? DROPCRAFT_DEFAULT_PORT
        let host = parsed.host
        let target: SavedMountTarget
        if let idx = savedTargets.firstIndex(where: { $0.primaryHost == host && $0.port == port }) {
            var existing = savedTargets[idx]
            existing.altHosts = parsed.altHosts
            existing.pin = pin
            existing.autoKeepAlive = true
            savedTargets[idx] = existing
            target = existing
        } else {
            target = SavedMountTarget(
                name: "对方文件夹 (\(host))",
                primaryHost: host,
                altHosts: parsed.altHosts,
                port: port,
                pin: pin,
                autoKeepAlive: true
            )
            savedTargets.insert(target, at: 0)
        }
        saveTargets()
        mountManager.updateTrackedTargets(savedTargets)
        mountManager.mount(target: target, forceRemount: true)
        remoteClient.connect(hosts: target.allHosts, port: target.port, pin: target.pin, targetId: target.id)
        tokenInput = ""
        toast("正在打开对方文件夹…")
    }

    func openTargetInFinder(_ target: SavedMountTarget) {
        if let st = mountManager.mountedStates[target.id], st.isMounted {
            NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: st.mountPoint)
        } else {
            mountManager.mount(target: target, forceRemount: false, openInFinder: true)
            toast("正在访达中打开…")
        }
    }

    func openTargetWorkspace(_ target: SavedMountTarget) {
        remoteClient.connect(hosts: target.allHosts, port: target.port, pin: target.pin, targetId: target.id)
    }

    func disconnectTarget(_ target: SavedMountTarget) {
        mountManager.unmount(target: target)
        if remoteClient.activeTargetId == target.id {
            remoteClient.disconnect()
        }
        toast("已断开「\(target.name)」")
    }

    func removeTarget(_ target: SavedMountTarget) {
        mountManager.unmount(target: target)
        if remoteClient.activeTargetId == target.id {
            remoteClient.disconnect()
        }
        savedTargets.removeAll { $0.id == target.id }
        saveTargets()
        mountManager.updateTrackedTargets(savedTargets)
    }

    private func updateFriendlyTargetName(targetId: UUID, info: ShareInfoPayload) {
        guard let idx = savedTargets.firstIndex(where: { $0.id == targetId }) else { return }
        let friendly = "\(info.shareName) · \(info.hostName)"
        if savedTargets[idx].name != friendly {
            savedTargets[idx].name = friendly
            saveTargets()
            mountManager.updateTrackedTargets(savedTargets)
        }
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

// MARK: - SwiftUI Root View (v1.1.0 Minimalist Edition)

struct DropCraftRootView: View {
    @ObservedObject var store: DropCraftStore
    @ObservedObject var hostRunner: HostRunner
    @ObservedObject var mountManager: MountManager
    @ObservedObject var remoteClient: RemoteWorkspaceClient

    @State private var showSettingsSheet: Bool = false
    @State private var showHelpSheet: Bool = false
    @State private var showNewFolderSheet: Bool = false
    @State private var newFolderName: String = ""
    @State private var portInput: String = ""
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
        .frame(minWidth: 780, minHeight: 580)
        .sheet(isPresented: $showSettingsSheet) {
            settingsSheetView
        }
        .sheet(isPresented: $showHelpSheet) {
            helpSheetView
        }
        .sheet(isPresented: $showNewFolderSheet) {
            VStack(spacing: 14) {
                Text("新建文件夹").font(.headline)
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
        HStack(spacing: 12) {
            HStack(spacing: 8) {
                if let icns = Bundle.main.url(forResource: "DropCraft", withExtension: "icns"),
                   let img = NSImage(contentsOf: icns) {
                    Image(nsImage: img).resizable().frame(width: 24, height: 24)
                }
                Text("DropCraft")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(.white)
                Text("v\(DROPCRAFT_VERSION)")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.white.opacity(0.48))
            }

            Spacer()

            HStack(spacing: 4) {
                modeTab("共享本机文件夹", active: store.mainTab == 0) {
                    store.mainTab = 0
                    store.refreshNetwork()
                }
                modeTab("打开对方文件夹", active: store.mainTab == 1) {
                    store.mainTab = 1
                }
            }
            .padding(3)
            .background(bgInput)
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).stroke(strokeInput, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))

            Spacer()

            let activeMountCount = mountManager.mountedStates.values.filter(\.isMounted).count
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(hostRunner.isRunning ? Color.green : Color.white.opacity(0.25))
                        .frame(width: 7, height: 7)
                    Text(hostRunner.isRunning ? "共享在线" : "未开启共享")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(.white.opacity(0.85))
                    if activeMountCount > 0 {
                        Text("· \(activeMountCount) 个已打开")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundColor(accent)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(bgElevated.opacity(0.75))
                .clipShape(Capsule())

                Button {
                    showHelpSheet = true
                } label: {
                    Image(systemName: "questionmark")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundColor(.white.opacity(0.82))
                        .frame(width: 28, height: 28)
                        .background(bgElevated.opacity(0.85))
                        .overlay(Circle().stroke(strokeInput, lineWidth: 1))
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
                .help("常见问题")

                Button {
                    portInput = String(store.hostPort)
                    store.refreshNetwork()
                    store.refreshLaunchAtLoginStatus()
                    showSettingsSheet = true
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 13.5, weight: .medium))
                        .foregroundColor(.white.opacity(0.82))
                        .frame(width: 28, height: 28)
                        .background(bgElevated.opacity(0.85))
                        .overlay(Circle().stroke(strokeInput, lineWidth: 1))
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
                .help("设置与诊断")
            }
        }
        .padding(.horizontal, 18)
        .frame(height: 52)
        .background(bgChrome)
    }

    @ViewBuilder
    private func modeTab(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .padding(.horizontal, 14)
                .padding(.vertical, 6)
                .background(active ? accent : Color.clear)
                .foregroundColor(active ? Color.black : Color.white.opacity(0.74))
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    // MARK: Tab 0 - 共享本机文件夹（极简居中单卡片）

    private var hostShareDashboard: some View {
        VStack {
            Spacer()

            darkCard {
                VStack(spacing: 22) {
                    // 1. 共享文件夹选择行
                    HStack(spacing: 12) {
                        Image(systemName: "folder.fill")
                            .font(.system(size: 26))
                            .foregroundColor(accent)

                        VStack(alignment: .leading, spacing: 3) {
                            Text(store.shareFolderName)
                                .font(.system(size: 16, weight: .bold))
                                .foregroundColor(.white)
                                .lineLimit(1)
                            Text("对方仅能访问此文件夹")
                                .font(.system(size: 12))
                                .foregroundColor(.white.opacity(0.55))
                        }

                        Spacer()

                        Button("更换文件夹") {
                            store.chooseShareDirectory()
                        }
                        .buttonStyle(DarkPillButton(accent: false))
                    }
                    .padding(14)
                    .background(bgInput)
                    .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(strokeInput, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

                    // 2. 大字 6 位访问码 + 小刷新图标
                    VStack(spacing: 6) {
                        Text("6 位访问码")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(.white.opacity(0.55))

                        HStack(spacing: 10) {
                            Text(store.hostPin)
                                .font(.system(size: 36, weight: .bold, design: .monospaced))
                                .tracking(4)
                                .foregroundColor(accent)
                                .textSelection(.enabled)

                            Button {
                                store.regeneratePin()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundColor(.white.opacity(0.72))
                                    .frame(width: 30, height: 30)
                                    .background(Color.white.opacity(0.08))
                                    .clipShape(Circle())
                            }
                            .buttonStyle(.plain)
                            .help("更换访问码")
                        }
                    }
                    .padding(.vertical, 4)

                    // 3. 双主按钮
                    HStack(spacing: 10) {
                        Button {
                            store.toggleHosting()
                        } label: {
                            Text(hostRunner.isRunning ? "停止共享" : "开启文件夹共享")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 4)
                        }
                        .buttonStyle(DarkPillButton(accent: !hostRunner.isRunning))

                        Button {
                            store.copySmartToken()
                        } label: {
                            Text("复制连接口令")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 4)
                        }
                        .buttonStyle(DarkPillButton(accent: hostRunner.isRunning))
                    }
                }
                .padding(8)
            }
            .frame(maxWidth: 480)

            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    // MARK: Tab 1 - 打开对方文件夹（居中简洁布局）

    private var mountAndWorkbenchDashboard: some View {
        VStack(spacing: 14) {
            // 顶部极简单输入框 + 粘贴并打开主按钮
            darkCard {
                HStack(spacing: 10) {
                    TextField("粘贴对方发来的连接口令", text: $store.tokenInput)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(bgInput)
                        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(strokeInput, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .onSubmit {
                            store.pasteAndOpen()
                        }

                    Button {
                        store.pasteAndOpen()
                    } label: {
                        Text("粘贴并打开")
                            .padding(.horizontal, 6)
                            .padding(.vertical, 3)
                    }
                    .buttonStyle(DarkPillButton(accent: true))
                }
            }
            .frame(maxWidth: 880)

            // 已连接的远端文件夹列表
            if !store.savedTargets.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(store.savedTargets) { target in
                        remoteTargetRow(target)
                    }
                }
                .frame(maxWidth: 880)
            }

            // 选中后的极简拖拽传文件 + 实时留言板工作区
            if remoteClient.isConnected {
                VStack(spacing: 0) {
                    HStack(spacing: 10) {
                        Circle().fill(Color.green).frame(width: 7, height: 7)
                        Text(remoteClient.shareInfo.map { "\($0.shareName) · \($0.hostName)" } ?? "对方共享文件夹")
                            .font(.system(size: 13, weight: .bold))
                        if !remoteClient.uploadStatus.isEmpty {
                            Text(remoteClient.uploadStatus)
                                .font(.system(size: 11.5))
                                .foregroundColor(accent)
                        }
                        Spacer()
                        Button("断开") {
                            remoteClient.disconnect()
                        }
                        .buttonStyle(DarkPillButton(accent: false))
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 9)
                    .background(bgChrome)

                    Rectangle().fill(strokeSubtle).frame(height: 1)

                    HStack(spacing: 0) {
                        remoteFilesPane
                        Rectangle().fill(strokeSubtle).frame(width: 1)
                        remoteMessagesPane
                            .frame(width: 310)
                    }
                }
                .background(bgElevated.opacity(0.65))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(strokeSubtle, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .frame(maxWidth: 980, maxHeight: .infinity)
            } else {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "folder.badge.person.crop")
                        .font(.system(size: 38))
                        .foregroundColor(accent.opacity(0.8))
                    Text(store.savedTargets.isEmpty
                         ? "复制对方发来的连接口令，点击「粘贴并打开」"
                         : "点击上方文件夹的「传文件/发消息」即可开始协作")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(.white.opacity(0.85))
                    if remoteClient.statusMessage != "未连接" && remoteClient.statusMessage != "已断开" {
                        Text(remoteClient.statusMessage)
                            .font(.system(size: 12))
                            .foregroundColor(.white.opacity(0.55))
                    }
                    Spacer()
                }
                .frame(maxWidth: 880, maxHeight: .infinity)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 16)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private func remoteTargetRow(_ target: SavedMountTarget) -> some View {
        let mstate = mountManager.mountedStates[target.id]
        let isMounted = mstate?.isMounted ?? false
        let isWorkspaceOpen = remoteClient.isConnected && remoteClient.activeTargetId == target.id
        let isOnline = isMounted || isWorkspaceOpen

        HStack(spacing: 10) {
            Circle()
                .fill(isOnline ? Color.green : Color.white.opacity(0.28))
                .frame(width: 8, height: 8)

            VStack(alignment: .leading, spacing: 2) {
                Text(target.name)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(.white)
                    .lineLimit(1)
                Text(isMounted && isWorkspaceOpen ? "在线 · 已在访达挂载" :
                     isMounted ? "在线 · 已在访达挂载" :
                     isWorkspaceOpen ? "在线 · 工作台已连接" : "已断开")
                    .font(.system(size: 11))
                    .foregroundColor(isOnline ? accent : .white.opacity(0.5))
            }

            Spacer()

            Button("在访达打开") {
                store.openTargetInFinder(target)
            }
            .buttonStyle(DarkPillButton(accent: false))

            Button("传文件/发消息") {
                store.openTargetWorkspace(target)
            }
            .buttonStyle(DarkPillButton(accent: !isWorkspaceOpen))

            if isOnline {
                Button("断开") {
                    store.disconnectTarget(target)
                }
                .buttonStyle(DarkPillButton(accent: false))
            }

            Button {
                store.removeTarget(target)
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.white.opacity(0.45))
                    .frame(width: 24, height: 24)
            }
            .buttonStyle(.plain)
            .help("从列表移除")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(bgElevated)
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(strokeSubtle, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    // MARK: Remote Files & Messages Panes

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
            .background(bgChrome.opacity(0.45))

            ScrollView {
                LazyVStack(spacing: 5) {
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

                    if remoteClient.entries.isEmpty {
                        VStack(spacing: 6) {
                            Image(systemName: "arrow.down.doc")
                                .font(.system(size: 24))
                                .foregroundColor(accent.opacity(0.7))
                            Text("拖拽文件到这里即可传给对方")
                                .font(.system(size: 12.5))
                                .foregroundColor(.white.opacity(0.55))
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 48)
                    } else {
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
                                                store.toast(ok ? "已保存到 \(dst.lastPathComponent)" : "下载失败：\(msg)")
                                            }
                                        }
                                    }
                                    .buttonStyle(DarkPillButton(accent: false))
                                }
                                Button("删除") {
                                    remoteClient.deleteEntry(path: entry.path)
                                }
                                .buttonStyle(DarkPillButton(accent: false))
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .background(bgElevated.opacity(0.5))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                            .contentShape(Rectangle())
                            .onTapGesture {
                                if entry.isDir {
                                    remoteClient.refreshFiles(dir: entry.path)
                                }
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
                Text("💬 实时留言板")
                    .font(.system(size: 12.5, weight: .bold))
                Spacer()
                Button("刷新") { remoteClient.refreshMessages() }
                    .buttonStyle(DarkPillButton(accent: false))
            }
            .padding(10)
            .background(bgChrome.opacity(0.45))

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    if remoteClient.messages.isEmpty {
                        Text("暂无留言，发一条文字或代码片段试试")
                            .font(.system(size: 12))
                            .foregroundColor(.white.opacity(0.45))
                            .frame(maxWidth: .infinity, alignment: .center)
                            .padding(.vertical, 32)
                    } else {
                        ForEach(remoteClient.messages) { msg in
                            VStack(alignment: .leading, spacing: 5) {
                                HStack {
                                    Text(msg.sender)
                                        .font(.system(size: 11, weight: .bold))
                                        .foregroundColor(accent)
                                    Spacer()
                                    Button("复制") {
                                        DropCraftStore.copyToPasteboard(msg.content)
                                        store.toast("已复制留言内容")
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

    // MARK: Settings Sheet (⚙️ 设置)

    // MARK: Help Sheet (?)
    private var helpSheetView: some View {
        VStack(spacing: 0) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "questionmark.circle.fill").foregroundColor(accent)
                    Text("常见问题与小贴士")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(.white)
                }
                Spacer()
                Button("知道了") { showHelpSheet = false }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(.black)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5)
                    .background(accent)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
            .background(bgChrome)

            Rectangle().fill(strokeSubtle).frame(height: 1)

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    helpCard(
                        icon: "lock.shield",
                        title: "对方能看到我电脑里的其他文件吗？",
                        body: "不能。DropCraft 严格锁定在你选定的这一个共享文件夹内，电脑里其他任何盘符或目录都完全不可见。"
                    )
                    helpCard(
                        icon: "arrow.triangle.2.circlepath",
                        title: "电脑休眠或切网后掉盘了怎么办？",
                        body: "无需手动重连。DropCraft 采用防掉线连接并在后台自动保活，休眠唤醒或切网后会自动静默恢复，不再卡死访达。"
                    )
                    helpCard(
                        icon: "wifi.exclamationmark",
                        title: "连不上对方文件夹怎么办？",
                        body: "请确认对方已点击「开启文件夹共享」，且双方在同一局域网或已开启 Tailscale 等组网工具。若开了代理软件，请在代理软件中把局域网和组网设备设为直连即可。"
                    )
                    helpCard(
                        icon: "power",
                        title: "人不在家，电脑重启后怎么自动恢复共享？",
                        body: "点右上角「⚙️ 设置」打开「开机自动启动」，重启后自动在后台恢复共享文件夹。"
                    )
                }
                .padding(20)
            }
        }
        .frame(width: 480, height: 420)
        .background(bgCanvas)
        .preferredColorScheme(.dark)
    }

    private func helpCard(icon: String, title: String, body: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(accent)
                .frame(width: 24, height: 24)
                .background(accent.opacity(0.14))
                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(.white)
                Text(body)
                    .font(.system(size: 11.5))
                    .foregroundColor(.white.opacity(0.68))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(bgChrome)
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(strokeSubtle, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var settingsSheetView: some View {
        VStack(spacing: 0) {
            HStack {
                Text("设置与高级网络")
                    .font(.system(size: 15, weight: .bold))
                Spacer()
                Button("完成") {
                    showSettingsSheet = false
                }
                .buttonStyle(DarkPillButton(accent: true))
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 14)
            .background(bgChrome)

            Rectangle().fill(strokeSubtle).frame(height: 1)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    // 安全说明
                    darkCard {
                        HStack(spacing: 10) {
                            Image(systemName: "lock.shield.fill")
                                .font(.system(size: 18))
                                .foregroundColor(accent)
                            Text("仅开放选定的单个文件夹，电脑其他位置完全不可见。")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundColor(.white.opacity(0.9))
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    // 常规设置
                    darkCard {
                        Toggle(isOn: Binding(
                            get: { store.launchAtLoginEnabled },
                            set: { store.setLaunchAtLogin($0) }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("开机自动启动")
                                    .font(.system(size: 13, weight: .bold))
                                Text("登录电脑后自动在后台启动 DropCraft")
                                    .font(.system(size: 11.5))
                                    .foregroundColor(.white.opacity(0.58))
                            }
                        }
                        .toggleStyle(.switch)
                    }

                    // 高级网络与挂载
                    darkCard {
                        VStack(alignment: .leading, spacing: 11) {
                            HStack {
                                Text("高级网络与挂载")
                                    .font(.system(size: 13, weight: .bold))
                                Spacer()
                                if hostRunner.isRunning {
                                    Button("在浏览器打开") {
                                        if let url = URL(string: "http://127.0.0.1:\(store.hostPort)/") {
                                            NSWorkspace.shared.open(url)
                                        }
                                    }
                                    .buttonStyle(DarkPillButton(accent: false))
                                }
                                Button("刷新网卡") {
                                    store.refreshNetwork()
                                    store.toast("已刷新本机网络地址")
                                }
                                .buttonStyle(DarkPillButton(accent: false))
                            }

                            HStack(spacing: 10) {
                                Text("服务端口")
                                    .font(.system(size: 12))
                                    .foregroundColor(.white.opacity(0.72))
                                TextField("17910", text: $portInput)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12.5, design: .monospaced))
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 6)
                                    .frame(width: 100)
                                    .background(bgInput)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(strokeInput, lineWidth: 1))
                                    .clipShape(RoundedRectangle(cornerRadius: 7))
                                    .onChange(of: portInput) { newVal in
                                        let filtered = newVal.filter(\.isNumber)
                                        if filtered != newVal {
                                            portInput = filtered
                                        }
                                    }
                                    .onSubmit {
                                        _ = store.updatePort(portInput)
                                    }
                                Button("应用端口") {
                                    _ = store.updatePort(portInput)
                                }
                                .buttonStyle(DarkPillButton(accent: false))
                                Spacer()
                            }

                            endpointRow(label: "完整自动选路口令", value: store.smartToken)
                            endpointRow(label: "WebDAV 挂载地址（Finder ⌘K / Windows 映射驱动器）", value: store.webdavUrl)

                            if let lan = store.lanIP {
                                endpointRow(label: "局域网直连地址", value: "http://\(lan):\(store.hostPort)/?pin=\(store.hostPin)")
                            }
                            if let ts = store.tailscaleIP {
                                endpointRow(label: "Tailscale 异地直连地址", value: "http://\(ts):\(store.hostPort)/?pin=\(store.hostPin)")
                            }

                            if store.hasTunProxy {
                                HStack(spacing: 10) {
                                    Text("检测到本机开启了代理软件，如跨设备连接变慢可复制直连规则：")
                                        .font(.system(size: 11.5))
                                        .foregroundColor(.yellow.opacity(0.88))
                                    Spacer()
                                    Button("复制直连规则") {
                                        DropCraftStore.copyToPasteboard(DropCraftStore.clashDirectRulesSnippet)
                                        store.toast("已复制代理直连规则")
                                    }
                                    .buttonStyle(DarkPillButton(accent: false))
                                }
                            }
                        }
                    }

                    // 运行诊断日志
                    darkCard {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text("运行诊断日志 (dropcraft-agent)")
                                    .font(.system(size: 13, weight: .bold))
                                Spacer()
                                Text(hostRunner.statusMessage)
                                    .font(.system(size: 11))
                                    .foregroundColor(.white.opacity(0.55))
                                if !hostRunner.logs.isEmpty {
                                    Button("复制日志") {
                                        DropCraftStore.copyToPasteboard(hostRunner.logs.joined(separator: "\n"))
                                        store.toast("已复制运行日志")
                                    }
                                    .buttonStyle(DarkPillButton(accent: false))
                                }
                            }

                            ScrollView {
                                LazyVStack(alignment: .leading, spacing: 4) {
                                    if hostRunner.logs.isEmpty {
                                        Text("尚未开启共享服务…")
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
                            .frame(height: 180)
                            .padding(8)
                            .background(bgInput)
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(strokeInput, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }
                .padding(18)
            }
        }
        .frame(width: 580, height: 560)
        .background(bgCanvas)
        .preferredColorScheme(.dark)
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
                store.toast("已复制到剪贴板")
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
            .font(.system(size: 12, weight: .semibold))
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(accent ? Color(red: 0.13, green: 0.78, blue: 0.85) : Color.white.opacity(0.08))
            .foregroundColor(accent ? Color.black : Color.white)
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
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
        .defaultSize(width: 900, height: 640)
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
        // 0. Version & plain numeric port formatting
        guard DROPCRAFT_VERSION == "1.2.2",
              String(DROPCRAFT_DEFAULT_PORT) == "17910",
              DropCraftStore.launchAgentPlistURL().lastPathComponent == "io.github.mofinnear.dropcraft.plist" else {
            fputs("FAIL: version, port, or launchAgent plist path mismatch\n", stderr)
            exit(1)
        }

        // 0.1 RFC 3986 encoding, mount folder sanitization, and Chinese error translation
        guard ConnectionStringParser.encodeRFC3986("a&b+c=d@e:#f") == "a%26b%2Bc%3Dd%40e%3A%23f",
              MountManager.safeMountFolderName(name: "..", fallbackHost: "192.168.1.88") == "192.168.1.88",
              MountManager.safeMountFolderName(name: ".", fallbackHost: "..") == "DropCraftShare",
              DropCraftErrorTranslator.friendly(URLError(.cannotConnectToHost)).contains("无法连接") else {
            fputs("FAIL: RFC3986 encoding, mount folder sanitization, or error translation mismatch\n", stderr)
            exit(1)
        }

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

        // 4. Verify runProcessSync timeout protection
        let sleepRes = MountManager.runProcessSync("/bin/sleep", args: ["5"], timeout: 0.25)
        guard sleepRes.code == -1 else {
            fputs("FAIL: runProcessSync timeout should fail with code -1, got \(sleepRes.code)\n", stderr)
            exit(1)
        }

        // 5. Verify bundled dropcraft-agent if running inside .app bundle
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

        print("SELF-TEST PASS: version=\(DROPCRAFT_VERSION), token_parse=ok, webdav_url_parse=ok, nic_filter=ok, json_models=ok, agent=\(agentStatus)")
    }
}
