import Foundation

@MainActor
final class HostRunner: ObservableObject {
    @Published var isRunning: Bool = false
    @Published var statusMessage: String = "主机待机"
    @Published var logs: [String] = []
    @Published var liveInfo: ShareInfoPayload? = nil

    private var process: Process?
    private var outputPipe: Pipe?
    private var pollTimer: Timer?

    nonisolated static func agentExecutableURL() -> URL? {
        if let mainExec = Bundle.main.executableURL {
            let sibling = mainExec.deletingLastPathComponent().appendingPathComponent("dropcraft-agent")
            if FileManager.default.isExecutableFile(atPath: sibling.path) {
                return sibling
            }
        }
        if let res = Bundle.main.resourceURL {
            let inRes = res.appendingPathComponent("dropcraft-agent")
            if FileManager.default.isExecutableFile(atPath: inRes.path) {
                return inRes
            }
        }
        let fallback = URL(fileURLWithPath: "/usr/local/bin/dropcraft-agent")
        if FileManager.default.isExecutableFile(atPath: fallback.path) {
            return fallback
        }
        return nil
    }

    func start(shareDir: String, port: UInt16, pin: String) {
        stop()
        guard let execURL = Self.agentExecutableURL() else {
            statusMessage = "未找到内置 dropcraft-agent 内核，请重新编译安装包"
            appendLog("❌ 缺少 dropcraft-agent 二进制")
            return
        }

        let proc = Process()
        proc.executableURL = execURL
        proc.arguments = [
            "--dir", shareDir,
            "--port", String(port),
            "--pin", pin,
            "--no-open",
        ]

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe

        pipe.fileHandleForReading.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
            let lines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
            Task { @MainActor in
                for line in lines {
                    self?.appendLog(line)
                }
            }
        }

        proc.terminationHandler = { [weak self] p in
            Task { @MainActor in
                guard let self else { return }
                self.outputPipe?.fileHandleForReading.readabilityHandler = nil
                self.pollTimer?.invalidate()
                self.pollTimer = nil
                if self.isRunning {
                    self.isRunning = false
                    self.liveInfo = nil
                    self.statusMessage = "共享服务已退出 (code \(p.terminationStatus))"
                }
            }
        }

        do {
            try proc.run()
            self.process = proc
            self.outputPipe = pipe
            self.isRunning = true
            self.statusMessage = "正在启动共享服务…"
            self.appendLog("🚀 启动 dropcraft-agent: --dir \(shareDir) --port \(port)")
            startLocalInfoPolling(port: port)
        } catch {
            let friendly = DropCraftErrorTranslator.friendly(error)
            self.statusMessage = "启动失败：\(friendly)"
            self.appendLog("❌ 启动失败: \(friendly)")
        }
    }

    func stop() {
        pollTimer?.invalidate()
        pollTimer = nil
        outputPipe?.fileHandleForReading.readabilityHandler = nil
        if let proc = process, proc.isRunning {
            proc.terminate()
        }
        process = nil
        outputPipe = nil
        isRunning = false
        liveInfo = nil
        statusMessage = "已停止"
    }

    private func startLocalInfoPolling(port: UInt16) {
        pollTimer?.invalidate()
        fetchLocalInfoOnce(port: port)
        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.fetchLocalInfoOnce(port: port)
            }
        }
    }

    private func fetchLocalInfoOnce(port: UInt16) {
        guard isRunning, let url = URL(string: "http://127.0.0.1:\(port)/api/local-info") else { return }
        var req = URLRequest(url: url)
        req.timeoutInterval = 1.5
        URLSession.shared.dataTask(with: req) { [weak self] data, resp, _ in
            guard let data,
                  let http = resp as? HTTPURLResponse,
                  http.statusCode == 200,
                  let info = try? JSONDecoder().decode(ShareInfoPayload.self, from: data) else {
                return
            }
            Task { @MainActor in
                self?.liveInfo = info
                self?.statusMessage = "共享运行中 · 端口 \(port)"
            }
        }.resume()
    }

    private func appendLog(_ line: String) {
        logs.append(line)
        if logs.count > 120 {
            logs.removeFirst(logs.count - 120)
        }
    }
}
