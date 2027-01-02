import Foundation

@MainActor
final class RemoteWorkspaceClient: ObservableObject {
    @Published var isConnected: Bool = false
    @Published var activeTargetId: UUID? = nil
    @Published var activeHost: String = ""
    @Published var activePort: UInt16 = DROPCRAFT_DEFAULT_PORT
    @Published var activePin: String = ""
    @Published var shareInfo: ShareInfoPayload? = nil
    @Published var currentDir: String = ""
    @Published var entries: [RemoteFileEntry] = []
    @Published var messages: [DropMessage] = []
    @Published var statusMessage: String = "未连接"
    @Published var uploadStatus: String = ""

    var onShareInfoLoaded: ((UUID, ShareInfoPayload) -> Void)?

    private var wsTask: URLSessionWebSocketTask?
    private var reconnectWork: DispatchWorkItem?
    private var candidateHosts: [String] = []

    func connect(hosts: [String], port: UInt16, pin: String, targetId: UUID? = nil) {
        disconnect()
        candidateHosts = hosts
        activeTargetId = targetId
        activePort = port
        activePin = pin
        statusMessage = "正在连接对方文件夹…"

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let reachable = MountManager.probeReachableHostSync(hosts: hosts, port: port)
            Task { @MainActor in
                guard let self else { return }
                guard let best = reachable else {
                    self.activeTargetId = nil
                    self.statusMessage = "连接失败：对方未开启共享或网络不可达"
                    return
                }
                self.activeHost = best
                self.verifyAndStart(host: best, port: port, pin: pin)
            }
        }
    }

    func disconnect() {
        reconnectWork?.cancel()
        reconnectWork = nil
        wsTask?.cancel(with: .goingAway, reason: nil)
        wsTask = nil
        isConnected = false
        activeTargetId = nil
        shareInfo = nil
        entries = []
        messages = []
        statusMessage = "已断开"
    }

    private func verifyAndStart(host: String, port: UInt16, pin: String) {
        guard let url = URL(string: "http://\(host):\(port)/api/info") else { return }
        var req = URLRequest(url: url)
        req.setValue(pin, forHTTPHeaderField: "X-DropCraft-Pin")
        req.timeoutInterval = 4

        URLSession.shared.dataTask(with: req) { [weak self] data, resp, err in
            Task { @MainActor in
                guard let self else { return }
                if let err {
                    self.statusMessage = "连接出错: \(err.localizedDescription)"
                    return
                }
                guard let http = resp as? HTTPURLResponse else { return }
                if http.statusCode != 200 {
                    let msg = data.flatMap { String(data: $0, encoding: .utf8) } ?? "HTTP \(http.statusCode)"
                    self.statusMessage = "访问码校验未通过：\(msg)"
                    return
                }
                if let data, let info = try? JSONDecoder().decode(ShareInfoPayload.self, from: data) {
                    self.shareInfo = info
                    if let tid = self.activeTargetId {
                        self.onShareInfoLoaded?(tid, info)
                    }
                }
                self.isConnected = true
                self.statusMessage = "已连接"
                self.refreshFiles(dir: "")
                self.refreshMessages()
                self.openWebSocket()
            }
        }.resume()
    }

    func refreshFiles(dir: String? = nil) {
        let targetDir = dir ?? currentDir
        guard isConnected,
              let encoded = targetDir.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed),
              let url = URL(string: "http://\(activeHost):\(activePort)/api/files?path=\(encoded)") else { return }
        var req = URLRequest(url: url)
        req.setValue(activePin, forHTTPHeaderField: "X-DropCraft-Pin")
        URLSession.shared.dataTask(with: req) { [weak self] data, resp, _ in
            guard let data,
                  let http = resp as? HTTPURLResponse,
                  http.statusCode == 200,
                  let payload = try? JSONDecoder().decode(FileListPayload.self, from: data) else { return }
            Task { @MainActor in
                self?.currentDir = payload.currentPath
                self?.entries = payload.entries
            }
        }.resume()
    }

    func refreshMessages() {
        guard isConnected,
              let url = URL(string: "http://\(activeHost):\(activePort)/api/messages") else { return }
        var req = URLRequest(url: url)
        req.setValue(activePin, forHTTPHeaderField: "X-DropCraft-Pin")
        URLSession.shared.dataTask(with: req) { [weak self] data, resp, _ in
            guard let data,
                  let http = resp as? HTTPURLResponse,
                  http.statusCode == 200,
                  let list = try? JSONDecoder().decode([DropMessage].self, from: data) else { return }
            Task { @MainActor in
                self?.messages = list
            }
        }.resume()
    }

    func sendMessage(sender: String, kind: String, content: String) {
        let clean = content.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isConnected, !clean.isEmpty,
              let url = URL(string: "http://\(activeHost):\(activePort)/api/messages") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(activePin, forHTTPHeaderField: "X-DropCraft-Pin")
        let body: [String: String] = ["sender": sender, "kind": kind, "content": content]
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        URLSession.shared.dataTask(with: req) { [weak self] _, _, _ in
            Task { @MainActor in self?.refreshMessages() }
        }.resume()
    }

    func createFolder(name: String) {
        let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isConnected, !clean.isEmpty,
              let url = URL(string: "http://\(activeHost):\(activePort)/api/mkdir") else { return }
        let rel = currentDir.isEmpty ? clean : "\(currentDir)/\(clean)"
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(activePin, forHTTPHeaderField: "X-DropCraft-Pin")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["path": rel])
        URLSession.shared.dataTask(with: req) { [weak self] _, _, _ in
            Task { @MainActor in self?.refreshFiles() }
        }.resume()
    }

    func deleteEntry(path: String) {
        guard isConnected,
              let url = URL(string: "http://\(activeHost):\(activePort)/api/delete") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(activePin, forHTTPHeaderField: "X-DropCraft-Pin")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["path": path])
        URLSession.shared.dataTask(with: req) { [weak self] _, _, _ in
            Task { @MainActor in self?.refreshFiles() }
        }.resume()
    }

    func uploadFile(localURL: URL) {
        guard isConnected else { return }
        let rel = currentDir.isEmpty ? localURL.lastPathComponent : "\(currentDir)/\(localURL.lastPathComponent)"
        guard let encoded = rel.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed),
              let url = URL(string: "http://\(activeHost):\(activePort)/api/upload?path=\(encoded)") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "PUT"
        req.setValue(activePin, forHTTPHeaderField: "X-DropCraft-Pin")
        uploadStatus = "正在上传 \(localURL.lastPathComponent)…"
        URLSession.shared.uploadTask(with: req, fromFile: localURL) { [weak self] _, resp, err in
            Task { @MainActor in
                if let err {
                    self?.uploadStatus = "上传失败: \(err.localizedDescription)"
                } else if let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) {
                    self?.uploadStatus = "✅ 已上传 \(localURL.lastPathComponent)"
                    self?.refreshFiles()
                } else {
                    self?.uploadStatus = "上传失败"
                }
            }
        }.resume()
    }

    func downloadFile(remotePath: String, to destinationURL: URL, completion: @escaping (Bool, String) -> Void) {
        guard isConnected,
              let encoded = remotePath.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed),
              let url = URL(string: "http://\(activeHost):\(activePort)/api/download?path=\(encoded)") else {
            completion(false, "未连接")
            return
        }
        var req = URLRequest(url: url)
        req.setValue(activePin, forHTTPHeaderField: "X-DropCraft-Pin")
        URLSession.shared.downloadTask(with: req) { tmpURL, resp, err in
            if let err {
                DispatchQueue.main.async { completion(false, err.localizedDescription) }
                return
            }
            guard let tmpURL, let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                DispatchQueue.main.async { completion(false, "下载失败") }
                return
            }
            do {
                if FileManager.default.fileExists(atPath: destinationURL.path) {
                    try FileManager.default.removeItem(at: destinationURL)
                }
                try FileManager.default.moveItem(at: tmpURL, to: destinationURL)
                DispatchQueue.main.async { completion(true, destinationURL.path) }
            } catch {
                DispatchQueue.main.async { completion(false, error.localizedDescription) }
            }
        }.resume()
    }

    private func openWebSocket() {
        wsTask?.cancel(with: .goingAway, reason: nil)
        guard isConnected,
              let encodedPin = activePin.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed),
              let url = URL(string: "ws://\(activeHost):\(activePort)/ws?pin=\(encodedPin)") else { return }
        let task = URLSession.shared.webSocketTask(with: url)
        wsTask = task
        task.resume()
        receiveLoop(for: task)
    }

    private func receiveLoop(for task: URLSessionWebSocketTask) {
        task.receive { [weak self] res in
            Task { @MainActor in
                guard let self, self.wsTask === task, self.isConnected else { return }
                switch res {
                case .success(let msg):
                    if case .string(let txt) = msg,
                       let data = txt.data(using: .utf8),
                       let ev = try? JSONDecoder().decode(WsBroadcastEvent.self, from: data) {
                        if ev.type == "files_changed" {
                            self.refreshFiles()
                        } else if ev.type == "sync_required" {
                            self.refreshFiles()
                            self.refreshMessages()
                        } else {
                            self.refreshMessages()
                        }
                    }
                    self.receiveLoop(for: task)
                case .failure:
                    let item = DispatchWorkItem { [weak self] in
                        Task { @MainActor in
                            guard let self, self.isConnected else { return }
                            self.openWebSocket()
                        }
                    }
                    self.reconnectWork = item
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.5, execute: item)
                }
            }
        }
    }
}
