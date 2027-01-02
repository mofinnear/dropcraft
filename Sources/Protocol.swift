import Foundation
import Darwin

let DROPCRAFT_VERSION = "1.2.2"
let DROPCRAFT_DEFAULT_PORT: UInt16 = 17910

// MARK: - API & Workspace Models

struct HealthPayload: Codable {
    var app: String
    var version: String
    var port: UInt16
    var pid: UInt32
    var hostName: String?
    var shareName: String?

    enum CodingKeys: String, CodingKey {
        case app, version, port, pid
        case hostName = "host_name"
        case shareName = "share_name"
    }
}

struct EndpointItem: Codable, Identifiable, Equatable {
    var interface: String
    var ip: String
    var url: String
    var id: String { "\(interface)-\(ip)" }
}

struct ShareInfoPayload: Codable {
    var version: String
    var hostName: String
    var os: String
    var shareName: String
    var sharePathHint: String
    var port: UInt16
    var pin: String
    var hasTunProxy: Bool
    var oneClickUrl: String
    var webdavUrl: String
    var webdavUrlNoCreds: String
    var lanAddresses: [EndpointItem]
    var tailscaleAddresses: [EndpointItem]
}

struct RemoteFileEntry: Codable, Identifiable, Equatable {
    var name: String
    var path: String
    var isDir: Bool
    var size: UInt64
    var modifiedMs: UInt64
    var id: String { path }
}

struct FileListPayload: Codable {
    var currentPath: String
    var entries: [RemoteFileEntry]
}

struct DropMessage: Codable, Identifiable, Equatable {
    var id: String
    var sender: String
    var kind: String
    var content: String
    var timestampMs: UInt64
}

struct WsBroadcastEvent: Codable {
    var type: String
    var message: DropMessage?
    var messageId: String?
    var path: String?
}

// MARK: - Saved Mount Targets

struct SavedMountTarget: Codable, Identifiable, Equatable {
    var id: UUID = UUID()
    var name: String
    var primaryHost: String
    var altHosts: [String]
    var port: UInt16
    var pin: String
    var autoKeepAlive: Bool = true

    var allHosts: [String] {
        var list = [primaryHost]
        for h in altHosts where !h.isEmpty && !list.contains(h) {
            list.append(h)
        }
        return list
    }
}

// MARK: - Smart Connection Token Parser

struct ParsedDropCraftTarget: Equatable {
    var host: String
    var altHosts: [String] = []
    var port: UInt16?
    var pin: String?

    var allHosts: [String] {
        var list = [host]
        for h in altHosts where !h.isEmpty && !list.contains(h) {
            list.append(h)
        }
        return list
    }
}

enum ConnectionStringParser {
    static let rfc3986Unreserved = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))

    static func encodeRFC3986(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) ?? value
    }

    static func buildSmartToken(lanIP: String?, tailscaleIP: String?, port: UInt16, pin: String) -> String? {
        let candidates = [lanIP, tailscaleIP]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard let primary = candidates.first else { return nil }
        let encodedPin = encodeRFC3986(pin)
        let alts = Array(candidates.dropFirst())
        if alts.isEmpty {
            return "http://\(primary):\(port)/?pin=\(encodedPin)"
        }
        return "http://\(primary):\(port)/?pin=\(encodedPin)&alt=\(alts.joined(separator: ","))"
    }

    static func buildWebDAVUrl(host: String, port: UInt16, pin: String) -> String {
        "http://dropcraft:\(encodeRFC3986(pin))@\(host):\(port)/dav/"
    }

    static func parse(_ raw: String) -> ParsedDropCraftTarget? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let tokens = trimmed.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        let firstToken = tokens[0]
        var extractedPin: String? = (tokens.count >= 2 && tokens[1].allSatisfy(\.isNumber)) ? tokens[1] : nil
        var altHosts: [String] = []

        let candidateURL = firstToken.contains("://") ? firstToken : "http://\(firstToken)"
        if let comps = URLComponents(string: candidateURL), let host = comps.host, !host.isEmpty {
            let port = comps.port.map { UInt16($0) }
            if let pass = comps.password, !pass.isEmpty {
                extractedPin = pass
            }
            if let items = comps.queryItems {
                if let qPin = items.first(where: { $0.name.lowercased() == "pin" })?.value, !qPin.isEmpty {
                    extractedPin = qPin
                }
                if let qAlt = items.first(where: { $0.name.lowercased() == "alt" })?.value, !qAlt.isEmpty {
                    altHosts = qAlt
                        .split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty && $0 != host }
                }
            }
            return ParsedDropCraftTarget(host: host, altHosts: altHosts, port: port, pin: extractedPin)
        }

        return ParsedDropCraftTarget(host: firstToken, altHosts: [], port: nil, pin: extractedPin)
    }
}

// MARK: - Local Network Address Detection (Virtual NIC & Clash/TUN Filter)

struct LocalNetworkAddresses {
    var lanIP: String?
    var tailscaleIP: String?
    var hasTunProxy: Bool

    static func isVirtualInterfaceName(_ name: String) -> Bool {
        let lower = name.lowercased()
        let blocked = [
            "meta", "clash", "mihomo", "sing-box", "singbox", "v2ray", "xray",
            "tun", "tap", "utun", "tailscale", "wireguard", "wg", "wintun",
            "wsl", "hyper-v", "vethernet", "vmware", "vmnet", "vbox", "virtual",
            "docker", "podman", "br-", "veth", "cni", "flannel", "calico",
            "zerotier", "zt", "hamachi", "radmin", "npcap", "loopback", "lo",
            "anpi", "awdl", "llw", "bridge", "ap1",
        ]
        return blocked.contains { kw in
            if kw == "lo" || kw == "wg" || kw == "zt" {
                return lower == kw || lower.hasPrefix("\(kw)0") || lower.hasPrefix("\(kw)1")
            }
            return lower.contains(kw)
        }
    }

    static func classify(entries: [(name: String, ip: String)]) -> LocalNetworkAddresses {
        var lanCandidates: [(iface: String, ip: String, rank: Int)] = []
        var tailscaleIP: String? = nil
        var hasTunProxy = false

        for (name, ip) in entries {
            let parts = ip.split(separator: ".").compactMap { Int($0) }
            guard parts.count == 4 else { continue }
            let (a, b) = (parts[0], parts[1])
            let lower = name.lowercased()

            if (a == 198 && (b == 18 || b == 19)) || lower.contains("meta") || lower.contains("clash") || lower.contains("mihomo") {
                hasTunProxy = true
                continue
            }
            if a == 100 && (64...127).contains(b) {
                if tailscaleIP == nil { tailscaleIP = ip }
                continue
            }
            if a == 127 || (a == 169 && b == 254) || a == 0 || a >= 224 {
                continue
            }
            let isRFC1918 = (a == 10) || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168)
            guard isRFC1918, !isVirtualInterfaceName(name) else { continue }

            let rank = (lower == "en0" || lower.contains("wi-fi") || lower.contains("wlan")) ? 0 : (lower.hasPrefix("en") ? 1 : 2)
            lanCandidates.append((name, ip, rank))
        }

        lanCandidates.sort { $0.rank < $1.rank }
        return LocalNetworkAddresses(lanIP: lanCandidates.first?.ip, tailscaleIP: tailscaleIP, hasTunProxy: hasTunProxy)
    }

    static func detect() -> LocalNetworkAddresses {
        var entries: [(String, String)] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr {
            defer { freeifaddrs(ifaddr) }
            var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
            while let cur = ptr {
                let flags = Int32(cur.pointee.ifa_flags)
                if (flags & IFF_UP) != 0,
                   let addr = cur.pointee.ifa_addr,
                   addr.pointee.sa_family == UInt8(AF_INET) {
                    var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &hostname, socklen_t(hostname.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: hostname)
                        let name = String(cString: cur.pointee.ifa_name)
                        entries.append((name, ip))
                    }
                }
                ptr = cur.pointee.ifa_next
            }
        }
        return classify(entries: entries)
    }
}

// MARK: - Human-Friendly Chinese Error Translation

enum DropCraftErrorTranslator {
    static func friendly(_ error: Error) -> String {
        if let urlErr = error as? URLError {
            switch urlErr.code {
            case .timedOut:
                return "连接超时，请检查双方网络是否畅通"
            case .cannotFindHost:
                return "找不到对方电脑，请检查地址是否正确"
            case .cannotConnectToHost:
                return "无法连接对方电脑，请确认对方已开启共享"
            case .networkConnectionLost:
                return "网络连接中断，请稍后重试"
            case .notConnectedToInternet:
                return "当前网络未连接"
            case .cancelled:
                return "操作已取消"
            default:
                break
            }
        }

        let nsErr = error as NSError
        if nsErr.domain == NSCocoaErrorDomain {
            switch nsErr.code {
            case NSFileReadNoPermissionError, NSFileWriteNoPermissionError:
                return "没有文件夹读写权限，请检查系统权限设置"
            case NSFileNoSuchFileError, NSFileReadNoSuchFileError:
                return "找不到指定的文件或文件夹"
            case NSFileWriteFileExistsError:
                return "目标位置已存在同名文件"
            case NSFileWriteOutOfSpaceError:
                return "磁盘空间不足"
            default:
                break
            }
        }

        if nsErr.domain == NSPOSIXErrorDomain {
            switch nsErr.code {
            case Int(EPERM), Int(EACCES):
                return "没有操作权限"
            case Int(ENOENT):
                return "找不到目标文件或程序"
            case Int(ECONNREFUSED):
                return "对方未开启共享或端口未开放"
            case Int(ETIMEDOUT):
                return "连接超时"
            case Int(ENOSPC):
                return "磁盘空间不足"
            default:
                break
            }
        }

        return friendlySystemText(error.localizedDescription)
    }

    static func friendlySystemText(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "发生未知错误，请稍后重试" }
        let lower = trimmed.lowercased()
        if lower.contains("authentication failed") || lower.contains("unauthorized") {
            return "访问码错误或已失效"
        }
        if lower.contains("timed out") || lower.contains("timeout") {
            return "连接超时，请检查网络或稍后重试"
        }
        if lower.contains("could not connect") || lower.contains("connection refused") || lower.contains("rejected") {
            return "无法连接到对方电脑，请确认对方已开启共享"
        }
        if lower.contains("offline") || lower.contains("network connection was lost") {
            return "网络已断开或连接中断"
        }
        if lower.contains("permission denied") || lower.contains("operation not permitted") {
            return "没有操作权限，请检查系统文件夹权限"
        }
        if lower.contains("no such file") || lower.contains("not found") {
            return "找不到目标文件或目录"
        }
        if lower.contains("already exists") || lower.contains("file exists") {
            return "目标位置已存在同名文件"
        }
        if lower.contains("no space left") {
            return "磁盘空间不足"
        }
        if lower.contains("resource busy") || lower.contains("device busy") {
            return "文件或挂载目录正被占用，请关闭后重试"
        }
        // If already contains CJK characters, keep concise
        if trimmed.unicodeScalars.contains(where: { $0.value >= 0x4E00 && $0.value <= 0x9FFF }) {
            return trimmed
        }
        return "操作未成功，请确认网络和权限设置后重试"
    }
}
