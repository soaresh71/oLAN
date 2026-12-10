import Foundation
import Darwin

// MARK: - IPv4 / sub-redes

struct IPv4: Hashable, Comparable, Codable {
    let value: UInt32

    init(_ value: UInt32) { self.value = value }

    init?(_ s: String) {
        let p = s.split(separator: ".")
        guard p.count == 4 else { return nil }
        var v: UInt32 = 0
        for x in p {
            guard let b = UInt8(x) else { return nil }
            v = (v << 8) | UInt32(b)
        }
        value = v
    }

    var string: String {
        "\((value >> 24) & 255).\((value >> 16) & 255).\((value >> 8) & 255).\(value & 255)"
    }

    static func < (a: IPv4, b: IPv4) -> Bool { a.value < b.value }
}

struct Subnet: Hashable {
    let network: IPv4
    let prefix: Int

    static func maskFor(_ prefix: Int) -> UInt32 {
        prefix <= 0 ? 0 : (prefix >= 32 ? UInt32.max : UInt32.max << UInt32(32 - prefix))
    }

    var mask: UInt32 { Subnet.maskFor(prefix) }

    init(ip: IPv4, prefix: Int) {
        let p = max(0, min(32, prefix))
        self.prefix = p
        self.network = IPv4(ip.value & Subnet.maskFor(p))
    }

    init?(cidr: String) {
        let parts = cidr.trimmingCharacters(in: .whitespaces).split(separator: "/")
        guard parts.count == 2, let ip = IPv4(String(parts[0])), let p = Int(parts[1]), (0...32).contains(p) else { return nil }
        self.init(ip: ip, prefix: p)
    }

    var broadcast: IPv4 { IPv4(network.value | ~mask) }
    var cidr: String { "\(network.string)/\(prefix)" }
    var maskString: String { IPv4(mask).string }
    var hostCount: Int { prefix >= 31 ? (1 << (32 - prefix)) : (1 << (32 - prefix)) - 2 }

    func contains(_ ip: IPv4) -> Bool { (ip.value & mask) == network.value }
    func contains(_ ip: String) -> Bool { IPv4(ip).map { contains($0) } ?? false }

    func hosts(limit: Int = 4096) -> [IPv4] {
        if prefix >= 31 { return prefix == 32 ? [network] : [network, broadcast] }
        var out: [IPv4] = []
        var v = network.value &+ 1
        while v < broadcast.value && out.count < limit {
            out.append(IPv4(v))
            v &+= 1
        }
        return out
    }
}

struct LocalInterface: Identifiable, Hashable {
    var name: String
    var ip: IPv4
    var prefix: Int
    var mac: String?
    var id: String { name + ip.string }
    var subnet: Subnet { Subnet(ip: ip, prefix: prefix) }
}

struct RouteInfo {
    var gateway: String?
    var interface: String?
}

enum ProbeResult {
    case open(Double)
    case closed(Double)
    case timeout
}

// MARK: - Shell

enum Shell {
    static func run(_ path: String, _ args: [String], timeout: Double = 20) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return "" }
        let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        killer.cancel()
        return String(decoding: data, as: UTF8.self)
    }
}

/// Executa `body` em paralelo (threads, não o pool cooperativo) e devolve os resultados pela ordem original.
func parallelMap<T, R>(_ items: [T], concurrency: Int, _ body: @escaping (T) -> R) async -> [R] {
    if items.isEmpty { return [] }
    return await withCheckedContinuation { (cont: CheckedContinuation<[R], Never>) in
        DispatchQueue.global(qos: .userInitiated).async {
            var results = [R?](repeating: nil, count: items.count)
            let lock = NSLock()
            let q = OperationQueue()
            q.maxConcurrentOperationCount = concurrency
            for (i, item) in items.enumerated() {
                q.addOperation {
                    let r = body(item)
                    lock.lock()
                    results[i] = r
                    lock.unlock()
                }
            }
            q.waitUntilAllOperationsAreFinished()
            cont.resume(returning: results.map { $0! })
        }
    }
}

// MARK: - Títulos de páginas web

final class InsecureTrustDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

enum WebProbe {
    static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 4
        c.timeoutIntervalForResource = 6
        c.httpMaximumConnectionsPerHost = 2
        return URLSession(configuration: c, delegate: InsecureTrustDelegate(), delegateQueue: nil)
    }()

    static func title(ip: String, port: Int) async -> String? {
        let https = AccessLinks.httpsPorts.contains(port)
        let suffix = (port == 80 || port == 443) ? "" : ":\(port)"
        guard let url = URL(string: "\(https ? "https" : "http")://\(ip)\(suffix)/") else { return nil }
        var req = URLRequest(url: url)
        req.setValue("Mozilla/5.0 (Macintosh) oLAN", forHTTPHeaderField: "User-Agent")
        guard let (data, resp) = try? await session.data(for: req) else { return nil }
        let html = String(decoding: data.prefix(60_000), as: UTF8.self)
        var t: String? = nil
        if let r = html.range(of: "<title[^>]*>", options: [.regularExpression, .caseInsensitive]),
           let e = html.range(of: "</title>", options: .caseInsensitive, range: r.upperBound..<html.endIndex) {
            t = String(html[r.upperBound..<e.lowerBound])
                .replacingOccurrences(of: "&amp;", with: "&")
                .replacingOccurrences(of: "\n", with: " ")
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if (t ?? "").isEmpty, let h = resp as? HTTPURLResponse, let srv = h.value(forHTTPHeaderField: "Server") {
            t = srv
        }
        guard let title = t, !title.isEmpty else { return nil }
        return String(title.prefix(80))
    }
}

// MARK: - Funções de rede

enum NetUtils {

    static func raiseFileLimit() {
        var rl = rlimit()
        if getrlimit(RLIMIT_NOFILE, &rl) == 0 {
            rl.rlim_cur = min(rl.rlim_max, 8192)
            setrlimit(RLIMIT_NOFILE, &rl)
        }
    }

    static func localInterfaces() -> [LocalInterface] {
        var ifap: UnsafeMutablePointer<ifaddrs>? = nil
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(ifap) }
        var v4: [(String, UInt32, UInt32)] = []
        var macs: [String: String] = [:]
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let p = cur {
            let ifa = p.pointee
            cur = ifa.ifa_next
            guard let sa = ifa.ifa_addr else { continue }
            let name = String(cString: ifa.ifa_name)
            let flags = Int32(truncatingIfNeeded: ifa.ifa_flags)
            if sa.pointee.sa_family == sa_family_t(AF_INET) {
                if (flags & IFF_UP) == 0 || (flags & IFF_LOOPBACK) != 0 { continue }
                let ip = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
                var mask: UInt32 = 0
                if let m = ifa.ifa_netmask {
                    mask = m.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
                }
                v4.append((name, ip, mask))
            } else if sa.pointee.sa_family == sa_family_t(AF_LINK) {
                sa.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { sdl in
                    let alen = Int(sdl.pointee.sdl_alen)
                    guard alen == 6 else { return }
                    let nlen = Int(sdl.pointee.sdl_nlen)
                    guard let off = MemoryLayout<sockaddr_dl>.offset(of: \sockaddr_dl.sdl_data) else { return }
                    let raw = UnsafeRawPointer(sdl).advanced(by: off + nlen)
                    let bytes = (0..<6).map { raw.load(fromByteOffset: $0, as: UInt8.self) }
                    macs[name] = bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
                }
            }
        }
        return v4.map { LocalInterface(name: $0.0, ip: IPv4($0.1), prefix: $0.2.nonzeroBitCount, mac: macs[$0.0]) }
    }

    static func defaultRoute() -> RouteInfo {
        let out = Shell.run("/sbin/route", ["-n", "get", "default"], timeout: 5)
        var r = RouteInfo()
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("gateway:") {
                r.gateway = String(t.dropFirst(8)).trimmingCharacters(in: .whitespaces)
            } else if t.hasPrefix("interface:") {
                r.interface = String(t.dropFirst(10)).trimmingCharacters(in: .whitespaces)
            }
        }
        return r
    }

    static func dnsServers() -> [String] {
        let out = Shell.run("/usr/sbin/scutil", ["--dns"], timeout: 5)
        var res: [String] = []
        for line in out.split(separator: "\n") where line.contains("nameserver[") {
            if let idx = line.firstIndex(of: ":") {
                let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                if !res.contains(v) { res.append(v) }
            }
        }
        return res
    }

    static func publicIP() async -> String? {
        guard let url = URL(string: "https://api.ipify.org") else { return nil }
        let req = URLRequest(url: url, timeoutInterval: 5)
        guard let (data, _) = try? await URLSession.shared.data(for: req) else { return nil }
        let s = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return IPv4(s) != nil ? s : nil
    }

    static func sockaddrIn(_ ip: String, _ port: Int) -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = in_port_t(UInt16(truncatingIfNeeded: port).bigEndian)
        _ = inet_pton(AF_INET, ip, &a.sin_addr)
        return a
    }

    static func elapsed(_ t: DispatchTime) -> Double {
        Double(DispatchTime.now().uptimeNanoseconds - t.uptimeNanoseconds) / 1_000_000
    }

    /// Ligação TCP não bloqueante. "closed" (RST) também prova que o equipamento existe.
    static func tcpProbe(_ ip: String, port: Int, timeoutMs: Int, banner: Bool = false) -> (ProbeResult, String?) {
        guard IPv4(ip) != nil else { return (.timeout, nil) }
        var addr = sockaddrIn(ip, port)
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return (.timeout, nil) }
        defer { close(fd) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let start = DispatchTime.now()
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc != 0 {
            let e = errno
            if e == ECONNREFUSED { return (.closed(elapsed(start)), nil) }
            if e != EINPROGRESS { return (.timeout, nil) }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let pr = poll(&pfd, 1, Int32(timeoutMs))
            if pr <= 0 { return (.timeout, nil) }
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
            if err == ECONNREFUSED { return (.closed(elapsed(start)), nil) }
            if err != 0 { return (.timeout, nil) }
        }
        let ms = elapsed(start)
        var text: String? = nil
        if banner { text = grabBanner(fd: fd, port: port, host: ip) }
        return (.open(ms), text)
    }

    private static let speaksFirst: Set<Int> = [21, 22, 23, 25, 110, 143, 587]
    private static let httpPorts: Set<Int> = [80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8123, 9000, 9090, 10000, 32400]

    static func grabBanner(fd: Int32, port: Int, host: String) -> String? {
        let isHTTP = httpPorts.contains(port)
        if isHTTP {
            let req = Array("HEAD / HTTP/1.0\r\nHost: \(host)\r\nUser-Agent: oLAN\r\n\r\n".utf8)
            _ = send(fd, req, req.count, 0)
        } else if !speaksFirst.contains(port) {
            return nil
        }
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&pfd, 1, 900) > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: 1024)
        let cap = buf.count
        let n = recv(fd, &buf, cap, 0)
        guard n > 0 else { return nil }
        let s = String(decoding: buf[0..<n], as: UTF8.self)
        if isHTTP {
            let lines = s.components(separatedBy: "\r\n")
            let status = lines.first ?? ""
            var parts: [String] = []
            if !status.isEmpty { parts.append(status) }
            if let srv = lines.first(where: { $0.lowercased().hasPrefix("server:") }) {
                parts.append(srv.trimmingCharacters(in: .whitespaces))
            }
            return parts.isEmpty ? nil : parts.joined(separator: " · ")
        }
        var view = String.UnicodeScalarView()
        for u in s.unicodeScalars where (u.value >= 32 && u.value < 127) || u == "\n" { view.append(u) }
        let clean = String(view).split(separator: "\n").first.map { String($0) } ?? ""
        let t = clean.trimmingCharacters(in: .whitespaces)
        return t.isEmpty ? nil : String(t.prefix(140))
    }

    static func ping(_ host: String, timeoutMs: Int = 1000) -> Double? {
        let out = Shell.run("/sbin/ping", ["-c", "1", "-n", "-W", String(timeoutMs), "-t", String(max(1, timeoutMs / 1000 + 1)), host],
                            timeout: Double(timeoutMs) / 1000 + 2)
        guard let r = out.range(of: #"time=[0-9.]+"#, options: .regularExpression) else { return nil }
        return Double(out[r].dropFirst(5))
    }

    /// Latência por TCP (útil quando o ICMP está bloqueado).
    static func tcpLatency(_ ip: String) -> Double? {
        for p in [443, 80, 53, 22] {
            switch tcpProbe(ip, port: p, timeoutMs: 800).0 {
            case .open(let ms), .closed(let ms): return ms
            case .timeout: continue
            }
        }
        return nil
    }

    static func reverseDNS(_ ip: String) -> String? {
        var addr = sockaddrIn(ip, 0)
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let hcap = socklen_t(host.count)
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &host, hcap, nil, 0, NI_NAMEREQD)
            }
        }
        guard r == 0 else { return nil }
        let name = Device.cleanHost(String(cString: host))
        return (name.isEmpty || name == ip) ? nil : name
    }

    static func dnsLookupTime(_ host: String) -> Double? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>? = nil
        let t = DispatchTime.now()
        let r = getaddrinfo(host, nil, &hints, &res)
        let ms = elapsed(t)
        if let res { freeaddrinfo(res) }
        return r == 0 ? ms : nil
    }

    static func normalizeMAC(_ m: String) -> String {
        m.split(separator: ":").map { $0.count == 1 ? "0" + String($0) : String($0) }.joined(separator: ":").uppercased()
    }

    static func arpTable() -> [String: String] {
        let out = Shell.run("/usr/sbin/arp", ["-an"], timeout: 10)
        var res: [String: String] = [:]
        guard let re = try? NSRegularExpression(pattern: #"\(([0-9.]+)\) at ([0-9a-fA-F:]+)"#) else { return res }
        for line in out.split(separator: "\n") {
            let s = String(line)
            guard let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)),
                  let r1 = Range(m.range(at: 1), in: s),
                  let r2 = Range(m.range(at: 2), in: s) else { continue }
            let mac = normalizeMAC(String(s[r2]))
            if mac == "FF:FF:FF:FF:FF:FF" || mac.hasPrefix("01:00:5E") || mac.split(separator: ":").count != 6 { continue }
            res[String(s[r1])] = mac
        }
        return res
    }

    static func ipv4(fromSockaddrData data: Data) -> String? {
        data.withUnsafeBytes { raw -> String? in
            guard raw.count >= MemoryLayout<sockaddr_in>.size else { return nil }
            let sin = raw.loadUnaligned(as: sockaddr_in.self)
            guard sin.sin_family == sa_family_t(AF_INET) else { return nil }
            return IPv4(UInt32(bigEndian: sin.sin_addr.s_addr)).string
        }
    }

    // MARK: SSDP / UPnP

    static func ssdpDiscover(seconds: Double = 3) -> [String: [String: String]] {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return [:] }
        defer { close(fd) }
        var ttl: UInt8 = 2
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, socklen_t(1))
        let msg = Array("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n".utf8)
        var dest = sockaddrIn("239.255.255.250", 1900)
        for _ in 0..<2 {
            _ = withUnsafePointer(to: &dest) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, msg, msg.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        var results: [String: [String: String]] = [:]
        let deadline = Date().addingTimeInterval(seconds)
        var buf = [UInt8](repeating: 0, count: 4096)
        let cap = buf.count
        while true {
            let remaining = Int(deadline.timeIntervalSinceNow * 1000)
            if remaining <= 0 { break }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&pfd, 1, Int32(remaining)) <= 0 { break }
            var from = sockaddr_in()
            var flen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(fd, &buf, cap, 0, $0, &flen)
                }
            }
            if n <= 0 { continue }
            let ip = IPv4(UInt32(bigEndian: from.sin_addr.s_addr)).string
            let text = String(decoding: buf[0..<n], as: UTF8.self)
            var h = results[ip] ?? [:]
            for line in text.components(separatedBy: "\r\n") {
                guard let r = line.firstIndex(of: ":") else { continue }
                let k = line[..<r].trimmingCharacters(in: .whitespaces).uppercased()
                let v = line[line.index(after: r)...].trimmingCharacters(in: .whitespaces)
                if h[k] == nil { h[k] = v }
            }
            results[ip] = h
        }
        return results
    }

    static func upnpDescription(_ url: URL) async -> String? {
        let req = URLRequest(url: url, timeoutInterval: 2.5)
        guard let (data, _) = try? await URLSession.shared.data(for: req) else { return nil }
        let xml = String(decoding: data, as: UTF8.self)
        func tag(_ n: String) -> String? {
            guard let r = xml.range(of: "<\(n)>"),
                  let e = xml.range(of: "</\(n)>", range: r.upperBound..<xml.endIndex) else { return nil }
            return String(xml[r.upperBound..<e.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let parts = [tag("friendlyName"), tag("manufacturer"), tag("modelName")].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}
