import Foundation
import Darwin
import Security

// MARK: - Porta-chaves

enum Keychain {
    static let service = "bz.origin.olan"

    static func set(_ value: String, account: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrService as String: service,
                                   kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        guard !value.isEmpty else { return }
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        SecItemAdd(add as CFDictionary, nil)
    }

    static func get(_ account: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account,
                                kSecReturnData as String: true,
                                kSecMatchLimit as String: kSecMatchLimitOne]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }
}

// MARK: - Endereços

enum IPClass {
    static func isPrivate(_ ip: String) -> Bool {
        guard let v = IPv4(ip)?.value else { return true }
        let a = v >> 24, b = (v >> 16) & 255
        if a == 10 || a == 127 || a == 0 || a >= 224 { return true }
        if a == 172 && (16...31).contains(b) { return true }
        if a == 192 && b == 168 { return true }
        if a == 169 && b == 254 { return true }
        if a == 100 && (64...127).contains(b) { return true }
        return false
    }
}

// MARK: - Controlador UniFi

struct UniFiClientInfo: Codable, Hashable, Identifiable {
    var mac: String
    var ip: String?
    var name: String?
    var hostname: String?
    var apMac: String?
    var essid: String?
    var vlan: Int?
    var network: String?
    var radio: String?
    var channel: Int?
    var signal: Int?
    var txRateKbps: Int?
    var rxBytes: UInt64
    var txBytes: UInt64
    var uptime: Int?
    var isWired: Bool
    var swPort: Int?
    var swMac: String?
    var blocked: Bool
    var id: String { mac }

    var band: String {
        switch radio ?? "" {
        case "ng": return "2,4 GHz"
        case "na": return "5 GHz"
        case "6e": return "6 GHz"
        default:
            if let c = channel { return c <= 14 ? "2,4 GHz" : (c >= 191 ? "6 GHz" : "5 GHz") }
            return "—"
        }
    }
}

struct UniFiDevice: Codable, Hashable, Identifiable {
    var mac: String
    var ip: String?
    var name: String?
    var model: String?
    var type: String?
    var version: String?
    var channels: String?
    var id: String { mac }
}

enum UniFiError: LocalizedError {
    case login(String), http(Int), parse
    var errorDescription: String? {
        switch self {
        case .login(let m): return T("Falhou o início de sessão no controlador: %@", m)
        case .http(let c): return T("O controlador respondeu com o erro HTTP %ld", c)
        case .parse: return T("Resposta do controlador não reconhecida")
        }
    }
}

final class UniFiController {
    let baseURL: URL
    let user: String
    let password: String
    let site: String
    private var isUniFiOS = false
    private var csrf: String?
    private let session: URLSession

    init?(urlString: String, user: String, password: String, site: String) {
        var s = urlString.trimmingCharacters(in: .whitespaces)
        if !s.hasPrefix("http") { s = "https://" + s }
        while s.hasSuffix("/") { s.removeLast() }
        guard let u = URL(string: s) else { return nil }
        baseURL = u
        self.user = user
        self.password = password
        self.site = site.isEmpty ? "default" : site
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 10
        c.httpCookieAcceptPolicy = .always
        c.httpShouldSetCookies = true
        session = URLSession(configuration: c, delegate: InsecureTrustDelegate(), delegateQueue: nil)
    }

    private func jsonRequest(_ url: URL, method: String = "GET", body: [String: Any]? = nil) -> URLRequest {
        var r = URLRequest(url: url)
        r.httpMethod = method
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            r.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        if let csrf { r.setValue(csrf, forHTTPHeaderField: "x-csrf-token") }
        return r
    }

    func login() async throws {
        let body: [String: Any] = ["username": user, "password": password, "rememberMe": false]
        if let (_, resp) = try? await session.data(for: jsonRequest(baseURL.appendingPathComponent("api/auth/login"), method: "POST", body: body)),
           let h = resp as? HTTPURLResponse, h.statusCode == 200 {
            isUniFiOS = true
            csrf = h.value(forHTTPHeaderField: "x-csrf-token") ?? h.value(forHTTPHeaderField: "X-CSRF-Token")
            return
        }
        let (_, resp) = try await session.data(for: jsonRequest(baseURL.appendingPathComponent("api/login"), method: "POST", body: body))
        guard let h = resp as? HTTPURLResponse else { throw UniFiError.parse }
        guard h.statusCode == 200 else { throw UniFiError.login("HTTP \(h.statusCode)") }
        isUniFiOS = false
    }

    private func api(_ p: String) -> URL {
        baseURL.appendingPathComponent((isUniFiOS ? "proxy/network/" : "") + "api/s/\(site)/" + p)
    }

    private func getData(_ p: String) async throws -> [[String: Any]] {
        let (d, resp) = try await session.data(for: jsonRequest(api(p)))
        if let h = resp as? HTTPURLResponse, h.statusCode != 200 { throw UniFiError.http(h.statusCode) }
        guard let obj = try JSONSerialization.jsonObject(with: d) as? [String: Any],
              let data = obj["data"] as? [[String: Any]] else { throw UniFiError.parse }
        return data
    }

    private static func int(_ v: Any?) -> Int? { (v as? NSNumber)?.intValue }
    private static func u64(_ v: Any?) -> UInt64 { (v as? NSNumber)?.uint64Value ?? 0 }
    private static func str(_ v: Any?) -> String? { (v as? String).flatMap { $0.isEmpty ? nil : $0 } }

    func clients() async throws -> [UniFiClientInfo] {
        try await getData("stat/sta").compactMap { o -> UniFiClientInfo? in
            guard let mac = Self.str(o["mac"]) else { return nil }
            return UniFiClientInfo(mac: NetUtils.normalizeMAC(mac),
                                   ip: Self.str(o["ip"]),
                                   name: Self.str(o["name"]),
                                   hostname: Self.str(o["hostname"]),
                                   apMac: Self.str(o["ap_mac"]).map { NetUtils.normalizeMAC($0) },
                                   essid: Self.str(o["essid"]),
                                   vlan: Self.int(o["vlan"]),
                                   network: Self.str(o["network"]),
                                   radio: Self.str(o["radio"]),
                                   channel: Self.int(o["channel"]),
                                   signal: Self.int(o["signal"]) ?? Self.int(o["rssi"]).map { $0 > 0 ? $0 - 95 : $0 },
                                   txRateKbps: Self.int(o["tx_rate"]),
                                   rxBytes: Self.u64(o["rx_bytes"]),
                                   txBytes: Self.u64(o["tx_bytes"]),
                                   uptime: Self.int(o["uptime"]),
                                   isWired: (o["is_wired"] as? Bool) ?? false,
                                   swPort: Self.int(o["sw_port"]),
                                   swMac: Self.str(o["sw_mac"]).map { NetUtils.normalizeMAC($0) },
                                   blocked: (o["blocked"] as? Bool) ?? false)
        }
    }

    func devices() async throws -> [UniFiDevice] {
        try await getData("stat/device").compactMap { o -> UniFiDevice? in
            guard let mac = Self.str(o["mac"]) else { return nil }
            var chans: [String] = []
            if let radios = o["radio_table_stats"] as? [[String: Any]] {
                for r in radios { if let c = Self.int(r["channel"]) { chans.append(String(c)) } }
            }
            return UniFiDevice(mac: NetUtils.normalizeMAC(mac), ip: Self.str(o["ip"]), name: Self.str(o["name"]),
                               model: Self.str(o["model"]), type: Self.str(o["type"]), version: Self.str(o["version"]),
                               channels: chans.isEmpty ? nil : chans.joined(separator: " · "))
        }
    }

    func setBlocked(mac: String, blocked: Bool) async throws {
        let body: [String: Any] = ["cmd": blocked ? "block-sta" : "unblock-sta", "mac": mac.lowercased()]
        let (_, resp) = try await session.data(for: jsonRequest(api("cmd/stamgr"), method: "POST", body: body))
        if let h = resp as? HTTPURLResponse, h.statusCode != 200 { throw UniFiError.http(h.statusCode) }
    }
}

// MARK: - Fluxos de tráfego

struct FlowRecord {
    var src: String
    var dst: String
    var srcPort: Int
    var dstPort: Int
    var proto: Int
    var bytes: UInt64
}

struct DevUse { var down: UInt64 = 0; var up: UInt64 = 0 }

struct DestUse {
    var down: UInt64 = 0
    var up: UInt64 = 0
    var conns: Int = 0
    var devices: Set<String> = []
    var ports: Set<Int> = []
}

/// Soma os fluxos por equipamento local e por destino externo. Thread-safe.
final class FlowAggregator {
    private let lock = NSLock()
    private var dev: [String: DevUse] = [:]
    private var dest: [String: DestUse] = [:]
    private var perDevDest: [String: [String: UInt64]] = [:]
    private var lateral: [(String, String, Int)] = []
    private(set) var flowCount = 0
    private var localNets: [Subnet] = []
    private var isEnabled = true

    var enabled: Bool {
        get { lock.lock(); defer { lock.unlock() }; return isEnabled }
        set { lock.lock(); isEnabled = newValue; lock.unlock() }
    }

    func setLocalNets(_ nets: [Subnet]) {
        lock.lock(); localNets = nets; lock.unlock()
    }

    private func isLocal(_ ip: String) -> Bool {
        if localNets.contains(where: { $0.contains(ip) }) { return true }
        return IPClass.isPrivate(ip)
    }

    func add(_ flows: [FlowRecord]) {
        lock.lock(); defer { lock.unlock() }
        guard isEnabled else { return }
        for f in flows {
            let sl = isLocal(f.src), dl = isLocal(f.dst)
            flowCount += 1
            if sl && !dl {
                dev[f.src, default: DevUse()].up += f.bytes
                var d = dest[f.dst, default: DestUse()]
                d.up += f.bytes; d.conns += 1; d.devices.insert(f.src); d.ports.insert(f.dstPort)
                dest[f.dst] = d
                perDevDest[f.src, default: [:]][f.dst, default: 0] += f.bytes
            } else if dl && !sl {
                dev[f.dst, default: DevUse()].down += f.bytes
                var d = dest[f.src, default: DestUse()]
                d.down += f.bytes; d.devices.insert(f.dst); d.ports.insert(f.srcPort)
                dest[f.src] = d
                perDevDest[f.dst, default: [:]][f.src, default: 0] += f.bytes
            } else if sl && dl {
                lateral.append((f.src, f.dst, f.dstPort))
                if lateral.count > 2000 { lateral.removeFirst(lateral.count - 2000) }
            }
        }
    }

    func snapshot() -> (devices: [String: DevUse], dests: [String: DestUse], perDevice: [String: [String: UInt64]], lateral: [(String, String, Int)]) {
        lock.lock(); defer { lock.unlock() }
        return (dev, dest, perDevDest, lateral)
    }

    func reset() {
        lock.lock(); defer { lock.unlock() }
        dev = [:]; dest = [:]; perDevDest = [:]; lateral = []; flowCount = 0
    }
}

// MARK: - Recetor NetFlow v5

final class NetFlowCollector {
    static let shared = NetFlowCollector()
    private var fd: Int32 = -1
    private var running = false
    private let lock = NSLock()
    private(set) var packets = 0
    private(set) var lastPacket: Date?
    private(set) var exporter: String?
    var onFlows: (([FlowRecord]) -> Void)?

    var isRunning: Bool { lock.lock(); defer { lock.unlock() }; return running }

    @discardableResult
    func start(port: Int) -> Bool {
        stop()
        let s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard s >= 0 else { return false }
        var one: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(truncatingIfNeeded: port).bigEndian)
        addr.sin_addr.s_addr = INADDR_ANY
        let b = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard b == 0 else { close(s); return false }
        lock.lock(); fd = s; running = true; lock.unlock()
        let t = Thread { [weak self] in self?.loop(s) }
        t.name = "oLAN.netflow"
        t.start()
        return true
    }

    func stop() {
        lock.lock()
        let s = fd
        running = false
        fd = -1
        lock.unlock()
        if s >= 0 { close(s) }
    }

    private func loop(_ s: Int32) {
        var buf = [UInt8](repeating: 0, count: 65535)
        let cap = buf.count
        while isRunning {
            var from = sockaddr_in()
            var flen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(s, &buf, cap, 0, $0, &flen) }
            }
            if n <= 0 { continue }
            let flows = Self.parseV5(Array(buf[0..<n]))
            lock.lock()
            packets += 1
            lastPacket = Date()
            exporter = IPv4(UInt32(bigEndian: from.sin_addr.s_addr)).string
            lock.unlock()
            if !flows.isEmpty { onFlows?(flows) }
        }
    }

    static func parseV5(_ b: [UInt8]) -> [FlowRecord] {
        func u16(_ o: Int) -> Int { Int(b[o]) << 8 | Int(b[o + 1]) }
        func u32(_ o: Int) -> UInt32 { UInt32(b[o]) << 24 | UInt32(b[o + 1]) << 16 | UInt32(b[o + 2]) << 8 | UInt32(b[o + 3]) }
        guard b.count >= 24, u16(0) == 5 else { return [] }
        let count = u16(2)
        let sampling = u16(22) & 0x3FFF
        let mult = UInt64(max(1, sampling))
        var out: [FlowRecord] = []
        for i in 0..<count {
            let o = 24 + i * 48
            guard o + 48 <= b.count else { break }
            out.append(FlowRecord(src: IPv4(u32(o)).string, dst: IPv4(u32(o + 4)).string,
                                  srcPort: u16(o + 32), dstPort: u16(o + 34), proto: Int(b[o + 38]),
                                  bytes: UInt64(u32(o + 20)) * mult))
        }
        return out
    }
}

// MARK: - Tráfego deste Mac por ligação (nettop)

final class MacFlowSampler {
    private var last: [String: (UInt64, UInt64)] = [:]
    private let lock = NSLock()

    /// Devolve os bytes trocados por cada ligação desde a última amostra.
    func sample(localIP: String) -> [FlowRecord] {
        lock.lock(); defer { lock.unlock() }
        let out = Shell.run("/usr/bin/nettop", ["-L", "1", "-x", "-n", "-J", "bytes_in,bytes_out"], timeout: 10)
        var inIdx = 2, outIdx = 3, nameIdx = 1
        var current: [String: (UInt64, UInt64)] = [:]
        var flows: [FlowRecord] = []
        for raw in out.split(separator: "\n") {
            let f = raw.split(separator: ",", omittingEmptySubsequences: false).map { String($0).trimmingCharacters(in: .whitespaces) }
            if let i = f.firstIndex(of: "bytes_in") {
                inIdx = i; outIdx = f.firstIndex(of: "bytes_out") ?? i + 1; nameIdx = max(0, i - 1)
                continue
            }
            guard f.count > max(inIdx, outIdx), let bi = UInt64(f[inIdx]), let bo = UInt64(f[outIdx]) else { continue }
            let name = f[nameIdx]
            guard let arrow = name.range(of: "<->") else { continue }
            let left = name[..<arrow.lowerBound].split(separator: " ").last.map(String.init) ?? ""
            let right = String(name[arrow.upperBound...])
            func split(_ s: String) -> (String, Int)? {
                guard let c = s.lastIndex(of: ":") ?? s.lastIndex(of: ".") else { return nil }
                return (String(s[..<c]), Int(s[s.index(after: c)...]) ?? 0)
            }
            guard let l = split(left), let r = split(right), IPv4(r.0) != nil else { continue }
            let key = name
            current[key] = (bi, bo)
            let prev = last[key] ?? (0, 0)
            let din = bi >= prev.0 ? bi - prev.0 : bi
            let dout = bo >= prev.1 ? bo - prev.1 : bo
            if din > 0 { flows.append(FlowRecord(src: r.0, dst: localIP, srcPort: r.1, dstPort: l.1, proto: 6, bytes: din)) }
            if dout > 0 { flows.append(FlowRecord(src: localIP, dst: r.0, srcPort: l.1, dstPort: r.1, proto: 6, bytes: dout)) }
        }
        last = current
        if current.isEmpty {
            // nettop não devolveu ligações: usa a lista de ligações TCP (sem volume)
            for c in TrafficReader.connections() where IPv4(c.remoteHost) != nil {
                flows.append(FlowRecord(src: localIP, dst: c.remoteHost, srcPort: 0, dstPort: Int(c.remotePort) ?? 0, proto: 6, bytes: 0))
            }
        }
        return flows
    }

    func reset() { lock.lock(); last = [:]; lock.unlock() }
}

// MARK: - Geolocalização (ip-api.com, com cache local)

struct GeoInfo: Codable, Hashable {
    var country: String
    var cc: String
    var city: String
    var lat: Double
    var lon: Double
    var org: String
}

final class GeoIPService {
    static let shared = GeoIPService()
    private var cache: [String: GeoInfo] = [:]
    private let lock = NSLock()
    private var cacheURL: URL { Persistence.supportDir.appendingPathComponent("geo-cache.json") }

    init() {
        if let d = try? Data(contentsOf: cacheURL), let c = try? JSONDecoder().decode([String: GeoInfo].self, from: d) { cache = c }
    }

    func cached(_ ip: String) -> GeoInfo? { lock.lock(); defer { lock.unlock() }; return cache[ip] }

    func lookup(_ ips: [String]) async -> [String: GeoInfo] {
        let wanted = Array(Set(ips.filter { !IPClass.isPrivate($0) && cached($0) == nil }))
        var i = 0
        while i < wanted.count {
            let batch = Array(wanted[i..<min(i + 100, wanted.count)])
            i += 100
            let lang = AppLanguage.effectiveIsEnglish ? "en" : "pt-BR"
            guard let url = URL(string: "http://ip-api.com/batch?fields=status,country,countryCode,city,lat,lon,org,as,query&lang=\(lang)") else { break }
            var req = URLRequest(url: url, timeoutInterval: 15)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: batch)
            guard let (d, _) = try? await URLSession.shared.data(for: req),
                  let arr = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] else { break }
            lock.lock()
            for o in arr where (o["status"] as? String) == "success" {
                guard let q = o["query"] as? String else { continue }
                var org = (o["org"] as? String) ?? ""
                if let asn = o["as"] as? String, let first = asn.split(separator: " ").first, first.hasPrefix("AS") {
                    org = org.isEmpty ? asn : "\(org) · \(first)"
                }
                cache[q] = GeoInfo(country: (o["country"] as? String) ?? "", cc: (o["countryCode"] as? String) ?? "",
                                   city: (o["city"] as? String) ?? "", lat: (o["lat"] as? NSNumber)?.doubleValue ?? 0,
                                   lon: (o["lon"] as? NSNumber)?.doubleValue ?? 0, org: org)
            }
            let snapshot = cache
            lock.unlock()
            if let data = try? JSONEncoder().encode(snapshot) { try? data.write(to: cacheURL, options: .atomic) }
        }
        lock.lock(); defer { lock.unlock() }
        var out: [String: GeoInfo] = [:]
        for ip in ips { if let g = cache[ip] { out[ip] = g } }
        return out
    }
}

// MARK: - Listas públicas de IPs maliciosos

final class ThreatIntel {
    static let shared = ThreatIntel()
    private var ips = Set<UInt32>()
    private var nets: [(UInt32, UInt32)] = []
    private let lock = NSLock()
    private(set) var updated: Date?
    private var fileURL: URL { Persistence.supportDir.appendingPathComponent("ameacas.txt") }

    static let sources = [
        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"
    ]

    var count: Int { lock.lock(); defer { lock.unlock() }; return ips.count + nets.count }

    init() {
        if let s = try? String(contentsOf: fileURL, encoding: .utf8) {
            parse(s)
            updated = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.modificationDate]) as? Date
        }
    }

    private func parse(_ text: String) {
        var i = Set<UInt32>(), n: [(UInt32, UInt32)] = []
        for raw in text.split(whereSeparator: { $0.isNewline }) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            let tok = String(line.split(separator: " ").first ?? "")
            if tok.contains("/"), let s = Subnet(cidr: tok) { n.append((s.network.value, s.mask)) }
            else if let v = IPv4(tok) { i.insert(v.value) }
        }
        lock.lock(); ips = i; nets = n; lock.unlock()
    }

    func refreshIfNeeded(force: Bool = false) async {
        if !force, let u = updated, Date().timeIntervalSince(u) < 86_400, count > 0 { return }
        var all = ""
        for s in Self.sources {
            guard let url = URL(string: s), let (d, _) = try? await URLSession.shared.data(from: url) else { continue }
            all += String(decoding: d, as: UTF8.self) + "\n"
        }
        guard !all.isEmpty else { return }
        try? all.write(to: fileURL, atomically: true, encoding: .utf8)
        parse(all)
        updated = Date()
    }

    func isMalicious(_ ip: String) -> Bool {
        guard let v = IPv4(ip)?.value else { return false }
        lock.lock(); defer { lock.unlock() }
        if ips.contains(v) { return true }
        return nets.contains { (v & $0.1) == $0.0 }
    }
}

// MARK: - Mapeamentos UPnP do router (IGD)

struct PortMapping: Hashable, Codable {
    var externalPort: Int
    var proto: String
    var client: String
    var internalPort: Int
    var desc: String
    var enabled: Bool
}

enum UPnPIGD {
    private static func tag(_ xml: String, _ n: String) -> String? {
        guard let r = xml.range(of: "<\(n)>"),
              let e = xml.range(of: "</\(n)>", range: r.upperBound..<xml.endIndex) else { return nil }
        return String(xml[r.upperBound..<e.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Procura o serviço WANIPConnection/WANPPPConnection e lê todos os mapeamentos de portas.
    static func mappings(locations: [String]) async -> (router: String?, externalIP: String?, maps: [PortMapping])? {
        for loc in Set(locations) {
            guard let url = URL(string: loc), let (d, _) = try? await URLSession.shared.data(for: URLRequest(url: url, timeoutInterval: 3)) else { continue }
            let xml = String(decoding: d, as: UTF8.self)
            var parts = xml.components(separatedBy: "<service>")
            parts.removeFirst()
            for block in parts {
                guard let type = tag(block, "serviceType"), type.contains("WANIPConnection") || type.contains("WANPPPConnection"),
                      let ctl = tag(block, "controlURL"), let ctlURL = URL(string: ctl, relativeTo: url) else { continue }
                var maps: [PortMapping] = []
                for i in 0..<256 {
                    guard let r = await soap(ctlURL, type, "GetGenericPortMappingEntry", "<NewPortMappingIndex>\(i)</NewPortMappingIndex>") else { break }
                    maps.append(PortMapping(externalPort: Int(tag(r, "NewExternalPort") ?? "") ?? 0,
                                            proto: tag(r, "NewProtocol") ?? "",
                                            client: tag(r, "NewInternalClient") ?? "",
                                            internalPort: Int(tag(r, "NewInternalPort") ?? "") ?? 0,
                                            desc: tag(r, "NewPortMappingDescription") ?? "",
                                            enabled: (tag(r, "NewEnabled") ?? "1") != "0"))
                }
                let ext = await soap(ctlURL, type, "GetExternalIPAddress", "").flatMap { tag($0, "NewExternalIPAddress") }
                return (url.host, ext, maps)
            }
        }
        return nil
    }

    private static func soap(_ url: URL, _ type: String, _ action: String, _ args: String) async -> String? {
        var r = URLRequest(url: url, timeoutInterval: 3)
        r.httpMethod = "POST"
        r.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        r.setValue("\"\(type)#\(action)\"", forHTTPHeaderField: "SOAPAction")
        r.httpBody = Data("""
        <?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:\(action) xmlns:u="\(type)">\(args)</u:\(action)></s:Body></s:Envelope>
        """.utf8)
        guard let (d, resp) = try? await URLSession.shared.data(for: r), let h = resp as? HTTPURLResponse, h.statusCode == 200 else { return nil }
        return String(decoding: d, as: UTF8.self)
    }
}

// MARK: - Distância

func greatCircleKm(_ a: (Double, Double), _ b: (Double, Double)) -> Double {
    let r = Double.pi / 180
    let la1 = a.0 * r, lo1 = a.1 * r, la2 = b.0 * r, lo2 = b.1 * r
    let h = pow(sin((la2 - la1) / 2), 2) + cos(la1) * cos(la2) * pow(sin((lo2 - lo1) / 2), 2)
    return 2 * 6371 * asin(min(1, sqrt(h)))
}
