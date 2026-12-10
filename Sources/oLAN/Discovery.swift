import Foundation

// MARK: - Bonjour / mDNS

struct BonjourEntry {
    var names = Set<String>()
    var services = Set<String>()
    var model: String?
    var host: String?
}

final class BonjourScanner: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    static let serviceTypes = [
        "_http._tcp.", "_https._tcp.", "_ssh._tcp.", "_sftp-ssh._tcp.", "_smb._tcp.", "_afpovertcp._tcp.",
        "_nfs._tcp.", "_adisk._tcp.", "_airplay._tcp.", "_raop._tcp.", "_ipp._tcp.", "_ipps._tcp.",
        "_printer._tcp.", "_pdl-datastream._tcp.", "_scanner._tcp.", "_uscan._tcp.", "_googlecast._tcp.",
        "_spotify-connect._tcp.", "_sonos._tcp.", "_hap._tcp.", "_homekit._tcp.", "_matter._tcp.",
        "_hue._tcp.", "_home-assistant._tcp.", "_esphomelib._tcp.", "_mqtt._tcp.", "_rtsp._tcp.",
        "_device-info._tcp.", "_companion-link._tcp.", "_workstation._tcp.", "_rfb._tcp.", "_daap._tcp.",
        "_miio._udp.", "_amzn-wplay._tcp.", "_androidtvremote2._tcp."
    ]

    private var browsers: [NetServiceBrowser] = []
    private var services: [NetService] = []
    private var results: [String: BonjourEntry] = [:]

    @MainActor
    func run(seconds: Double) async -> [String: BonjourEntry] {
        for t in Self.serviceTypes {
            let b = NetServiceBrowser()
            b.delegate = self
            b.searchForServices(ofType: t, inDomain: "local.")
            browsers.append(b)
        }
        try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
        browsers.forEach { $0.stop() }
        services.forEach { $0.stop() }
        return results
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        services.append(service)
        service.delegate = self
        service.resolve(withTimeout: 3)
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        let type = sender.type
            .replacingOccurrences(of: "._tcp.", with: "")
            .replacingOccurrences(of: "._udp.", with: "")
            .replacingOccurrences(of: "_", with: "")
        var model: String?
        if let txt = sender.txtRecordData() {
            let dict = NetService.dictionary(fromTXTRecord: txt)
            for key in ["model", "md", "ty", "usb_MDL", "product", "am"] {
                if let d = dict[key], let s = String(data: d, encoding: .utf8), !s.isEmpty { model = s; break }
            }
        }
        for data in sender.addresses ?? [] {
            guard let ip = NetUtils.ipv4(fromSockaddrData: data) else { continue }
            var e = results[ip] ?? BonjourEntry()
            if !sender.name.isEmpty { e.names.insert(sender.name) }
            e.services.insert(type)
            if let m = model, e.model == nil || type == "device-info" { e.model = m }
            if let h = sender.hostName { e.host = Device.cleanHost(h) }
            results[ip] = e
        }
    }
}

// MARK: - Base de dados de fabricantes (OUI)

enum Persistence {
    static var supportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let u = base.appendingPathComponent("oLAN", isDirectory: true)
        try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }
    static var stateURL: URL { supportDir.appendingPathComponent("estado.json") }
}

final class OUIDatabase {
    static let shared = OUIDatabase()
    static let privateLabel = T("MAC privado (aleatório)")

    private var map: [String: String] = [:]
    private let lock = NSLock()
    private(set) var source = "—"

    var count: Int { lock.lock(); defer { lock.unlock() }; return map.count }

    static var cacheURL: URL { Persistence.supportDir.appendingPathComponent("oui.csv") }

    private static func readLossy(_ path: String) -> String? {
        guard let d = FileManager.default.contents(atPath: path) else { return nil }
        return String(decoding: d, as: UTF8.self)
    }

    func load() {
        var m: [String: String] = [:]
        var src = "—"
        if let s = Self.readLossy(Self.cacheURL.path) { m = Self.parseIEEE(s); src = "IEEE" }
        if m.isEmpty {
            for p in ["/usr/local/share/nmap/nmap-mac-prefixes",
                      "/opt/homebrew/share/nmap/nmap-mac-prefixes",
                      "/Applications/Zenmap.app/Contents/Resources/share/nmap/nmap-mac-prefixes"] {
                if let s = Self.readLossy(p) { m = Self.parseNmap(s); if !m.isEmpty { src = "nmap"; break } }
            }
        }
        if m.isEmpty, let s = Self.readLossy("/Applications/Wireshark.app/Contents/Resources/share/wireshark/manuf") {
            m = Self.parseWireshark(s)
            src = "Wireshark"
        }
        lock.lock(); map = m; source = m.isEmpty ? "—" : src; lock.unlock()
    }

    func vendor(for mac: String) -> String? {
        let hex = mac.replacingOccurrences(of: ":", with: "").replacingOccurrences(of: "-", with: "").uppercased()
        guard hex.count >= 6 else { return nil }
        let key = String(hex.prefix(6))
        lock.lock(); let v = map[key]; lock.unlock()
        if let v { return v }
        let second = hex[hex.index(hex.startIndex, offsetBy: 1)]
        if let n = Int(String(second), radix: 16), n & 0x2 != 0 { return Self.privateLabel }
        return nil
    }

    func download() async throws -> Int {
        guard let url = URL(string: "https://standards-oui.ieee.org/oui/oui.csv") else { return 0 }
        var req = URLRequest(url: url, timeoutInterval: 90)
        req.setValue("Mozilla/5.0 (Macintosh) oLAN", forHTTPHeaderField: "User-Agent")
        let (data, _) = try await URLSession.shared.data(for: req)
        let m = Self.parseIEEE(String(decoding: data, as: UTF8.self))
        guard m.count > 1000 else { throw URLError(.cannotParseResponse) }
        try data.write(to: Self.cacheURL)
        lock.lock(); map = m; source = "IEEE"; lock.unlock()
        return m.count
    }

    static func csvFields(_ line: String) -> [String] {
        var out: [String] = []
        var cur = ""
        var inQ = false
        var it = line.makeIterator()
        while let ch = it.next() {
            if ch == "\"" {
                inQ.toggle()
            } else if ch == "," && !inQ {
                out.append(cur); cur = ""
            } else {
                cur.append(ch)
            }
        }
        out.append(cur)
        return out
    }

    static func parseIEEE(_ s: String) -> [String: String] {
        var m: [String: String] = [:]
        for line in s.split(whereSeparator: { $0.isNewline }) {
            let f = csvFields(String(line))
            guard f.count >= 3, f[1].count == 6 else { continue }
            m[f[1].uppercased()] = f[2].trimmingCharacters(in: .whitespaces)
        }
        return m
    }

    static func parseNmap(_ s: String) -> [String: String] {
        var m: [String: String] = [:]
        for line in s.split(whereSeparator: { $0.isNewline }) {
            guard !line.hasPrefix("#"), line.count > 7 else { continue }
            let key = String(line.prefix(6)).uppercased()
            m[key] = String(line.dropFirst(7))
        }
        return m
    }

    static func parseWireshark(_ s: String) -> [String: String] {
        var m: [String: String] = [:]
        for line in s.split(whereSeparator: { $0.isNewline }) {
            guard !line.hasPrefix("#") else { continue }
            let f = line.split(separator: "\t")
            guard f.count >= 2, !f[0].contains("/"), f[0].count == 8 else { continue }
            let key = f[0].replacingOccurrences(of: ":", with: "").uppercased()
            m[key] = String(f.count >= 3 ? f[2] : f[1])
        }
        return m
    }
}

// MARK: - Classificação

enum DeviceClassifier {
    static func classify(_ d: Device) -> DeviceKind {
        let ports = Set(d.openPorts.map { $0.port })
        let svc = d.bonjourServices.joined(separator: " ").lowercased()
        var parts: [String] = []
        parts.append(d.vendor ?? "")
        parts.append(d.hostname ?? "")
        parts.append(d.upnp ?? "")
        parts.append(d.model ?? "")
        parts.append(d.snmp?.sysDescr ?? "")
        parts.append(d.bonjourNames.joined(separator: " "))
        let text = parts.joined(separator: " ").lowercased()
        func any(_ words: [String]) -> Bool { words.contains { text.contains($0) } }
        func anySvc(_ words: [String]) -> Bool { words.contains { svc.contains($0) } }

        if d.isGateway { return .router }
        if let s = d.snmp, (!s.neighbors.isEmpty || s.interfaces.count > 6 || s.sysDescr.lowercased().contains("switch")) {
            if s.sysDescr.lowercased().contains("router") { return .router }
            return .switchDevice
        }
        if any(["access point", "unifi ap", "uap-", "u6-", "u7-", "aruba instant", "instant on ap", "eap2", "eap6", "deco", "orbi satellite"]) { return .accessPoint }
        if any(["switch", "procurve", "catalyst", "usw-", "gs108", "gs308", "tl-sg"]) { return .switchDevice }
        if any(["ubiquiti", "ruckus", "aruba", "cambium", "engenius", "meraki", "grandstream", "mist systems", "tp-link eap", "omada"]) { return .accessPoint }
        if any(["router", "fritz", "edgerouter", "mikrotik", "routerboard", "livebox", "meo", "vodafone", "nos ", "pfsense", "opnsense"]) && (ports.contains(53) || ports.contains(80)) { return .router }
        if anySvc(["ipp", "printer", "pdl-datastream", "scanner", "uscan"]) || ports.contains(9100) || ports.contains(631) || ports.contains(515)
            || any(["printer", "epson", "brother", "laserjet", "officejet", "kyocera", "ricoh", "lexmark", "xerox"]) { return .printer }
        if ports.contains(554) || anySvc(["rtsp"]) || any(["camera", "hikvision", "dahua", "reolink", "axis ", "ezviz", "nvr", "dvr", "ipcam", "tapo c"]) { return .camera }
        if any(["synology", "qnap", "diskstation", "nas", "truenas", "unraid", "asustor"]) || (anySvc(["adisk"]) && !anySvc(["companion-link"])) { return .nas }
        if anySvc(["googlecast", "spotify-connect", "sonos", "amzn-wplay", "androidtvremote", "raop"]) && !anySvc(["companion-link", "workstation", "smb"])
            || any(["chromecast", "apple tv", "appletv", "bravia", "roku", "fire tv", "sonos", "smart tv", "webos", "tizen", "shield"]) { return .media }
        if any(["iphone", "ipad", "android", "galaxy", "pixel", "redmi", "xiaomi mi", "oneplus"]) || ports.contains(62078) { return .phone }
        if anySvc(["hap", "homekit", "hue", "matter", "esphomelib", "miio", "mqtt", "home-assistant"])
            || any(["shelly", "tasmota", "espressif", "esp32", "esp8266", "tuya", "sonoff", "philips lighting", "signify", "nest", "ring", "ecobee", "netatmo", "meross", "broadlink", "tp-link smart"]) { return .iot }
        if ports.contains(8006) || ports.contains(2375) || ports.contains(6443) || any(["proxmox", "ubuntu", "debian", "raspberry", "centos", "linux server", "esxi", "vmware"]) {
            return .server
        }
        if ports.contains(3389) || (ports.contains(445) && ports.contains(135)) { return .computer }
        if anySvc(["companion-link", "workstation", "rfb", "device-info", "sftp-ssh"]) || any(["macbook", "imac", "mac-mini", "macmini", "mac studio", "desktop", "laptop", "-pc", "thinkpad"]) { return .computer }
        if [3306, 5432, 6379, 27017, 9200, 1433].contains(where: { ports.contains($0) }) { return .server }
        if ports.contains(22) && (ports.contains(80) || ports.contains(443)) { return .server }
        if d.isSelf { return .computer }
        return .unknown
    }
}
