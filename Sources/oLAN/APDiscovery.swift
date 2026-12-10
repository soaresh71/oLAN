import Foundation
import Darwin

// Descoberta de access points e equipamentos de infraestrutura que não aparecem num varrimento IP normal.
// 1) Protocolo de descoberta Ubiquiti/UniFi (UDP 10001)
// 2) MikroTik Neighbor Discovery (MNDP, UDP 5678)
// 3) Correlação dos BSSID Wi-Fi visíveis com os MAC do inventário

struct InfraAnnouncement {
    var ip: String?
    var mac: String?
    var hostname: String?
    var model: String?
    var firmware: String?
    var ssid: String?
    var source: String
}

enum InfraDiscovery {

    static func broadcastTargets(_ subnets: [Subnet]) -> [String] {
        var t = ["255.255.255.255"]
        for s in subnets where !t.contains(s.broadcast.string) { t.append(s.broadcast.string) }
        return t
    }

    /// Envia `payload` para os destinos (broadcast) e recolhe respostas durante `seconds`.
    static func udpQuery(port: Int, payload: [UInt8], targets: [String], bindPort: Int? = nil, seconds: Double) -> [(String, [UInt8])] {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))
        if let bp = bindPort {
            var local = sockaddr_in()
            local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            local.sin_family = sa_family_t(AF_INET)
            local.sin_port = in_port_t(UInt16(bp).bigEndian)
            local.sin_addr.s_addr = INADDR_ANY
            _ = withUnsafePointer(to: &local) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        for _ in 0..<2 {
            for t in targets {
                var dest = NetUtils.sockaddrIn(t, port)
                _ = withUnsafePointer(to: &dest) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            usleep(150_000)
        }
        var out: [(String, [UInt8])] = []
        var buf = [UInt8](repeating: 0, count: 2048)
        let cap = buf.count
        let deadline = Date().addingTimeInterval(seconds)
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
            if n > 4 {
                out.append((IPv4(UInt32(bigEndian: from.sin_addr.s_addr)).string, Array(buf[0..<n])))
            }
        }
        return out
    }

    private static func str(_ v: [UInt8]) -> String? {
        let s = String(decoding: v, as: UTF8.self).trimmingCharacters(in: .controlCharacters.union(.whitespaces))
        return s.isEmpty ? nil : s
    }

    private static func mac(_ v: ArraySlice<UInt8>) -> String {
        v.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    // MARK: Ubiquiti / UniFi

    static func ubiquiti(subnets: [Subnet], seconds: Double = 2.5) -> [InfraAnnouncement] {
        let replies = udpQuery(port: 10001, payload: [0x01, 0x00, 0x00, 0x00], targets: broadcastTargets(subnets), seconds: seconds)
        var res: [InfraAnnouncement] = []
        for (src, b) in replies {
            guard b.count > 4, b[0] == 0x01 || b[0] == 0x02 else { continue }
            var a = InfraAnnouncement(ip: src, source: "Ubiquiti")
            var i = 4
            while i + 3 <= b.count {
                let t = b[i]
                let l = Int(b[i + 1]) << 8 | Int(b[i + 2])
                i += 3
                guard i + l <= b.count else { break }
                let v = Array(b[i..<(i + l)])
                i += l
                switch t {
                case 0x01: if l == 6 { a.mac = mac(v[0..<6]) }
                case 0x02:
                    if l == 10 {
                        if a.mac == nil { a.mac = mac(v[0..<6]) }
                        let ip = "\(v[6]).\(v[7]).\(v[8]).\(v[9])"
                        if ip != "0.0.0.0" && (a.ip == nil || a.ip == src) { a.ip = ip == src ? src : (a.ip ?? ip) }
                    }
                case 0x03: a.firmware = str(v)
                case 0x0B: a.hostname = str(v)
                case 0x0C: if a.model == nil { a.model = str(v) }
                case 0x14, 0x15: a.model = str(v) ?? a.model
                case 0x0D: a.ssid = str(v)
                default: break
                }
            }
            if a.mac != nil || a.model != nil { res.append(a) }
        }
        return res
    }

    // MARK: MikroTik MNDP

    static func mikrotik(subnets: [Subnet], seconds: Double = 2.5) -> [InfraAnnouncement] {
        let replies = udpQuery(port: 5678, payload: [0, 0, 0, 0], targets: broadcastTargets(subnets), bindPort: 5678, seconds: seconds)
        var byMAC: [String: InfraAnnouncement] = [:]
        for (src, b) in replies {
            var a = InfraAnnouncement(ip: src, source: "MikroTik")
            var i = 4
            while i + 4 <= b.count {
                let t = Int(b[i]) << 8 | Int(b[i + 1])
                let l = Int(b[i + 2]) << 8 | Int(b[i + 3])
                i += 4
                guard i + l <= b.count else { break }
                let v = Array(b[i..<(i + l)])
                i += l
                switch t {
                case 1: if l == 6 { a.mac = mac(v[0..<6]) }
                case 5: a.hostname = str(v)
                case 7: a.firmware = str(v)
                case 8: a.model = str(v) ?? a.model
                case 12: a.model = str(v) ?? a.model
                case 17: if l == 4 { a.ip = "\(v[0]).\(v[1]).\(v[2]).\(v[3])" }
                default: break
                }
            }
            if let m = a.mac { byMAC[m] = a }
        }
        return Array(byMAC.values)
    }

    /// Classificação a partir do modelo anunciado.
    static func kind(forModel model: String?) -> DeviceKind? {
        guard let m = model?.lowercased(), !m.isEmpty else { return nil }
        let apHints = ["uap", "u6", "u7", "nanohd", "flexhd", "ac-pro", "ac-lite", "ac-lr", "ac-mesh", "in-wall", "iw-hd",
                       "unifi ap", "access point", "cap", "wap", "hap ac", "audience", "nanostation", "litebeam", "rocket"]
        let swHints = ["usw", "us-8", "us-16", "us-24", "us-48", "switch", "crs", "css", "es-"]
        let rtHints = ["udm", "usg", "uxg", "ucg", "udr", "edgerouter", "er-", "rb", "ccr", "router", "gateway", "dream"]
        if swHints.contains(where: { m.contains($0) }) { return .switchDevice }
        if apHints.contains(where: { m.contains($0) }) { return .accessPoint }
        if rtHints.contains(where: { m.contains($0) }) { return .router }
        return nil
    }
}

// MARK: - Access points vistos por Wi-Fi

struct WiFiAPGroup: Identifiable, Hashable {
    var id: String
    var bssids: [String]
    var ssids: [String]
    var channels: [String]
    var bestRSSI: Int
    var vendor: String?
    var isOwnNetwork: Bool
    var hasCurrentConnection: Bool
    var matchedIP: String?

    var label: String {
        let v = vendor.map { $0 == OUIDatabase.privateLabel ? "" : $0 } ?? ""
        return v.isEmpty ? T("Access point") : "AP \(v.split(separator: " ").first.map(String.init) ?? v)"
    }
}

enum WiFiAPCorrelator {

    /// Valor numérico de um MAC, com o bit "localmente administrado" limpo (os BSSID secundários usam-no).
    static func value(_ mac: String) -> UInt64? {
        let parts = mac.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard parts.count == 6 else { return nil }
        var v: UInt64 = 0
        for (i, p) in parts.enumerated() {
            let b = i == 0 ? (p & ~0x02) : p
            v = (v << 8) | UInt64(b)
        }
        return v
    }

    static func oui(_ v: UInt64) -> UInt64 { v >> 24 }

    static func group(networks: [WiFiNetwork], ownSSIDs: Set<String>, devices: [Device]) -> [WiFiAPGroup] {
        let items = networks.compactMap { n -> (UInt64, WiFiNetwork)? in
            guard !n.bssid.isEmpty, let v = value(n.bssid) else { return nil }
            return (v, n)
        }.sorted { $0.0 < $1.0 }

        // Agrupa BSSID consecutivos (mesmo rádio/AP) — diferença ≤ 16
        var clusters: [[(UInt64, WiFiNetwork)]] = []
        for it in items {
            if var last = clusters.last, let l = last.last, oui(l.0) == oui(it.0), it.0 - l.0 <= 16 {
                last.append(it)
                clusters[clusters.count - 1] = last
            } else {
                clusters.append([it])
            }
        }

        let devMACs: [(UInt64, Device)] = devices.compactMap { d in
            guard let m = d.mac, let v = value(m), !d.isSelf else { return nil }
            return (v, d)
        }

        return clusters.map { c in
            let nets = c.map { $0.1 }
            let ssids = Array(Set(nets.map { $0.ssid }.filter { !$0.isEmpty })).sorted()
            let chans = Array(Set(nets.map { "\($0.channel) (\($0.band))" })).sorted()
            let minV = c.first!.0, maxV = c.last!.0
            // MAC com fio do AP costuma estar a poucas unidades dos BSSID
            let match = devMACs
                .filter { oui($0.0) == oui(minV) && $0.0 + 64 >= minV && $0.0 <= maxV + 64 }
                .min { a, b in
                    let da = a.0 > minV ? a.0 - minV : minV - a.0
                    let db = b.0 > minV ? b.0 - minV : minV - b.0
                    return da < db
                }
            let own = !ownSSIDs.isEmpty && !Set(ssids).isDisjoint(with: ownSSIDs)
            return WiFiAPGroup(id: nets.map { $0.bssid }.sorted().first ?? UUID().uuidString,
                               bssids: nets.map { $0.bssid }.sorted(),
                               ssids: ssids,
                               channels: chans,
                               bestRSSI: nets.map { $0.rssi }.max() ?? -100,
                               vendor: OUIDatabase.shared.vendor(for: nets[0].bssid),
                               isOwnNetwork: own || match != nil,
                               hasCurrentConnection: nets.contains { $0.isCurrent },
                               matchedIP: match?.1.ip)
        }
        .sorted { a, b in
            if a.isOwnNetwork != b.isOwnNetwork { return a.isOwnNetwork }
            return a.bestRSSI > b.bestRSSI
        }
    }
}
