import Foundation
import Darwin

// Cliente SNMP v1/v2c mínimo (GET / GETNEXT), com codificação BER própria.

enum SNMPValue: Hashable {
    case octets([UInt8])
    case integer(Int)
    case oid(String)
    case ip(String)
    case unsigned(UInt64)
    case timeticks(UInt64)
    case null
    case noSuch
    case endOfMib

    var text: String {
        switch self {
        case .octets(var b):
            while let l = b.last, l == 0 { b.removeLast() }
            if b.isEmpty { return "" }
            if let s = String(bytes: b, encoding: .utf8),
               s.unicodeScalars.allSatisfy({ $0.value >= 32 || $0 == "\n" || $0 == "\r" || $0 == "\t" }) {
                return s.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            return b.map { String(format: "%02X", $0) }.joined(separator: ":")
        case .integer(let i): return String(i)
        case .oid(let o): return o
        case .ip(let s): return s
        case .unsigned(let u), .timeticks(let u): return String(u)
        default: return ""
        }
    }

    var intValue: Int? {
        switch self {
        case .integer(let i): return i
        case .unsigned(let u), .timeticks(let u): return Int(clamping: u)
        default: return nil
        }
    }

    var isValue: Bool {
        switch self {
        case .null, .noSuch, .endOfMib: return false
        default: return true
        }
    }

    var hexMAC: String? {
        if case .octets(let b) = self, b.count == 6 {
            return b.map { String(format: "%02X", $0) }.joined(separator: ":")
        }
        return nil
    }
}

enum BER {
    struct TLV {
        let tag: UInt8
        let value: ArraySlice<UInt8>
    }

    static func length(_ n: Int) -> [UInt8] {
        if n < 128 { return [UInt8(n)] }
        var bytes: [UInt8] = []
        var v = n
        while v > 0 { bytes.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    static func tlv(_ tag: UInt8, _ c: [UInt8]) -> [UInt8] { [tag] + length(c.count) + c }

    static func integer(_ v: Int) -> [UInt8] {
        var bytes: [UInt8] = []
        var x = v
        repeat {
            bytes.insert(UInt8(truncatingIfNeeded: x), at: 0)
            x >>= 8
        } while !((x == 0 && bytes[0] & 0x80 == 0) || (x == -1 && bytes[0] & 0x80 != 0))
        return tlv(0x02, bytes)
    }

    static func octets(_ s: String) -> [UInt8] { tlv(0x04, Array(s.utf8)) }

    static let null: [UInt8] = [0x05, 0x00]

    static func oid(_ s: String) -> [UInt8] {
        let parts = s.split(separator: ".").compactMap { UInt($0) }
        guard parts.count >= 2 else { return tlv(0x06, []) }
        var out: [UInt8] = [UInt8(parts[0] * 40 + parts[1])]
        for p in parts.dropFirst(2) {
            var stack: [UInt8] = [UInt8(p & 0x7F)]
            var v = p >> 7
            while v > 0 { stack.append(UInt8(v & 0x7F) | 0x80); v >>= 7 }
            out += stack.reversed()
        }
        return tlv(0x06, out)
    }

    static func parse(_ b: ArraySlice<UInt8>) -> [TLV] {
        var out: [TLV] = []
        var i = b.startIndex
        while i < b.endIndex {
            let tag = b[i]
            i += 1
            guard i < b.endIndex else { break }
            var len = Int(b[i])
            i += 1
            if len & 0x80 != 0 {
                let n = len & 0x7F
                guard n <= 4 else { break }
                len = 0
                for _ in 0..<n {
                    guard i < b.endIndex else { return out }
                    len = (len << 8) | Int(b[i])
                    i += 1
                }
            }
            guard len >= 0, i + len <= b.endIndex else { break }
            out.append(TLV(tag: tag, value: b[i..<(i + len)]))
            i += len
        }
        return out
    }

    static func decodeInt(_ b: ArraySlice<UInt8>) -> Int {
        guard let f = b.first else { return 0 }
        var v = Int(Int8(bitPattern: f))
        for x in b.dropFirst() { v = (v << 8) | Int(x) }
        return v
    }

    static func decodeUInt(_ b: ArraySlice<UInt8>) -> UInt64 {
        var v: UInt64 = 0
        for x in b { v = (v << 8) | UInt64(x) }
        return v
    }

    static func decodeOID(_ b: ArraySlice<UInt8>) -> String {
        guard let f = b.first else { return "" }
        var parts: [UInt] = f < 80 ? [UInt(f / 40), UInt(f % 40)] : [2, UInt(f) - 80]
        var v: UInt = 0
        for x in b.dropFirst() {
            v = (v << 7) | UInt(x & 0x7F)
            if x & 0x80 == 0 { parts.append(v); v = 0 }
        }
        return parts.map { String($0) }.joined(separator: ".")
    }

    static func decodeValue(_ t: TLV) -> SNMPValue {
        switch t.tag {
        case 0x02: return .integer(decodeInt(t.value))
        case 0x04: return .octets(Array(t.value))
        case 0x06: return .oid(decodeOID(t.value))
        case 0x40: return t.value.count == 4 ? .ip(t.value.map { String($0) }.joined(separator: ".")) : .octets(Array(t.value))
        case 0x41, 0x42, 0x46: return .unsigned(decodeUInt(t.value))
        case 0x43: return .timeticks(decodeUInt(t.value))
        case 0x05: return .null
        case 0x80, 0x81: return .noSuch
        case 0x82: return .endOfMib
        default: return .octets(Array(t.value))
        }
    }
}

final class SNMPClient {
    let host: String
    let community: String
    let version: Int   // 0 = v1, 1 = v2c
    let timeoutMs: Int
    let retries: Int

    init(host: String, community: String, version: Int, timeoutMs: Int = 800, retries: Int = 1) {
        self.host = host
        self.community = community
        self.version = version
        self.timeoutMs = timeoutMs
        self.retries = retries
    }

    func get(_ oids: [String]) -> [String: SNMPValue]? {
        guard let vbs = request(pdu: 0xA0, oids: oids) else { return nil }
        var d: [String: SNMPValue] = [:]
        for (o, v) in vbs where v.isValue { d[o] = v }
        return d
    }

    func walk(_ root: String, max: Int = 4000) -> [(String, SNMPValue)] {
        var out: [(String, SNMPValue)] = []
        var cur = root
        while out.count < max {
            guard let r = request(pdu: 0xA1, oids: [cur]), let first = r.first else { break }
            let oid = first.0
            let val = first.1
            guard oid.hasPrefix(root + "."), val.isValue, oid != cur else { break }
            out.append((oid, val))
            cur = oid
        }
        return out
    }

    private func request(pdu: UInt8, oids: [String]) -> [(String, SNMPValue)]? {
        let reqID = Int.random(in: 1...0x7FFF_FFFF)
        var vbl: [UInt8] = []
        for o in oids { vbl += BER.tlv(0x30, BER.oid(o) + BER.null) }
        let pduBytes = BER.tlv(pdu, BER.integer(reqID) + BER.integer(0) + BER.integer(0) + BER.tlv(0x30, vbl))
        let msg = BER.tlv(0x30, BER.integer(version) + BER.octets(community) + pduBytes)
        guard let resp = exchange(msg) else { return nil }
        return parseResponse(resp, reqID: reqID)
    }

    private func parseResponse(_ data: [UInt8], reqID: Int) -> [(String, SNMPValue)]? {
        guard let top = BER.parse(data[...]).first, top.tag == 0x30 else { return nil }
        let parts = BER.parse(top.value)
        guard parts.count >= 3, parts[2].tag == 0xA2 else { return nil }
        let p = BER.parse(parts[2].value)
        guard p.count >= 4, BER.decodeInt(p[0].value) == reqID else { return nil }
        if BER.decodeInt(p[1].value) != 0 { return [] }
        var out: [(String, SNMPValue)] = []
        for vb in BER.parse(p[3].value) {
            let kv = BER.parse(vb.value)
            guard kv.count >= 2, kv[0].tag == 0x06 else { continue }
            out.append((BER.decodeOID(kv[0].value), BER.decodeValue(kv[1])))
        }
        return out
    }

    private func exchange(_ msg: [UInt8]) -> [UInt8]? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var addr = NetUtils.sockaddrIn(host, 161)
        let c = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard c == 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: 65535)
        let cap = buf.count
        for _ in 0...retries {
            guard send(fd, msg, msg.count, 0) == msg.count else { return nil }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&pfd, 1, Int32(timeoutMs)) > 0 {
                let n = recv(fd, &buf, cap, 0)
                return n > 0 ? Array(buf[0..<n]) : nil
            }
        }
        return nil
    }
}

enum SNMPOID {
    static let sysDescr = "1.3.6.1.2.1.1.1.0"
    static let sysObjectID = "1.3.6.1.2.1.1.2.0"
    static let sysContact = "1.3.6.1.2.1.1.4.0"
    static let sysName = "1.3.6.1.2.1.1.5.0"
    static let sysLocation = "1.3.6.1.2.1.1.6.0"
    static let ifDescr = "1.3.6.1.2.1.2.2.1.2"
    static let ifSpeed = "1.3.6.1.2.1.2.2.1.5"
    static let ifPhys = "1.3.6.1.2.1.2.2.1.6"
    static let ifOper = "1.3.6.1.2.1.2.2.1.8"
    static let ifName = "1.3.6.1.2.1.31.1.1.1.1"
    static let ifHighSpeed = "1.3.6.1.2.1.31.1.1.1.15"
    static let ifAlias = "1.3.6.1.2.1.31.1.1.1.18"
    static let lldpRemPortId = "1.0.8802.1.1.2.1.4.1.1.7"
    static let lldpRemPortDesc = "1.0.8802.1.1.2.1.4.1.1.8"
    static let lldpRemSysName = "1.0.8802.1.1.2.1.4.1.1.9"
    static let lldpLocPortId = "1.0.8802.1.1.2.1.3.7.1.3"
    static let lldpLocPortDesc = "1.0.8802.1.1.2.1.3.7.1.4"
    static let cdpDeviceId = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
    static let cdpDevicePort = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
    static let vlanName = "1.3.6.1.2.1.17.7.1.4.3.1.1"
    static let pvid = "1.3.6.1.2.1.17.7.1.4.5.1.1"
    static let basePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2"
    static let qFdbPort = "1.3.6.1.2.1.17.7.1.2.2.1.2"
    static let dFdbPort = "1.3.6.1.2.1.17.4.3.1.2"
    static let stpRoot = "1.3.6.1.2.1.17.2.5.0"
    static let stpRootPort = "1.3.6.1.2.1.17.2.7.0"
}

enum SNMPCollector {

    static func probe(ip: String, communities: [String]) -> SNMPInfo? {
        for c in communities where !c.isEmpty {
            for v in [1, 0] {
                let client = SNMPClient(host: ip, community: c, version: v, timeoutMs: 700, retries: 1)
                if let r = client.get([SNMPOID.sysDescr]), r[SNMPOID.sysDescr] != nil {
                    return collect(client)
                }
            }
        }
        return nil
    }

    static func suffix(_ oid: String, _ root: String) -> [Int] {
        oid.dropFirst(root.count + 1).split(separator: ".").compactMap { Int($0) }
    }

    static func table(_ c: SNMPClient, _ root: String) -> [[Int]: SNMPValue] {
        var d: [[Int]: SNMPValue] = [:]
        for (o, v) in c.walk(root) { d[suffix(o, root)] = v }
        return d
    }

    static func macString(_ k: [Int]) -> String {
        k.map { String(format: "%02X", $0 & 0xFF) }.joined(separator: ":")
    }

    static func collect(_ c: SNMPClient) -> SNMPInfo {
        let sys = c.get([SNMPOID.sysDescr, SNMPOID.sysObjectID, SNMPOID.sysContact, SNMPOID.sysName, SNMPOID.sysLocation]) ?? [:]
        func s(_ k: String) -> String { sys[k]?.text ?? "" }

        let descr = table(c, SNMPOID.ifDescr)
        let names = table(c, SNMPOID.ifName)
        let alias = table(c, SNMPOID.ifAlias)
        let high = table(c, SNMPOID.ifHighSpeed)
        let speed = table(c, SNMPOID.ifSpeed)
        let oper = table(c, SNMPOID.ifOper)
        let phys = table(c, SNMPOID.ifPhys)

        var ifaces: [Int: SNMPInterface] = [:]
        for (k, v) in descr {
            guard let idx = k.first else { continue }
            let hs = high[[idx]]?.intValue ?? 0
            let sp = hs > 0 ? hs : (speed[[idx]]?.intValue ?? 0) / 1_000_000
            ifaces[idx] = SNMPInterface(index: idx,
                                        name: names[[idx]]?.text.nonEmpty ?? v.text,
                                        descr: v.text,
                                        alias: alias[[idx]]?.text ?? "",
                                        speedMbps: sp,
                                        operUp: oper[[idx]]?.intValue == 1,
                                        mac: phys[[idx]]?.hexMAC ?? "",
                                        pvid: nil,
                                        macsLearned: [])
        }

        // Porta de bridge -> ifIndex
        var bp2if: [Int: Int] = [:]
        for (k, v) in table(c, SNMPOID.basePortIfIndex) {
            if let p = k.first, let i = v.intValue { bp2if[p] = i }
        }
        for (k, v) in table(c, SNMPOID.pvid) {
            guard let p = k.first, let vid = v.intValue else { continue }
            let i = bp2if[p] ?? p
            if ifaces[i] != nil { ifaces[i]?.pvid = vid }
        }

        // Tabela de encaminhamento (MAC -> porta): mapeamento físico
        var fdb: [(String, Int)] = table(c, SNMPOID.qFdbPort).compactMap { (k, v) -> (String, Int)? in
            guard k.count >= 7, let p = v.intValue, p > 0 else { return nil }
            return (macString(Array(k.suffix(6))), p)
        }
        if fdb.isEmpty {
            fdb = table(c, SNMPOID.dFdbPort).compactMap { (k, v) -> (String, Int)? in
                guard k.count == 6, let p = v.intValue, p > 0 else { return nil }
                return (macString(k), p)
            }
        }
        for (mac, port) in fdb {
            let i = bp2if[port] ?? port
            if let iface = ifaces[i], !iface.macsLearned.contains(mac) {
                ifaces[i]?.macsLearned.append(mac)
            }
        }

        // LLDP
        var locPort: [Int: String] = [:]
        for (k, v) in table(c, SNMPOID.lldpLocPortDesc) { if let p = k.first { locPort[p] = v.text } }
        for (k, v) in table(c, SNMPOID.lldpLocPortId) {
            if let p = k.first, (locPort[p] ?? "").isEmpty { locPort[p] = v.text }
        }
        let remName = table(c, SNMPOID.lldpRemSysName)
        let remPortId = table(c, SNMPOID.lldpRemPortId)
        let remPortDesc = table(c, SNMPOID.lldpRemPortDesc)
        var neighbors: [SNMPNeighbor] = []
        for (k, v) in remName {
            guard k.count >= 3 else { continue }
            let lp = k[1]
            let rp = remPortDesc[k]?.text.nonEmpty ?? remPortId[k]?.text ?? ""
            let local = locPort[lp]?.nonEmpty ?? ifaces[lp]?.name ?? "porta \(lp)"
            neighbors.append(SNMPNeighbor(proto: "LLDP", localPort: local, remoteName: v.text, remotePort: rp))
        }
        // CDP
        let cdpPort = table(c, SNMPOID.cdpDevicePort)
        for (k, v) in table(c, SNMPOID.cdpDeviceId) {
            guard let ifi = k.first else { continue }
            neighbors.append(SNMPNeighbor(proto: "CDP", localPort: ifaces[ifi]?.name ?? "if \(ifi)",
                                          remoteName: v.text, remotePort: cdpPort[k]?.text ?? ""))
        }

        let vlans = table(c, SNMPOID.vlanName).compactMap { (k, v) -> VLANInfo? in
            guard let id = k.first else { return nil }
            return VLANInfo(vlanID: id, name: v.text)
        }.sorted { $0.vlanID < $1.vlanID }

        let stp = c.get([SNMPOID.stpRoot, SNMPOID.stpRootPort]) ?? [:]

        return SNMPInfo(community: c.community,
                        version: c.version == 1 ? "v2c" : "v1",
                        sysName: s(SNMPOID.sysName),
                        sysDescr: s(SNMPOID.sysDescr),
                        sysLocation: s(SNMPOID.sysLocation),
                        sysContact: s(SNMPOID.sysContact),
                        sysObjectID: s(SNMPOID.sysObjectID),
                        interfaces: ifaces.values.sorted { $0.index < $1.index },
                        neighbors: neighbors.sorted { $0.localPort < $1.localPort },
                        vlans: vlans,
                        stpRoot: stp[SNMPOID.stpRoot]?.text.nonEmpty,
                        stpRootPort: stp[SNMPOID.stpRootPort]?.intValue)
    }
}
