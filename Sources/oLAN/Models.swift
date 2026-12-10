import Foundation
import SwiftUI

// MARK: - Tipos de equipamento

enum DeviceKind: String, Codable, CaseIterable, Identifiable {
    case router, switchDevice, accessPoint, computer, server, nas, printer, camera, media, iot, phone, unknown

    var id: String { rawValue }

    var label: String {
        switch self {
        case .router: return T("Router / Gateway")
        case .switchDevice: return T("Switch")
        case .accessPoint: return T("Access Point")
        case .computer: return T("Computador")
        case .server: return T("Servidor")
        case .nas: return T("NAS")
        case .printer: return T("Impressora")
        case .camera: return T("Câmara IP")
        case .media: return T("TV / Multimédia")
        case .iot: return T("IoT / Domótica")
        case .phone: return T("Telemóvel / Tablet")
        case .unknown: return T("Desconhecido")
        }
    }

    var symbol: String {
        switch self {
        case .router: return "wifi.router"
        case .switchDevice: return "rectangle.connected.to.line.below"
        case .accessPoint: return "antenna.radiowaves.left.and.right"
        case .computer: return "desktopcomputer"
        case .server: return "server.rack"
        case .nas: return "externaldrive.connected.to.line.below"
        case .printer: return "printer"
        case .camera: return "web.camera"
        case .media: return "tv"
        case .iot: return "lightbulb"
        case .phone: return "iphone"
        case .unknown: return "questionmark.circle"
        }
    }

    var color: Color {
        switch self {
        case .router: return .blue
        case .switchDevice: return .indigo
        case .accessPoint: return .teal
        case .computer: return .cyan
        case .server: return .purple
        case .nas: return .brown
        case .printer: return .mint
        case .camera: return .red
        case .media: return .orange
        case .iot: return .yellow
        case .phone: return .pink
        case .unknown: return .gray
        }
    }

    var isInfrastructure: Bool { self == .router || self == .switchDevice || self == .accessPoint }
}

// MARK: - Portas e SNMP

struct OpenPort: Codable, Hashable, Identifiable {
    var port: Int
    var proto: String = "tcp"
    var service: String
    var banner: String? = nil
    var id: String { "\(proto)/\(port)" }
}

struct SNMPInterface: Codable, Hashable, Identifiable {
    var index: Int
    var name: String
    var descr: String
    var alias: String
    var speedMbps: Int
    var operUp: Bool
    var mac: String
    var pvid: Int?
    var macsLearned: [String]
    var id: Int { index }
}

struct SNMPNeighbor: Codable, Hashable, Identifiable {
    var id = UUID()
    var proto: String
    var localPort: String
    var remoteName: String
    var remotePort: String
}

struct VLANInfo: Codable, Hashable, Identifiable {
    var vlanID: Int
    var name: String
    var id: Int { vlanID }
}

struct SNMPInfo: Codable, Hashable {
    var community: String
    var version: String
    var sysName: String
    var sysDescr: String
    var sysLocation: String
    var sysContact: String
    var sysObjectID: String
    var interfaces: [SNMPInterface]
    var neighbors: [SNMPNeighbor]
    var vlans: [VLANInfo]
    var stpRoot: String?
    var stpRootPort: Int?
}

// MARK: - Equipamento

struct Device: Codable, Identifiable, Hashable {
    var ip: String
    var mac: String? = nil
    var vendor: String? = nil
    var hostname: String? = nil
    var bonjourNames: [String] = []
    var bonjourServices: [String] = []
    var model: String? = nil
    var upnp: String? = nil
    var openPorts: [OpenPort] = []
    var kind: DeviceKind = .unknown
    var kindLocked: Bool = false
    var latencyMs: Double? = nil
    var firstSeen: Date = Date()
    var lastSeen: Date = Date()
    var isOnline: Bool = true
    var isGateway: Bool = false
    var isSelf: Bool = false
    var snmp: SNMPInfo? = nil
    var customName: String? = nil
    var notes: String = ""
    var tags: [String] = []
    var known: Bool = false
    var watched: Bool = false
    // Campos acrescentados (opcionais para compatibilidade com dados já guardados)
    var webTitles: [String: String]? = nil      // porta -> título da página web
    var wifiSSIDs: [String]? = nil              // SSID emitidos (se for AP)
    var bssids: [String]? = nil
    var firmware: String? = nil
    var discoverySources: [String]? = nil       // Ubiquiti, MikroTik, Wi-Fi…
    var isVirtual: Bool? = nil                  // AP visto só por Wi-Fi (sem IP)
    var manualParent: String? = nil             // IP do AP/switch/router a que está ligado (definido pelo utilizador)
    var manualWireless: Bool? = nil             // true = Wi-Fi, false = cabo
    var manualPort: String? = nil               // porta do switch (cabo)
    var manualSSID: String? = nil               // rede Wi-Fi (SSID)

    var id: String { ip }
    var ipValue: UInt32 { IPv4(ip)?.value ?? 0 }

    var displayName: String {
        if let c = customName, !c.isEmpty { return c }
        if let s = snmp?.sysName, !s.isEmpty { return s }
        if let b = bonjourNames.first, !b.isEmpty { return b }
        if let h = hostname, !h.isEmpty { return Device.cleanHost(h) }
        if isGateway { return "Gateway" }
        if isSelf { return T("Este Mac") }
        return ip
    }

    static func cleanHost(_ h: String) -> String {
        var s = h
        while s.hasSuffix(".") { s.removeLast() }
        if s.hasSuffix(".local") { s = String(s.dropLast(6)) }
        return s
    }

    var macSort: String { mac ?? "" }
    var vendorSort: String { vendor ?? "" }
    var kindLabel: String { kind.label }
    var latencySort: Double { latencyMs ?? .greatestFiniteMagnitude }
    var portsText: String { openPorts.sorted { $0.port < $1.port }.map { String($0.port) }.joined(separator: ", ") }
    var statusSort: Int { isOnline ? 0 : 1 }
}

// MARK: - Eventos

enum EventType: String, Codable, CaseIterable {
    case novo, desaparecido, regressou, portaAberta, portaFechada, macAlterado, emBaixo, recuperado, info

    var label: String {
        switch self {
        case .novo: return T("Novo equipamento")
        case .desaparecido: return T("Desapareceu")
        case .regressou: return T("Regressou")
        case .portaAberta: return T("Porta aberta")
        case .portaFechada: return T("Porta fechada")
        case .macAlterado: return T("MAC alterado")
        case .emBaixo: return T("Em baixo")
        case .recuperado: return T("Recuperado")
        case .info: return T("Informação")
        }
    }

    var symbol: String {
        switch self {
        case .novo: return "plus.circle.fill"
        case .desaparecido: return "minus.circle.fill"
        case .regressou: return "arrow.uturn.backward.circle.fill"
        case .portaAberta: return "lock.open.fill"
        case .portaFechada: return "lock.fill"
        case .macAlterado: return "exclamationmark.triangle.fill"
        case .emBaixo: return "xmark.octagon.fill"
        case .recuperado: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        }
    }

    var color: Color {
        switch self {
        case .novo, .regressou, .recuperado: return .green
        case .desaparecido, .emBaixo: return .red
        case .portaAberta, .macAlterado: return .orange
        case .portaFechada: return .blue
        case .info: return .secondary
        }
    }
}

struct ChangeEvent: Codable, Identifiable, Hashable {
    var id = UUID()
    var date = Date()
    var type: EventType
    var ip: String
    var message: String
}

// MARK: - Auditoria

enum Severity: Int, Codable, CaseIterable, Comparable {
    case alta = 0, media, baixa, info

    static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }

    var label: String {
        switch self {
        case .alta: return T("Alta")
        case .media: return T("Média")
        case .baixa: return T("Baixa")
        case .info: return T("Informação")
        }
    }

    var color: Color {
        switch self {
        case .alta: return .red
        case .media: return .orange
        case .baixa: return .yellow
        case .info: return .blue
        }
    }

    var weight: Int {
        switch self {
        case .alta: return 15
        case .media: return 7
        case .baixa: return 3
        case .info: return 0
        }
    }
}

enum AuditBlock: String, Codable, CaseIterable, Identifiable {
    case exposure, router, wifi, segmentation, behaviour
    var id: String { rawValue }
    var title: String {
        switch self {
        case .exposure: return T("Exposição local")
        case .router: return T("Router e Internet")
        case .wifi: return T("Wi-Fi")
        case .segmentation: return T("Segmentação")
        case .behaviour: return T("Comportamento")
        }
    }
}

enum FindingState: String, Codable {
    case new, same, worse
    var label: String {
        switch self {
        case .new: return T("Novo")
        case .same: return T("Mantém-se")
        case .worse: return T("Piorou")
        }
    }
}

struct Finding: Identifiable, Hashable, Codable {
    var code: String
    var severity: Severity
    var block: AuditBlock = .exposure
    var title: String
    var detail: String
    var recommendation: String
    var ip: String? = nil
    var target: String? = nil
    var link: String? = nil
    var state: FindingState = .new
    var id: String { code + "|" + (ip ?? "") }
}

// MARK: - Histórico e monitorização

struct ScanSnapshot: Codable, Identifiable, Hashable {
    var id = UUID()
    var date: Date
    var subnet: String
    var online: Int
    var total: Int
    var durationSec: Double
}

struct LatencySample: Identifiable, Hashable {
    let id = UUID()
    var date: Date
    var ms: Double?
}

struct MonitorState: Identifiable {
    var id: String
    var label: String
    var samples: [LatencySample] = []
    var up: Bool? = nil
    var fails: Int = 0
    var lastChange: Date? = nil

    var loss: Double {
        guard !samples.isEmpty else { return 0 }
        return Double(samples.filter { $0.ms == nil }.count) / Double(samples.count)
    }

    var average: Double? {
        let v = samples.compactMap { $0.ms }
        guard !v.isEmpty else { return nil }
        return v.reduce(0, +) / Double(v.count)
    }

    var last: Double? { samples.last?.ms }
}

// MARK: - Definições

enum PortProfile: String, Codable, CaseIterable, Identifiable {
    case rapido, alargado, completo
    var id: String { rawValue }
    var label: String {
        switch self {
        case .rapido: return T("Rápido (≈25 portas)")
        case .alargado: return T("Alargado (≈75 portas)")
        case .completo: return T("Completo (1–1024 + comuns)")
        }
    }
    var ports: [Int] {
        switch self {
        case .rapido: return PortCatalog.quick
        case .alargado: return PortCatalog.extended
        case .completo: return PortCatalog.full
        }
    }
}

struct AppSettings: Codable, Equatable {
    var subnetOverride: String = ""
    var portProfile: PortProfile = .alargado
    var useICMP: Bool = true
    var snmpEnabled: Bool = true
    var snmpCommunities: [String] = ["public"]
    var autoScanMinutes: Int = 0
    var monitorEnabled: Bool = true
    var monitorIntervalSec: Int = 30
    var notifyNewDevices: Bool = true
    var notifyDown: Bool = true
    var extraTargets: [String] = []
    var extraSubnets: [String] = []
    // Controlador UniFi (palavra-passe no Porta-chaves)
    var unifiEnabled: Bool = false
    var unifiURL: String = ""
    var unifiUser: String = ""
    var unifiSite: String = "default"
    // NetFlow v5 enviado pelo router
    var netflowEnabled: Bool = false
    var netflowPort: Int = 2055
    // Geolocalização e listas de ameaças
    var geoOnline: Bool = true
    var threatLists: Bool = true
    var originOverride: String = ""
    // Auditoria de segurança
    var auditDeepPorts: Bool = true
    var auditUPnP: Bool = true
    var auditSegmentation: Bool = true
    var auditBehaviour: Bool = true
    var acceptedFindings: [String] = []

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = AppSettings()
        subnetOverride = try c.decodeIfPresent(String.self, forKey: .subnetOverride) ?? d.subnetOverride
        portProfile = try c.decodeIfPresent(PortProfile.self, forKey: .portProfile) ?? d.portProfile
        useICMP = try c.decodeIfPresent(Bool.self, forKey: .useICMP) ?? d.useICMP
        snmpEnabled = try c.decodeIfPresent(Bool.self, forKey: .snmpEnabled) ?? d.snmpEnabled
        snmpCommunities = try c.decodeIfPresent([String].self, forKey: .snmpCommunities) ?? d.snmpCommunities
        autoScanMinutes = try c.decodeIfPresent(Int.self, forKey: .autoScanMinutes) ?? d.autoScanMinutes
        monitorEnabled = try c.decodeIfPresent(Bool.self, forKey: .monitorEnabled) ?? d.monitorEnabled
        monitorIntervalSec = try c.decodeIfPresent(Int.self, forKey: .monitorIntervalSec) ?? d.monitorIntervalSec
        notifyNewDevices = try c.decodeIfPresent(Bool.self, forKey: .notifyNewDevices) ?? d.notifyNewDevices
        notifyDown = try c.decodeIfPresent(Bool.self, forKey: .notifyDown) ?? d.notifyDown
        extraTargets = try c.decodeIfPresent([String].self, forKey: .extraTargets) ?? d.extraTargets
        extraSubnets = try c.decodeIfPresent([String].self, forKey: .extraSubnets) ?? d.extraSubnets
        unifiEnabled = try c.decodeIfPresent(Bool.self, forKey: .unifiEnabled) ?? d.unifiEnabled
        unifiURL = try c.decodeIfPresent(String.self, forKey: .unifiURL) ?? d.unifiURL
        unifiUser = try c.decodeIfPresent(String.self, forKey: .unifiUser) ?? d.unifiUser
        unifiSite = try c.decodeIfPresent(String.self, forKey: .unifiSite) ?? d.unifiSite
        netflowEnabled = try c.decodeIfPresent(Bool.self, forKey: .netflowEnabled) ?? d.netflowEnabled
        netflowPort = try c.decodeIfPresent(Int.self, forKey: .netflowPort) ?? d.netflowPort
        geoOnline = try c.decodeIfPresent(Bool.self, forKey: .geoOnline) ?? d.geoOnline
        threatLists = try c.decodeIfPresent(Bool.self, forKey: .threatLists) ?? d.threatLists
        originOverride = try c.decodeIfPresent(String.self, forKey: .originOverride) ?? d.originOverride
        auditDeepPorts = try c.decodeIfPresent(Bool.self, forKey: .auditDeepPorts) ?? d.auditDeepPorts
        auditUPnP = try c.decodeIfPresent(Bool.self, forKey: .auditUPnP) ?? d.auditUPnP
        auditSegmentation = try c.decodeIfPresent(Bool.self, forKey: .auditSegmentation) ?? d.auditSegmentation
        auditBehaviour = try c.decodeIfPresent(Bool.self, forKey: .auditBehaviour) ?? d.auditBehaviour
        acceptedFindings = try c.decodeIfPresent([String].self, forKey: .acceptedFindings) ?? d.acceptedFindings
    }
}

// MARK: - Catálogo de portas

enum PortCatalog {
    static let names: [Int: String] = [
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP alt",
        88: "Kerberos", 110: "POP3", 111: "RPC", 135: "MS-RPC", 139: "NetBIOS", 143: "IMAP",
        389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 515: "LPD", 548: "AFP", 554: "RTSP",
        587: "SMTP Submission", 631: "IPP (impressão)", 636: "LDAPS", 873: "rsync", 993: "IMAPS",
        995: "POP3S", 1080: "SOCKS", 1433: "MS SQL", 1883: "MQTT", 2049: "NFS", 2375: "Docker API",
        2376: "Docker TLS", 3000: "HTTP (dev)", 3306: "MySQL", 3389: "Remote Desktop", 5000: "HTTP / UPnP",
        5001: "HTTPS alt", 5432: "PostgreSQL", 5555: "Android ADB", 5900: "VNC", 6379: "Redis",
        6443: "Kubernetes API", 7000: "AirPlay", 8000: "HTTP alt", 8006: "Proxmox VE", 8008: "HTTP alt",
        8009: "Chromecast", 8080: "HTTP proxy/alt", 8081: "HTTP alt", 8123: "Home Assistant",
        8443: "HTTPS alt", 8883: "MQTT TLS", 9000: "HTTP alt / Portainer", 9090: "Cockpit / Prometheus",
        9100: "Impressão RAW", 9200: "Elasticsearch", 10000: "Webmin", 11211: "Memcached",
        27017: "MongoDB", 32400: "Plex", 49152: "UPnP", 62078: "iOS (lockdown)"
    ]

    static let aliveProbe = [80, 443, 22, 445, 139, 62078, 7000, 8080, 554, 53, 9100, 5000]

    static let quick = [21, 22, 23, 53, 80, 139, 443, 445, 548, 554, 631, 1883, 2375, 3389,
                        5000, 5001, 5900, 7000, 8006, 8080, 8123, 8443, 9100, 32400, 62078]

    static let extended: [Int] = names.keys.sorted()

    static let full: [Int] = Array(Set(Array(1...1024) + extended)).sorted()

    static func name(_ p: Int) -> String { names[p] ?? "—" }
}

// MARK: - Links de acesso

struct AccessLink: Identifiable, Hashable {
    var label: String
    var url: URL
    var symbol: String
    var isAdmin: Bool
    var id: String { url.absoluteString }
}

enum AccessLinks {
    static let httpsPorts: Set<Int> = [443, 8443, 5001, 8006, 10000, 9443, 4443, 7443, 8843]
    static let httpPorts: Set<Int> = [80, 81, 3000, 5000, 7080, 8000, 8008, 8080, 8081, 8123, 8880, 9000, 9090, 32400, 631]

    static func links(for d: Device) -> [AccessLink] {
        guard d.isVirtual != true else { return [] }
        var out: [AccessLink] = []
        let ports = Set(d.openPorts.map { $0.port })
        func add(_ label: String, _ s: String, _ sym: String, admin: Bool = false) {
            if let u = URL(string: s), !out.contains(where: { $0.url == u }) { out.append(AccessLink(label: label, url: u, symbol: sym, isAdmin: admin)) }
        }
        for p in d.openPorts.map({ $0.port }).sorted() {
            let title = d.webTitles?[String(p)]
            if httpsPorts.contains(p) {
                let suffix = p == 443 ? "" : ":\(p)"
                add(title ?? webLabel(p, https: true), "https://\(d.ip)\(suffix)/", "lock.shield", admin: true)
            } else if httpPorts.contains(p) {
                let suffix = p == 80 ? "" : ":\(p)"
                let path = p == 32400 ? "/web" : "/"
                add(title ?? webLabel(p, https: false), "http://\(d.ip)\(suffix)\(path)", p == 631 ? "printer" : "globe", admin: true)
            }
        }
        if d.isGateway && !ports.contains(80) && !ports.contains(443) {
            add(T("Administração do router"), "http://\(d.ip)/", "wifi.router", admin: true)
        }
        if ports.contains(22) { add(T("SSH (Terminal)"), "ssh://\(d.ip)", "terminal") }
        if ports.contains(445) || ports.contains(139) { add(T("Partilhas SMB (Finder)"), "smb://\(d.ip)", "folder") }
        if ports.contains(548) { add(T("Partilhas AFP (Finder)"), "afp://\(d.ip)", "folder") }
        if ports.contains(2049) { add(T("NFS (Finder)"), "nfs://\(d.ip)", "folder") }
        if ports.contains(21) { add("FTP", "ftp://\(d.ip)", "arrow.up.arrow.down.circle") }
        if ports.contains(5900) && !d.isSelf { add(T("Partilha de ecrã (VNC)"), "vnc://\(d.ip)", "display") }
        if ports.contains(3389) { add(T("Remote Desktop"), "rdp://full%20address=s:\(d.ip):3389", "display.2") }
        if ports.contains(554) { add(T("Vídeo RTSP"), "rtsp://\(d.ip):554/", "video") }
        if ports.contains(23) { add("Telnet", "telnet://\(d.ip)", "terminal") }
        return out
    }

    static func webLabel(_ p: Int, https: Bool) -> String {
        switch p {
        case 8006: return "Proxmox VE"
        case 8123: return "Home Assistant"
        case 32400: return "Plex"
        case 631: return T("Impressora (CUPS/IPP)")
        case 5000, 5001: return T("Painel web (porta %ld)", p)
        case 9000: return T("Painel web / Portainer")
        case 9090: return "Cockpit / Prometheus"
        case 10000: return "Webmin"
        default: return https ? (p == 443 ? T("Página web (HTTPS)") : T("Página web HTTPS :%ld", p)) : (p == 80 ? T("Página web") : T("Página web :%ld", p))
        }
    }

    static func primary(for d: Device) -> AccessLink? {
        let l = links(for: d)
        return l.first { $0.isAdmin } ?? l.first
    }
}

// MARK: - Utilitários

extension String {
    var nonEmpty: String? { isEmpty ? nil : self }
}

func formatBits(_ bps: Double) -> String {
    let units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]
    var v = bps
    var i = 0
    while v >= 1000 && i < units.count - 1 { v /= 1000; i += 1 }
    return String(format: i == 0 ? "%.0f %@" : "%.1f %@", v, units[i])
}

func formatMs(_ ms: Double?) -> String {
    guard let ms else { return "—" }
    return ms < 10 ? String(format: "%.1f ms", ms) : String(format: "%.0f ms", ms)
}
