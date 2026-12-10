import Foundation
import SwiftUI

// MARK: - Formatos

func formatBytes(_ b: UInt64) -> String {
    let f = ByteCountFormatter()
    f.countStyle = .decimal
    f.allowedUnits = [.useKB, .useMB, .useGB, .useTB]
    return f.string(fromByteCount: Int64(clamping: b))
}

func ssidColor(_ ssid: String) -> Color {
    let palette: [Color] = [Color(red: 0.06, green: 0.46, blue: 0.43), Color(red: 0.76, green: 0.25, blue: 0.05),
                            Color(red: 0.11, green: 0.31, blue: 0.54), Color(red: 0.45, green: 0.25, blue: 0.62),
                            Color(red: 0.75, green: 0.18, blue: 0.42), Color(red: 0.45, green: 0.36, blue: 0.20)]
    let h = ssid.unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) & 0x7FFFFFFF }
    return palette[h % palette.count]
}

// MARK: - Redes Wi-Fi por access point

struct WiFiClientRow: Identifiable, Hashable {
    var id: String
    var name: String
    var ip: String
    var mac: String
    var vendor: String
    var band: String
    var rssi: Int?
    var rate: String
    var uptime: String
    var ssid: String
    var vlan: String
    var apID: String
    var apName: String
    var rssiSort: Int { rssi ?? -200 }
}

struct SSIDGroup: Identifiable, Hashable {
    var ssid: String
    var vlan: String
    var clients: [WiFiClientRow]
    var id: String { ssid }
}

struct APNode: Identifiable, Hashable {
    var id: String
    var name: String
    var model: String
    var ip: String
    var mac: String
    var port: String
    var channels: String
    var groups: [SSIDGroup]
    var clientCount: Int { groups.reduce(0) { $0 + $1.clients.count } }
}

struct WiredRow: Identifiable, Hashable {
    var id: String
    var name: String
    var ip: String
    var vendor: String
    var port: String
}

struct WiFiTopology {
    var aps: [APNode] = []
    var wired: [WiredRow] = []
    var unassigned: [WiFiClientRow] = []
    var source: String = ""
    var allClients: [WiFiClientRow] { aps.flatMap { $0.groups.flatMap { $0.clients } } }
    var bySSID: [SSIDGroup] {
        var d: [String: SSIDGroup] = [:]
        for c in allClients {
            var g = d[c.ssid] ?? SSIDGroup(ssid: c.ssid, vlan: c.vlan, clients: [])
            g.clients.append(c)
            d[c.ssid] = g
        }
        return d.values.sorted { $0.clients.count > $1.clients.count }
    }
}

// MARK: - Auditoria de tráfego

struct DeviceUsage: Codable, Identifiable, Hashable {
    var ip: String
    var name: String
    var via: String
    var down: UInt64
    var up: UInt64
    var id: String { ip }
    var total: UInt64 { down + up }
}

struct DestinationUsage: Codable, Identifiable, Hashable {
    var ip: String
    var domain: String?
    var org: String?
    var city: String?
    var country: String?
    var cc: String?
    var lat: Double?
    var lon: Double?
    var down: UInt64
    var up: UInt64
    var conns: Int
    var devices: [String]
    var ports: [Int]
    var malicious: Bool
    var id: String { ip }
    var total: UInt64 { down + up }
    var domainSort: String { domain ?? ip }
    var orgSort: String { org ?? "~" }
    var locationSort: String { (country ?? "~") + " " + (city ?? "") }
    var deviceCount: Int { devices.count }
    var location: String {
        let parts = [city, country].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? "—" : parts.joined(separator: ", ")
    }
}

struct TrafficAuditRecord: Codable, Identifiable, Hashable {
    var id = UUID()
    var start: Date
    var end: Date?
    var devices: [DeviceUsage]
    var dests: [DestinationUsage]
    var sources: [String]
    var totalDown: UInt64 { devices.reduce(0) { $0 + $1.down } }
    var totalUp: UInt64 { devices.reduce(0) { $0 + $1.up } }
    var duration: TimeInterval { (end ?? Date()).timeIntervalSince(start) }
    var countries: Int { Set(dests.compactMap { $0.cc }.filter { !$0.isEmpty }).count }
}

// MARK: - Auditoria de segurança

struct SecurityAuditRecord: Codable, Identifiable, Hashable {
    var id = UUID()
    var date: Date
    var duration: Double
    var score: Int
    var findings: [Finding]
    var blockNotes: [String: String]
    var resolved: [String]
    func count(_ s: Severity) -> Int { findings.filter { $0.severity == s }.count }
}

// MARK: - Quarentena

enum QuarantineMode: String, Codable, CaseIterable, Identifiable {
    case watch, isolate, block
    var id: String { rawValue }
    var label: String {
        switch self {
        case .watch: return T("Vigiar")
        case .isolate: return T("Isolar")
        case .block: return T("Bloquear")
        }
    }
    var color: Color {
        switch self {
        case .watch: return Color(red: 0.06, green: 0.37, blue: 0.34)
        case .isolate: return Color(red: 0.54, green: 0.29, blue: 0.02)
        case .block: return Color(red: 0.60, green: 0.11, blue: 0.11)
        }
    }
    var explanation: String {
        switch self {
        case .watch: return T("Só observa: registo detalhado, alertas e histórico. Funciona sempre.")
        case .isolate: return T("Move o equipamento para uma VLAN de quarentena com acesso só à Internet. Requer controlador dos APs ou switch gerível.")
        case .block: return T("Corta o acesso no router ou no controlador. Requer controlador UniFi para ser automático.")
        }
    }
}

struct QuarantineRules: Codable, Hashable {
    var uploadMBPerHour: Double = 50
    var alertNewCountry = true
    var alertLateral = true
    var alertNewPorts = true
    var alertMalicious = true
}

struct QuarantineEvent: Codable, Identifiable, Hashable {
    var id = UUID()
    var date = Date()
    var severity: Severity
    var text: String
}

struct QuarantineSample: Codable, Identifiable, Hashable {
    var hour: Date
    var down: UInt64
    var up: UInt64
    var id: Date { hour }
}

struct QuarantineItem: Codable, Identifiable, Hashable {
    var id = UUID()
    var target: String
    var isExternal: Bool
    var label: String
    var mode: QuarantineMode = .watch
    var reason: String
    var since = Date()
    var rules = QuarantineRules()
    var events: [QuarantineEvent] = []
    var samples: [QuarantineSample] = []
    var countries: [String] = []
    var ports: [Int] = []
    var dests: [String: UInt64] = [:]
    var actionNote: String? = nil
    var lastUploadAlertHour: Date? = nil
}
