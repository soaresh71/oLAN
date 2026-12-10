import Foundation
import CoreWLAN
import CoreLocation
import UserNotifications

// MARK: - Notificações

final class NotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }
}

enum Notifier {
    static let delegate = NotificationDelegate()
    static var available: Bool { Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil }

    static func requestAuth() {
        guard available else { return }
        let c = UNUserNotificationCenter.current()
        c.delegate = delegate
        c.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    static func post(_ title: String, _ body: String) {
        guard available else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }
}

// MARK: - Wi-Fi

struct WiFiStatus: Hashable {
    var interfaceName: String
    var ssid: String?
    var bssid: String?
    var rssi: Int
    var noise: Int
    var channel: Int
    var band: String
    var width: String
    var txRate: Double
    var security: String
    var country: String?
    var mac: String?
    var powerOn: Bool
    var snr: Int { rssi - noise }
}

struct WiFiNetwork: Identifiable, Hashable {
    var ssid: String
    var bssid: String
    var rssi: Int
    var noise: Int
    var channel: Int
    var band: String
    var width: String
    var security: String
    var isCurrent: Bool
    var id: String { bssid.isEmpty ? "\(ssid)-\(channel)-\(rssi)" : bssid }
}

struct SignalSample: Identifiable {
    let id = UUID()
    let date: Date
    let rssi: Int
    let noise: Int
}

enum WiFiNames {
    static func band(_ raw: Int?) -> String {
        switch raw {
        case 1: return "2,4 GHz"
        case 2: return "5 GHz"
        case 3: return "6 GHz"
        default: return "—"
        }
    }
    static func width(_ raw: Int?) -> String {
        switch raw {
        case 1: return "20 MHz"
        case 2: return "40 MHz"
        case 3: return "80 MHz"
        case 4: return "160 MHz"
        default: return "—"
        }
    }
    static let security: [Int: String] = [
        0: T("Aberta"), 1: T("WEP"), 2: T("WPA Pessoal"), 3: T("WPA/WPA2 Pessoal"), 4: T("WPA2 Pessoal"), 5: T("Pessoal"),
        6: T("WEP dinâmico"), 7: T("WPA Empresarial"), 8: T("WPA/WPA2 Empresarial"), 9: T("WPA2 Empresarial"),
        10: T("Empresarial"), 11: T("WPA3 Pessoal"), 12: T("WPA3 Empresarial"), 13: T("WPA2/WPA3 Pessoal"),
        14: T("OWE (Enhanced Open)"), 15: T("OWE transição")
    ]
    static let priority = [11, 13, 12, 9, 4, 14, 15, 8, 3, 7, 2, 10, 5, 6, 1, 0]
}

@MainActor
final class WiFiService: NSObject, ObservableObject, CLLocationManagerDelegate {
    @Published var status: WiFiStatus?
    @Published var networks: [WiFiNetwork] = []
    @Published var history: [SignalSample] = []
    @Published var scanning = false
    @Published var lastError: String?
    @Published var locationAuthorized = false

    private let location = CLLocationManager()
    private var task: Task<Void, Never>?

    override init() {
        super.init()
        location.delegate = self
        updateAuth(location.authorizationStatus)
        start()
    }

    private func updateAuth(_ s: CLAuthorizationStatus) {
        locationAuthorized = (s == .authorizedAlways || s.rawValue == 4)
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let s = manager.authorizationStatus
        Task { @MainActor in
            self.updateAuth(s)
            self.refresh()
        }
    }

    func requestLocation() {
        location.requestWhenInUseAuthorization()
    }

    func start() {
        guard task == nil else { return }
        task = Task { [weak self] in
            while !Task.isCancelled {
                self?.refresh()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    func refresh() {
        guard let iface = CWWiFiClient.shared().interface() else { status = nil; return }
        let ch = iface.wlanChannel()
        let st = WiFiStatus(interfaceName: iface.interfaceName ?? "Wi-Fi",
                            ssid: iface.ssid(),
                            bssid: iface.bssid(),
                            rssi: iface.rssiValue(),
                            noise: iface.noiseMeasurement(),
                            channel: ch?.channelNumber ?? 0,
                            band: WiFiNames.band(ch.map { $0.channelBand.rawValue }),
                            width: WiFiNames.width(ch.map { $0.channelWidth.rawValue }),
                            txRate: iface.transmitRate(),
                            security: WiFiNames.security[iface.security().rawValue] ?? T("Desconhecida"),
                            country: iface.countryCode(),
                            mac: iface.hardwareAddress(),
                            powerOn: iface.powerOn())
        status = st
        if st.powerOn && st.rssi != 0 {
            history.append(SignalSample(date: Date(), rssi: st.rssi, noise: st.noise))
            if history.count > 300 { history.removeFirst(history.count - 300) }
        }
    }

    func scan() {
        guard !scanning else { return }
        scanning = true
        Task.detached {
            var nets: [WiFiNetwork] = []
            var err: String? = nil
            if let iface = CWWiFiClient.shared().interface() {
                let curB = iface.bssid()
                let curS = iface.ssid()
                do {
                    let set = try iface.scanForNetworks(withName: nil)
                    for n in set {
                        var sec = T("Desconhecida")
                        for raw in WiFiNames.priority {
                            if let s = CWSecurity(rawValue: raw), n.supportsSecurity(s) { sec = WiFiNames.security[raw] ?? sec; break }
                        }
                        let ch = n.wlanChannel
                        let bssid = n.bssid ?? ""
                        let ssid = n.ssid ?? ""
                        let current = (!bssid.isEmpty && bssid == curB) || (curB == nil && !ssid.isEmpty && ssid == curS && ch?.channelNumber == iface.wlanChannel()?.channelNumber)
                        nets.append(WiFiNetwork(ssid: ssid, bssid: bssid, rssi: n.rssiValue, noise: n.noiseMeasurement,
                                                channel: ch?.channelNumber ?? 0,
                                                band: WiFiNames.band(ch.map { $0.channelBand.rawValue }),
                                                width: WiFiNames.width(ch.map { $0.channelWidth.rawValue }),
                                                security: sec, isCurrent: current))
                    }
                } catch {
                    err = error.localizedDescription
                }
            } else {
                err = T("Sem interface Wi-Fi.")
            }
            let finalNets = nets.sorted { $0.rssi > $1.rssi }
            let finalErr = err
            await MainActor.run {
                self.networks = finalNets
                self.lastError = finalErr
                self.scanning = false
            }
        }
    }

    /// Melhor canal 2,4 GHz entre 1/6/11, ponderado pela intensidade dos vizinhos.
    var recommended24: Int? {
        let n24 = networks.filter { $0.band == "2,4 GHz" && !$0.isCurrent }
        guard !n24.isEmpty else { return nil }
        let candidates = [1, 6, 11]
        func load(_ c: Int) -> Double {
            n24.filter { abs($0.channel - c) < 5 }.reduce(0) { $0 + Double(max(0, $1.rssi + 100)) }
        }
        return candidates.min { load($0) < load($1) }
    }

    var recommended5: Int? {
        let n5 = networks.filter { $0.band == "5 GHz" && !$0.isCurrent }
        guard !n5.isEmpty else { return nil }
        let candidates = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140]
        func load(_ c: Int) -> Double {
            n5.filter { abs($0.channel - c) < 4 }.reduce(0) { $0 + Double(max(0, $1.rssi + 100)) }
        }
        return candidates.min { load($0) < load($1) }
    }
}

// MARK: - Tráfego (deste Mac)

struct RateSample: Identifiable {
    let id = UUID()
    let date: Date
    let inBps: Double
    let outBps: Double
}

struct ProcTraffic: Identifiable {
    let id = UUID()
    let name: String
    let inBps: Double
    let outBps: Double
    var total: Double { inBps + outBps }
}

struct TCPConn: Identifiable {
    let id = UUID()
    let process: String
    let pid: String
    let local: String
    let remote: String
    var remotePort: String { remote.split(separator: ":").last.map(String.init) ?? "" }
    var remoteHost: String {
        guard let i = remote.lastIndex(of: ":") else { return remote }
        return String(remote[..<i])
    }
}

enum TrafficReader {
    static func readCounters(_ iface: String) -> (UInt64, UInt64)? {
        let out = Shell.run("/usr/sbin/netstat", ["-ibn", "-I", iface], timeout: 5)
        for line in out.split(separator: "\n") {
            let cols = line.split(separator: " ", omittingEmptySubsequences: true)
            guard cols.count >= 10, String(cols[0]) == iface, cols[2].hasPrefix("<Link") else { continue }
            let n = cols.count
            if let ib = UInt64(cols[n - 5]), let ob = UInt64(cols[n - 2]) { return (ib, ob) }
        }
        return nil
    }

    static func nettop() -> [ProcTraffic] {
        let out = Shell.run("/usr/bin/nettop", ["-P", "-L", "2", "-s", "1", "-x", "-J", "bytes_in,bytes_out"], timeout: 10)
        var samples: [[String: (UInt64, UInt64)]] = []
        var cur: [String: (UInt64, UInt64)]? = nil
        var inIdx = 2, outIdx = 3, nameIdx = 1
        for raw in out.split(separator: "\n") {
            let f = raw.split(separator: ",", omittingEmptySubsequences: false).map { String($0).trimmingCharacters(in: .whitespaces) }
            if let i = f.firstIndex(of: "bytes_in") {
                if let c = cur { samples.append(c) }
                cur = [:]
                inIdx = i
                outIdx = f.firstIndex(of: "bytes_out") ?? i + 1
                nameIdx = max(0, i - 1)
                continue
            }
            guard f.count > max(inIdx, outIdx), let bi = UInt64(f[inIdx]), let bo = UInt64(f[outIdx]) else { continue }
            var name = f[nameIdx]
            if let dot = name.lastIndex(of: "."), Int(name[name.index(after: dot)...]) != nil {
                name = String(name[..<dot])
            }
            if cur == nil { cur = [:] }
            let prev = cur?[name] ?? (0, 0)
            cur?[name] = (prev.0 + bi, prev.1 + bo)
        }
        if let c = cur { samples.append(c) }
        guard let lastS = samples.last else { return [] }
        let first: [String: (UInt64, UInt64)] = samples.count >= 2 ? samples[samples.count - 2] : [:]
        return lastS.map { (k, v) -> ProcTraffic in
            let p = first[k] ?? (0, 0)
            let di = v.0 >= p.0 ? v.0 - p.0 : 0
            let dout = v.1 >= p.1 ? v.1 - p.1 : 0
            return ProcTraffic(name: k, inBps: Double(di) * 8, outBps: Double(dout) * 8)
        }
        .filter { $0.total > 0 }
        .sorted { $0.total > $1.total }
    }

    static func connections() -> [TCPConn] {
        let out = Shell.run("/usr/sbin/lsof", ["-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout: 10)
        return out.split(separator: "\n").dropFirst().compactMap { line -> TCPConn? in
            let c = line.split(separator: " ", omittingEmptySubsequences: true)
            guard c.count >= 9 else { return nil }
            let name = c[8...].joined(separator: " ")
            let parts = name.components(separatedBy: "->")
            guard parts.count == 2 else { return nil }
            let remote = parts[1].components(separatedBy: " ").first ?? parts[1]
            return TCPConn(process: String(c[0]).replacingOccurrences(of: "\\x20", with: " "),
                           pid: String(c[1]), local: parts[0], remote: remote)
        }
    }
}

@MainActor
final class TrafficService: ObservableObject {
    @Published var interfaceName = "en0"
    @Published var rates: [RateSample] = []
    @Published var processes: [ProcTraffic] = []
    @Published var connections: [TCPConn] = []
    @Published var busy = false

    private var last: (Date, UInt64, UInt64)?
    private var task: Task<Void, Never>?

    init() {
        let r = NetUtils.defaultRoute()
        if let i = r.interface { interfaceName = i }
    }

    func start() {
        guard task == nil else { return }
        task = Task { [weak self] in
            while !Task.isCancelled {
                await self?.sample()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    func stop() {
        task?.cancel()
        task = nil
    }

    func setInterface(_ name: String) {
        interfaceName = name
        last = nil
        rates = []
    }

    func sample() async {
        let name = interfaceName
        guard let c = await Task.detached(operation: { TrafficReader.readCounters(name) }).value else { return }
        let now = Date()
        if let l = last {
            let dt = now.timeIntervalSince(l.0)
            if dt > 0, c.0 >= l.1, c.1 >= l.2 {
                rates.append(RateSample(date: now, inBps: Double(c.0 - l.1) * 8 / dt, outBps: Double(c.1 - l.2) * 8 / dt))
                if rates.count > 300 { rates.removeFirst(rates.count - 300) }
            }
        }
        last = (now, c.0, c.1)
    }

    func refreshProcesses() {
        busy = true
        Task {
            let p = await Task.detached(operation: { TrafficReader.nettop() }).value
            self.processes = p
            self.busy = false
        }
    }

    func refreshConnections() {
        Task {
            self.connections = await Task.detached(operation: { TrafficReader.connections() }).value
        }
    }
}
