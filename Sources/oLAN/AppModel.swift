import Foundation
import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct KindCount: Identifiable {
    let kind: DeviceKind
    let count: Int
    var id: String { kind.rawValue }
}

private struct PersistedState: Codable {
    var devices: [Device]
    var events: [ChangeEvent]
    var snapshots: [ScanSnapshot]
    var settings: AppSettings
    var lastScan: Date?
    var trafficAudits: [TrafficAuditRecord]?
    var securityAudits: [SecurityAuditRecord]?
    var quarantine: [QuarantineItem]?
}

@MainActor
final class AppModel: ObservableObject {
    @Published var devices: [Device] = []
    @Published var events: [ChangeEvent] = []
    @Published var snapshots: [ScanSnapshot] = []
    @Published var settings = AppSettings() {
        didSet {
            guard !isLoading, settings != oldValue else { return }
            save()
            if settings.monitorEnabled != oldValue.monitorEnabled || settings.monitorIntervalSec != oldValue.monitorIntervalSec {
                restartMonitor()
            }
            if settings.netflowEnabled != oldValue.netflowEnabled || settings.netflowPort != oldValue.netflowPort {
                applyNetFlowSetting()
            }
            if settings.unifiURL != oldValue.unifiURL || settings.unifiUser != oldValue.unifiUser || settings.unifiSite != oldValue.unifiSite || settings.unifiEnabled != oldValue.unifiEnabled {
                unifiCtl = nil
            }
            if settings.originOverride != oldValue.originOverride {
                Task { await resolveOrigin() }
            }
        }
    }

    @Published var scanning = false
    @Published var progress: Double = 0
    @Published var phase = T("Pronto")
    @Published var currentSubnet: Subnet?
    @Published var interfaces: [LocalInterface] = []
    @Published var gatewayIP: String?
    @Published var activeInterface: String?
    @Published var dnsServers: [String] = []
    @Published var publicIP: String?
    @Published var lastScan: Date?
    @Published var monitorStates: [String: MonitorState] = [:]
    @Published var findings: [Finding] = []
    @Published var ouiStatus = ""
    @Published var deepScanning: Set<String> = []
    @Published var selectedDeviceIP: String?
    @Published var wifiAPs: [WiFiAPGroup] = []
    @Published var currentSSID: String?

    // Controlador UniFi
    @Published var unifiClients: [UniFiClientInfo] = []
    @Published var unifiDevices: [UniFiDevice] = []
    @Published var unifiStatus = ""
    @Published var unifiLastSync: Date?
    var unifiCtl: UniFiController?

    // Descoberta UPnP (para a auditoria de segurança)
    var ssdpLocations: [String] = []

    // Auditoria de tráfego
    @Published var trafficAuditRunning = false
    @Published var trafficAuditStart: Date?
    @Published var trafficAudits: [TrafficAuditRecord] = []
    @Published var liveTraffic: TrafficAuditRecord?
    @Published var netflowStatus = ""
    let auditAgg = FlowAggregator()
    let liveAgg = FlowAggregator()
    let macSampler = MacFlowSampler()
    var unifiBaseline: [String: (UInt64, UInt64)] = [:]
    var unifiPrevCounters: [String: (UInt64, UInt64)] = [:]
    var trafficTask: Task<Void, Never>?
    var domainCache: [String: String] = [:]

    // Auditoria de segurança
    @Published var securityAudits: [SecurityAuditRecord] = []
    @Published var securityRunning = false
    @Published var securityPhase: AuditBlock?
    @Published var securityNotes: [String: String] = [:]

    // Quarentena
    @Published var quarantine: [QuarantineItem] = []
    @Published var originGeo: GeoInfo?

    var isLoading = false
    private var monitorTask: Task<Void, Never>?
    var lastWiFiNetworks: [WiFiNetwork] = []
    var lastWiFiStatus: WiFiStatus?

    init() {
        NetUtils.raiseFileLimit()
        load()
        OUIDatabase.shared.load()
        updateOUIStatus()
        Notifier.requestAuth()
        refreshLocalInfo()
        restartMonitor()
        refreshAudit()
        if OUIDatabase.shared.count == 0 {
            Task { await self.downloadOUI() }
        }
        configureIntegrations()
    }

    // MARK: Persistência

    private func load() {
        isLoading = true
        defer { isLoading = false }
        guard let data = try? Data(contentsOf: Persistence.stateURL) else { return }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        guard let s = try? dec.decode(PersistedState.self, from: data) else { return }
        devices = s.devices
        events = s.events
        snapshots = s.snapshots
        lastScan = s.lastScan
        trafficAudits = s.trafficAudits ?? []
        securityAudits = s.securityAudits ?? []
        quarantine = s.quarantine ?? []
        settings = s.settings
    }

    func save() {
        let s = PersistedState(devices: devices, events: events, snapshots: snapshots, settings: settings, lastScan: lastScan,
                               trafficAudits: trafficAudits, securityAudits: securityAudits, quarantine: quarantine)
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        enc.outputFormatting = [.prettyPrinted]
        if let data = try? enc.encode(s) {
            try? data.write(to: Persistence.stateURL, options: .atomic)
        }
    }

    // MARK: Informação local

    func refreshLocalInfo() {
        Task {
            let route = await Task.detached(operation: { NetUtils.defaultRoute() }).value
            let ifaces = await Task.detached(operation: { NetUtils.localInterfaces() }).value
            let dns = await Task.detached(operation: { NetUtils.dnsServers() }).value
            self.gatewayIP = route.gateway
            self.activeInterface = route.interface
            self.interfaces = ifaces
            self.dnsServers = dns
            if self.currentSubnet == nil, let i = ifaces.first(where: { $0.name == route.interface }) {
                self.currentSubnet = Subnet(ip: i.ip, prefix: max(i.prefix, 22))
            }
            self.publicIP = await NetUtils.publicIP()
        }
    }

    // MARK: Acesso a equipamentos

    func device(_ ip: String) -> Device? { devices.first { $0.ip == ip } }

    func update(_ ip: String, _ change: (inout Device) -> Void) {
        guard let i = devices.firstIndex(where: { $0.ip == ip }) else { return }
        change(&devices[i])
        save()
    }

    func binding<T>(_ ip: String, _ kp: WritableKeyPath<Device, T>, default def: T) -> Binding<T> {
        Binding(get: { self.device(ip)?[keyPath: kp] ?? def },
                set: { v in self.update(ip) { $0[keyPath: kp] = v } })
    }

    func removeDevice(_ ip: String) {
        devices.removeAll { $0.ip == ip }
        if selectedDeviceIP == ip { selectedDeviceIP = nil }
        save()
    }

    func markAllKnown() {
        for i in devices.indices { devices[i].known = true }
        save()
        refreshAudit()
    }

    var onlineCount: Int { devices.filter { $0.isOnline }.count }

    var kindCounts: [KindCount] {
        let online = devices.filter { $0.isOnline }
        return DeviceKind.allCases.compactMap { k -> KindCount? in
            let c = online.filter { $0.kind == k }.count
            return c > 0 ? KindCount(kind: k, count: c) : nil
        }
    }

    // MARK: Análise

    private func setPhase(_ text: String, _ p: Double) {
        phase = text
        progress = p
    }

    func startScan() {
        guard !scanning else { return }
        scanning = true
        Task {
            await performScan()
            scanning = false
        }
    }

    func performScan() async {
        let started = Date()
        setPhase(T("A identificar interfaces…"), 0.02)
        let route = await Task.detached(operation: { NetUtils.defaultRoute() }).value
        let ifaces = await Task.detached(operation: { NetUtils.localInterfaces() }).value
        interfaces = ifaces
        gatewayIP = route.gateway
        activeInterface = route.interface

        let iface = ifaces.first { $0.name == route.interface } ?? ifaces.first { $0.name.hasPrefix("en") } ?? ifaces.first
        let subnet: Subnet
        let override = settings.subnetOverride.trimmingCharacters(in: .whitespaces)
        if !override.isEmpty, let o = Subnet(cidr: override) {
            subnet = o
        } else if let i = iface {
            subnet = Subnet(ip: i.ip, prefix: max(i.prefix, 22))
        } else {
            setPhase(T("Sem interface de rede ativa"), 0)
            return
        }
        currentSubnet = subnet
        let extras = settings.extraSubnets.compactMap { Subnet(cidr: $0) }.filter { $0 != subnet }
        let scope = [subnet] + extras
        func inScope(_ ip: String) -> Bool { scope.contains { $0.contains(ip) } }
        var hostSet = Set<String>()
        var hosts: [String] = []
        for s in scope {
            for h in s.hosts(limit: 4096) where hostSet.insert(h.string).inserted { hosts.append(h.string) }
        }
        let selfIP = iface?.ip.string
        let gw = route.gateway

        // 1. Varrimento TCP
        setPhase(T("Descoberta em %@ (%ld endereços)…", scope.map { $0.cidr }.joined(separator: ", "), hosts.count), 0.05)
        let probePorts = PortCatalog.aliveProbe
        let tcp: [(String, Double?)] = await parallelMap(hosts, concurrency: 128) { ip in
            for p in probePorts {
                switch NetUtils.tcpProbe(ip, port: p, timeoutMs: 220).0 {
                case .open(let ms), .closed(let ms): return (ip, ms)
                case .timeout: continue
                }
            }
            return (ip, nil)
        }
        var latency: [String: Double] = [:]
        for (ip, ms) in tcp { if let ms { latency[ip] = ms } }

        // 2. ARP + ICMP
        setPhase(T("Tabela ARP e ping…"), 0.25)
        var arp = await Task.detached(operation: { NetUtils.arpTable() }).value
        if settings.useICMP {
            let toPing = hosts.filter { latency[$0] == nil && arp[$0] == nil }
            let pings: [(String, Double?)] = await parallelMap(toPing, concurrency: 64) { ip in (ip, NetUtils.ping(ip, timeoutMs: 800)) }
            for (ip, ms) in pings { if let ms { latency[ip] = ms } }
            arp = await Task.detached(operation: { NetUtils.arpTable() }).value
        }
        var alive = Set(latency.keys)
        for ip in arp.keys where inScope(ip) { alive.insert(ip) }
        if let s = selfIP { alive.insert(s) }
        if let g = gw, subnet.contains(g) { alive.insert(g) }

        // 3. Bonjour + SSDP
        setPhase(T("Bonjour/mDNS, SSDP/UPnP e descoberta de APs (Ubiquiti, MikroTik)…"), 0.35)
        let ssdpTask = Task.detached(operation: { NetUtils.ssdpDiscover(seconds: 3) })
        let ubntTask = Task.detached(operation: { InfraDiscovery.ubiquiti(subnets: scope) })
        let mndpTask = Task.detached(operation: { InfraDiscovery.mikrotik(subnets: scope) })
        let bonjour = await BonjourScanner().run(seconds: 5)
        let ssdp = await ssdpTask.value
        ssdpLocations = ssdp.values.compactMap { $0["LOCATION"] }
        let infra = await ubntTask.value + mndpTask.value
        var infraByIP: [String: InfraAnnouncement] = [:]
        for a in infra { if let ip = a.ip { infraByIP[ip] = a } }
        for ip in bonjour.keys where inScope(ip) { alive.insert(ip) }
        for ip in ssdp.keys where inScope(ip) { alive.insert(ip) }
        for ip in infraByIP.keys where inScope(ip) { alive.insert(ip) }
        let aliveList = alive.sorted { (IPv4($0)?.value ?? 0) < (IPv4($1)?.value ?? 0) }

        // 4. DNS inverso
        setPhase(T("Resolução de nomes…"), 0.45)
        let names: [(String, String?)] = await parallelMap(aliveList, concurrency: 32) { ip in (ip, NetUtils.reverseDNS(ip)) }
        var nameMap: [String: String] = [:]
        for (ip, n) in names { if let n { nameMap[ip] = n } }

        // 5. Portas
        let profilePorts = settings.portProfile.ports
        setPhase(T("Análise de portas (%ld × %ld)…", aliveList.count, profilePorts.count), 0.5)
        var pairs: [(String, Int)] = []
        for ip in aliveList { for p in profilePorts { pairs.append((ip, p)) } }
        let portResults: [(String, OpenPort?)] = await parallelMap(pairs, concurrency: 192) { pair in
            let (r, banner) = NetUtils.tcpProbe(pair.0, port: pair.1, timeoutMs: 600, banner: true)
            if case .open = r {
                return (pair.0, OpenPort(port: pair.1, service: PortCatalog.name(pair.1), banner: banner))
            }
            return (pair.0, nil)
        }
        var openPorts: [String: [OpenPort]] = [:]
        for (ip, p) in portResults { if let p { openPorts[ip, default: []].append(p) } }

        // 5b. Títulos das páginas web (páginas de administração)
        setPhase(T("Páginas web de administração…"), 0.68)
        var webTitles: [String: [String: String]] = [:]
        await withTaskGroup(of: (String, Int, String?).self) { g in
            for (ip, ps) in openPorts {
                for p in ps where AccessLinks.httpsPorts.contains(p.port) || AccessLinks.httpPorts.contains(p.port) {
                    g.addTask { (ip, p.port, await WebProbe.title(ip: ip, port: p.port)) }
                }
            }
            for await (ip, port, t) in g { if let t { webTitles[ip, default: [:]][String(port)] = t } }
        }

        // 6. SNMP
        var snmpMap: [String: SNMPInfo] = [:]
        if settings.snmpEnabled {
            setPhase(T("SNMP (interfaces, LLDP/CDP, VLANs, portas)…"), 0.72)
            let communities = settings.snmpCommunities.filter { !$0.isEmpty }
            let res: [(String, SNMPInfo?)] = await parallelMap(aliveList, concurrency: 32) { ip in
                (ip, SNMPCollector.probe(ip: ip, communities: communities))
            }
            for (ip, info) in res { if let info { snmpMap[ip] = info } }
        }

        // 7. Descrições UPnP
        setPhase(T("Descrições UPnP…"), 0.88)
        var upnpDesc: [String: String] = [:]
        await withTaskGroup(of: (String, String?).self) { g in
            for (ip, h) in ssdp where inScope(ip) {
                if let loc = h["LOCATION"], let url = URL(string: loc) {
                    g.addTask { (ip, await NetUtils.upnpDescription(url)) }
                }
            }
            for await (ip, d) in g { if let d { upnpDesc[ip] = d } }
        }

        // 8. Consolidação
        setPhase(T("A consolidar inventário…"), 0.95)
        let firstInventory = devices.isEmpty
        var byIP: [String: Device] = [:]
        for d in devices { byIP[d.ip] = d }
        let now = Date()
        let profileSet = Set(profilePorts)
        var newEvents: [ChangeEvent] = []
        var newDevices: [Device] = []

        for ip in aliveList {
            let existing = byIP[ip]
            var d = existing ?? Device(ip: ip)
            let mac = (ip == selfIP) ? iface?.mac : arp[ip]
            let foundPorts = openPorts[ip] ?? []

            if let old = existing {
                if !old.isOnline {
                    newEvents.append(ChangeEvent(type: .regressou, ip: ip, message: T("%@ voltou a estar online", old.displayName)))
                }
                if let m = mac, let om = old.mac, m != om {
                    newEvents.append(ChangeEvent(type: .macAlterado, ip: ip, message: T("%@: MAC mudou de %@ para %@", ip, om, m)))
                }
                let oldP = Set(old.openPorts.map { $0.port })
                let newP = Set(foundPorts.map { $0.port })
                for p in newP.subtracting(oldP).sorted() {
                    newEvents.append(ChangeEvent(type: .portaAberta, ip: ip, message: T("%@: porta %ld (%@) aberta", old.displayName, p, PortCatalog.name(p))))
                }
                for p in oldP.intersection(profileSet).subtracting(newP).sorted() {
                    newEvents.append(ChangeEvent(type: .portaFechada, ip: ip, message: T("%@: porta %ld (%@) fechada", old.displayName, p, PortCatalog.name(p))))
                }
            }

            d.openPorts = (foundPorts + d.openPorts.filter { !profileSet.contains($0.port) && !foundPorts.map { $0.port }.contains($0.port) })
                .sorted { $0.port < $1.port }
            if let m = mac {
                d.mac = m
                d.vendor = OUIDatabase.shared.vendor(for: m) ?? d.vendor
            }
            if let n = nameMap[ip] { d.hostname = n }
            if let b = bonjour[ip] {
                d.bonjourNames = b.names.sorted()
                d.bonjourServices = b.services.sorted()
                if let m = b.model { d.model = m }
                if d.hostname == nil, let h = b.host { d.hostname = h }
            }
            if let u = upnpDesc[ip] { d.upnp = u } else if let s = ssdp[ip]?["SERVER"] { d.upnp = s }
            if settings.snmpEnabled { d.snmp = snmpMap[ip] }
            if let t = webTitles[ip] { d.webTitles = t } else if !foundPorts.isEmpty { d.webTitles = nil }
            if let a = infraByIP[ip] {
                if let h = a.hostname { d.hostname = h }
                if let m = a.model { d.model = m }
                if let f = a.firmware { d.firmware = f }
                if let s = a.ssid { d.wifiSSIDs = Array(Set((d.wifiSSIDs ?? []) + [s])).sorted() }
                if d.mac == nil, let m = a.mac { d.mac = m; d.vendor = OUIDatabase.shared.vendor(for: m) }
                d.discoverySources = Array(Set((d.discoverySources ?? []) + [a.source])).sorted()
            }
            if let l = latency[ip] { d.latencyMs = l }
            d.isOnline = true
            d.lastSeen = now
            d.isGateway = (ip == gw)
            d.isSelf = (ip == selfIP)
            if d.isSelf {
                if d.hostname == nil { d.hostname = Host.current().localizedName }
                d.known = true
            }
            if !d.kindLocked {
                d.kind = InfraDiscovery.kind(forModel: d.model).flatMap { d.isGateway ? nil : $0 } ?? DeviceClassifier.classify(d)
            }
            if existing == nil {
                d.firstSeen = now
                if !firstInventory {
                    newEvents.append(ChangeEvent(type: .novo, ip: ip, message: T("Novo: %@ (%@) %@", d.displayName, ip, d.vendor ?? "")))
                    newDevices.append(d)
                }
            }
            byIP[ip] = d
        }
        for (ip, dev) in byIP where dev.isOnline && !alive.contains(ip) && inScope(ip) {
            var d = dev
            d.isOnline = false
            byIP[ip] = d
            newEvents.append(ChangeEvent(type: .desaparecido, ip: ip, message: T("%@ (%@) deixou de responder", d.displayName, ip)))
        }
        let duration = Date().timeIntervalSince(started)
        if firstInventory {
            newEvents.append(ChangeEvent(type: .info, ip: "", message: T("Inventário inicial: %ld equipamentos em %@", aliveList.count, subnet.cidr)))
        }

        devices = byIP.values.sorted { $0.ipValue < $1.ipValue }
        events = Array((newEvents.reversed() + events).prefix(3000))
        snapshots.append(ScanSnapshot(date: now, subnet: subnet.cidr, online: aliveList.count, total: devices.count, durationSec: duration))
        if snapshots.count > 500 { snapshots.removeFirst(snapshots.count - 500) }
        lastScan = now
        correlateWiFiAPs()
        refreshAudit()
        save()

        if settings.notifyNewDevices {
            for d in newDevices.prefix(5) {
                Notifier.post(T("Novo equipamento na rede"), "\(d.displayName) — \(d.ip) \(d.vendor ?? "")")
            }
            if newDevices.count > 5 { Notifier.post(T("Novos equipamentos"), T("Mais %ld equipamentos novos.", newDevices.count - 5)) }
        }
        setPhase(T("Concluído: %ld equipamentos em %ld s", aliveList.count, Int(duration)), 1)
    }

    /// Varrimento completo de portas (1–1024 + comuns) a um único equipamento.
    func deepScan(_ ip: String) {
        guard !deepScanning.contains(ip) else { return }
        deepScanning.insert(ip)
        Task {
            let ports = PortCatalog.full
            let res: [OpenPort?] = await parallelMap(ports, concurrency: 200) { p in
                let (r, b) = NetUtils.tcpProbe(ip, port: p, timeoutMs: 700, banner: true)
                if case .open = r { return OpenPort(port: p, service: PortCatalog.name(p), banner: b) }
                return nil
            }
            let found = res.compactMap { $0 }
            var titles: [String: String] = [:]
            for p in found where AccessLinks.httpsPorts.contains(p.port) || AccessLinks.httpPorts.contains(p.port) {
                if let t = await WebProbe.title(ip: ip, port: p.port) { titles[String(p.port)] = t }
            }
            var snmp: SNMPInfo? = nil
            if self.settings.snmpEnabled {
                let communities = self.settings.snmpCommunities
                snmp = await Task.detached(operation: { SNMPCollector.probe(ip: ip, communities: communities) }).value
            }
            self.update(ip) { d in
                let set = Set(found.map { $0.port })
                d.openPorts = (found + d.openPorts.filter { !set.contains($0.port) && !ports.contains($0.port) }).sorted { $0.port < $1.port }
                if let s = snmp { d.snmp = s }
                d.webTitles = titles.isEmpty ? d.webTitles : titles
                if !d.kindLocked { d.kind = DeviceClassifier.classify(d) }
            }
            self.deepScanning.remove(ip)
            self.refreshAudit()
        }
    }

    // MARK: Auditoria

    func setWiFiContext(networks: [WiFiNetwork], status: WiFiStatus?) {
        lastWiFiNetworks = networks
        lastWiFiStatus = status
        currentSSID = status?.ssid
        correlateWiFiAPs()
        refreshAudit()
    }

    /// Junta os BSSID Wi-Fi visíveis em access points físicos e associa-os aos equipamentos do inventário.
    func correlateWiFiAPs() {
        var own = Set<String>()
        if let s = currentSSID, !s.isEmpty { own.insert(s) }
        for d in devices { for s in d.wifiSSIDs ?? [] { own.insert(s) } }
        let groups = WiFiAPCorrelator.group(networks: lastWiFiNetworks, ownSSIDs: own, devices: devices)
        wifiAPs = groups
        var changed = false
        for g in groups {
            guard let ip = g.matchedIP, let i = devices.firstIndex(where: { $0.ip == ip }) else { continue }
            if !devices[i].kindLocked && !devices[i].isGateway && devices[i].kind != .accessPoint && devices[i].kind != .switchDevice {
                devices[i].kind = .accessPoint
                changed = true
            }
            let ss = Array(Set((devices[i].wifiSSIDs ?? []) + g.ssids)).sorted()
            if devices[i].wifiSSIDs != ss { devices[i].wifiSSIDs = ss; changed = true }
            if devices[i].bssids != g.bssids { devices[i].bssids = g.bssids; changed = true }
            if !(devices[i].discoverySources ?? []).contains("Wi-Fi") {
                devices[i].discoverySources = ((devices[i].discoverySources ?? []) + ["Wi-Fi"]).sorted()
                changed = true
            }
        }
        if changed { save() }
    }

    /// APs da própria rede vistos por Wi-Fi mas sem IP correspondente no inventário.
    var unmatchedOwnAPs: [WiFiAPGroup] { wifiAPs.filter { $0.isOwnNetwork && $0.matchedIP == nil } }

    var devicesForMap: [Device] {
        var list = devices
        for g in unmatchedOwnAPs {
            var d = Device(ip: "wifi-" + g.id)
            d.customName = g.label
            d.hostname = g.ssids.joined(separator: ", ")
            d.vendor = g.vendor
            d.kind = .accessPoint
            d.kindLocked = true
            d.known = true
            d.isVirtual = true
            d.bssids = g.bssids
            d.wifiSSIDs = g.ssids
            list.append(d)
        }
        return list
    }

    func refreshAudit() {
        findings = AuditEngine.run(devices: devices, wifiNetworks: lastWiFiNetworks, wifiStatus: lastWiFiStatus)
    }

    var securityScore: Int { AuditEngine.score(findings) }

    // MARK: Monitorização

    func monitorTargets() -> [(String, String)] {
        var t: [(String, String)] = [("1.1.1.1", T("Internet (1.1.1.1)"))]
        if let g = gatewayIP { t.append((g, "Gateway \(g)")) }
        for d in devices where d.watched && d.ip != gatewayIP { t.append((d.ip, d.displayName)) }
        for x in settings.extraTargets {
            let s = x.trimmingCharacters(in: .whitespaces)
            if !s.isEmpty && !t.contains(where: { $0.0 == s }) { t.append((s, s)) }
        }
        return t
    }

    func restartMonitor() {
        monitorTask?.cancel()
        monitorTask = nil
        guard settings.monitorEnabled else { return }
        monitorTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.monitorTick()
                if self.settings.autoScanMinutes > 0, !self.scanning,
                   Date().timeIntervalSince(self.lastScan ?? .distantPast) > Double(self.settings.autoScanMinutes * 60) {
                    self.startScan()
                }
                let interval = UInt64(max(5, self.settings.monitorIntervalSec))
                try? await Task.sleep(nanoseconds: interval * 1_000_000_000)
            }
        }
    }

    func monitorTick() async {
        let targets = monitorTargets()
        let hosts = targets.map { $0.0 }
        let results: [(String, Double?)] = await parallelMap(hosts, concurrency: 16) { h in
            (h, NetUtils.ping(h, timeoutMs: 1000) ?? NetUtils.tcpLatency(h))
        }
        let dnsMs = await Task.detached(operation: { NetUtils.dnsLookupTime("www.google.com") }).value
        let labels = Dictionary(targets, uniquingKeysWith: { a, _ in a })
        let now = Date()
        var all = results
        all.append(("dns", dnsMs))
        var newStates: [String: MonitorState] = [:]
        for (host, ms) in all {
            let label = host == "dns" ? T("Resolução DNS") : (labels[host] ?? host)
            var st = monitorStates[host] ?? MonitorState(id: host, label: label)
            st.label = label
            st.samples.append(LatencySample(date: now, ms: ms))
            if st.samples.count > 720 { st.samples.removeFirst(st.samples.count - 720) }
            if ms == nil {
                st.fails += 1
                if st.fails >= 3 && st.up != false {
                    st.up = false
                    st.lastChange = now
                    events.insert(ChangeEvent(type: .emBaixo, ip: host, message: T("%@ não responde", label)), at: 0)
                    if settings.notifyDown { Notifier.post(T("Sem resposta"), T("%@ deixou de responder.", label)) }
                }
            } else {
                if st.up == false {
                    st.lastChange = now
                    events.insert(ChangeEvent(type: .recuperado, ip: host, message: T("%@ voltou a responder", label)), at: 0)
                    if settings.notifyDown { Notifier.post(T("Recuperado"), T("%@ voltou a responder.", label)) }
                }
                st.up = true
                st.fails = 0
            }
            newStates[host] = st
        }
        monitorStates = newStates
        await integrationsTick()
    }

    func setWatched(_ ip: String, _ on: Bool) {
        update(ip) { $0.watched = on }
    }

    // MARK: OUI

    func updateOUIStatus() {
        let db = OUIDatabase.shared
        ouiStatus = db.count > 0 ? T("%ld prefixos (fonte: %@)", db.count, db.source) : T("Sem base de fabricantes")
    }

    func downloadOUI() async {
        ouiStatus = T("A transferir base IEEE…")
        do {
            _ = try await OUIDatabase.shared.download()
            for i in devices.indices {
                if let m = devices[i].mac { devices[i].vendor = OUIDatabase.shared.vendor(for: m) }
                if !devices[i].kindLocked { devices[i].kind = DeviceClassifier.classify(devices[i]) }
            }
            save()
            updateOUIStatus()
        } catch {
            ouiStatus = T("Falhou a transferência: %@", error.localizedDescription)
        }
    }

    // MARK: Exportação

    func exportCSV() {
        Exporter.save(data: Data(Exporter.csv(devices).utf8), name: "inventario-rede.csv", types: [.commaSeparatedText])
    }

    func exportJSON() {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let d = try? enc.encode(devices) {
            Exporter.save(data: d, name: "inventario-rede.json", types: [.json])
        }
    }

    func exportReport(wifi: [WiFiNetwork], wifiStatus: WiFiStatus?) {
        setWiFiContext(networks: wifi, status: wifiStatus)
        let html = Exporter.html(devices: devices, findings: findings, events: events, subnet: currentSubnet?.cidr ?? "—",
                                 gateway: gatewayIP ?? "—", score: securityScore)
        Exporter.save(data: Data(html.utf8), name: "relatorio-rede.html", types: [.html])
    }

    func exportMapPNG() {
        let layout = TopologyLayout(devices: devicesForMap, showOffline: false, wireless: wirelessLinks(wifiTopology()))
        let view = TopologyCanvas(layout: layout, selected: nil, onSelect: { _ in })
            .frame(width: layout.size.width, height: layout.size.height)
            .background(Color.white)
            .environment(\.colorScheme, .light)
        let r = ImageRenderer(content: view)
        r.scale = 2
        guard let img = r.nsImage, let tiff = img.tiffRepresentation,
              let rep = NSBitmapImageRep(data: tiff), let png = rep.representation(using: .png, properties: [:]) else { return }
        Exporter.save(data: png, name: "mapa-rede.png", types: [.png])
    }
}

// MARK: - Exportador

enum Exporter {
    @MainActor
    static func save(data: Data, name: String, types: [UTType]) {
        let p = NSSavePanel()
        p.nameFieldStringValue = name
        p.allowedContentTypes = types
        p.canCreateDirectories = true
        if p.runModal() == .OK, let url = p.url {
            try? data.write(to: url)
        }
    }

    static func csvEscape(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\"" }

    static func csv(_ devices: [Device]) -> String {
        let f = ISO8601DateFormatter()
        var out = T("Nome;IP;MAC;Fabricante;Tipo;Estado;Hostname;Portas abertas;Serviços Bonjour;Modelo/UPnP;SNMP sysName;SNMP sysDescr;VLANs;Latência ms;Primeiro visto;Último visto;Conhecido;Etiquetas;Notas") + "\n"
        for d in devices {
            let row: [String] = [
                d.displayName, d.ip, d.mac ?? "", d.vendor ?? "", d.kind.label, d.isOnline ? T("Online") : T("Offline"),
                d.hostname ?? "", d.openPorts.map { "\($0.port)/\($0.service)" }.joined(separator: ", "),
                d.bonjourServices.joined(separator: ", "), d.model ?? d.upnp ?? "",
                d.snmp?.sysName ?? "", d.snmp?.sysDescr ?? "",
                d.snmp?.vlans.map { "\($0.vlanID) \($0.name)" }.joined(separator: ", ") ?? "",
                d.latencyMs.map { String(format: "%.1f", $0) } ?? "",
                f.string(from: d.firstSeen), f.string(from: d.lastSeen), d.known ? T("Sim") : T("Não"),
                d.tags.joined(separator: ", "), d.notes
            ]
            out += row.map(csvEscape).joined(separator: ";") + "\n"
        }
        return out
    }

    static func h(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    }

    static func html(devices: [Device], findings: [Finding], events: [ChangeEvent], subnet: String, gateway: String, score: Int) -> String {
        let df = DateFormatter()
        df.locale = Locale.current
        df.dateStyle = .medium
        df.timeStyle = .short
        var s = """
        <!DOCTYPE html><html lang="\(AppLanguage.effectiveIsEnglish ? "en" : "pt")"><head><meta charset="utf-8"><title>\(T("Relatório de rede"))</title>
        <style>
        body{font-family:-apple-system,Helvetica,sans-serif;margin:32px;color:#1d1d1f}
        h1{margin-bottom:4px}h2{margin-top:32px;border-bottom:1px solid #ddd;padding-bottom:4px}
        table{border-collapse:collapse;width:100%;font-size:12px}th,td{border:1px solid #ddd;padding:5px 7px;text-align:left;vertical-align:top}
        th{background:#f2f2f7}.sev{font-weight:600;padding:2px 6px;border-radius:4px;color:#fff}
        .alta{background:#d70015}.media{background:#c93400}.baixa{background:#b58500}.info{background:#0a60c2}
        .kpi{display:inline-block;margin-right:28px}.kpi b{font-size:26px;display:block}
        </style></head><body>
        <h1>\(T("Relatório de rede"))</h1><p>\(T("Gerado em")) \(df.string(from: Date())) · \(T("Sub-rede")) \(h(subnet)) · Gateway \(h(gateway))</p>
        <div class="kpi"><b>\(devices.filter { $0.isOnline }.count)</b>\(T("online"))</div>
        <div class="kpi"><b>\(devices.count)</b>\(T("no inventário"))</div>
        <div class="kpi"><b>\(score)/100</b>\(T("pontuação de segurança"))</div>
        <h2>\(T("Auditoria de segurança"))</h2><table><tr><th>\(T("Gravidade"))</th><th>\(T("Problema"))</th><th>\(T("Detalhe"))</th><th>\(T("Recomendação"))</th></tr>
        """
        for f in findings {
            let cls = ["alta", "media", "baixa", "info"][f.severity.rawValue]
            s += "<tr><td><span class=\"sev \(cls)\">\(f.severity.label)</span></td><td>\(h(f.title))</td><td>\(h(f.detail))</td><td>\(h(f.recommendation))</td></tr>"
        }
        s += "</table><h2>\(T("Inventário"))</h2><table><tr><th>\(T("Nome"))</th><th>IP</th><th>MAC</th><th>\(T("Fabricante"))</th><th>\(T("Tipo"))</th><th>\(T("Estado"))</th><th>\(T("Portas"))</th><th>\(T("Serviços"))</th></tr>"
        for d in devices {
            s += "<tr><td>\(h(d.displayName))</td><td>\(d.ip)</td><td>\(d.mac ?? "")</td><td>\(h(d.vendor ?? ""))</td><td>\(d.kind.label)</td><td>\(d.isOnline ? T("Online") : T("Offline"))</td><td>\(h(d.openPorts.map { "\($0.port) \($0.service)" }.joined(separator: ", ")))</td><td>\(h(d.bonjourServices.joined(separator: ", ")))</td></tr>"
        }
        s += "</table>"
        let infra = devices.filter { $0.snmp != nil }
        if !infra.isEmpty {
            s += "<h2>\(T("Equipamentos geríveis (SNMP)"))</h2>"
            for d in infra {
                guard let sn = d.snmp else { continue }
                s += "<h3>\(h(d.displayName)) — \(d.ip)</h3><p>\(h(sn.sysDescr))<br>\(T("Localização")): \(h(sn.sysLocation)) · \(T("Contacto")): \(h(sn.sysContact))</p>"
                if !sn.vlans.isEmpty { s += "<p>VLANs: \(h(sn.vlans.map { "\($0.vlanID) \($0.name)" }.joined(separator: ", ")))</p>" }
                if !sn.neighbors.isEmpty {
                    s += "<table><tr><th>\(T("Protocolo"))</th><th>\(T("Porta local"))</th><th>\(T("Vizinho"))</th><th>\(T("Porta remota"))</th></tr>"
                    for n in sn.neighbors { s += "<tr><td>\(n.proto)</td><td>\(h(n.localPort))</td><td>\(h(n.remoteName))</td><td>\(h(n.remotePort))</td></tr>" }
                    s += "</table>"
                }
            }
        }
        s += "<h2>\(T("Alterações recentes"))</h2><table><tr><th>\(T("Data"))</th><th>\(T("Tipo"))</th><th>\(T("Descrição"))</th></tr>"
        for e in events.prefix(200) {
            s += "<tr><td>\(df.string(from: e.date))</td><td>\(e.type.label)</td><td>\(h(e.message))</td></tr>"
        }
        s += "</table></body></html>"
        return s
    }
}
