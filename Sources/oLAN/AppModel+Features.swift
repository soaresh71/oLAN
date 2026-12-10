import Foundation
import SwiftUI

extension AppModel {

    // MARK: - Integrações

    func configureIntegrations() {
        let audit = auditAgg, live = liveAgg
        updateLocalNets()
        audit.enabled = trafficAuditRunning
        NetFlowCollector.shared.onFlows = { flows in
            audit.add(flows)
            live.add(flows)
        }
        applyNetFlowSetting()
        Task {
            if settings.threatLists { await ThreatIntel.shared.refreshIfNeeded() }
            await syncUniFi()
            await resolveOrigin()
        }
    }

    func updateLocalNets() {
        var nets: [Subnet] = []
        if let s = currentSubnet { nets.append(s) }
        nets += settings.extraSubnets.compactMap { Subnet(cidr: $0) }
        auditAgg.setLocalNets(nets)
        liveAgg.setLocalNets(nets)
    }

    func isLocalAddress(_ ip: String) -> Bool {
        if let s = currentSubnet, s.contains(ip) { return true }
        for e in settings.extraSubnets { if let sn = Subnet(cidr: e), sn.contains(ip) { return true } }
        return IPClass.isPrivate(ip)
    }

    func applyNetFlowSetting() {
        if settings.netflowEnabled {
            let ok = NetFlowCollector.shared.start(port: settings.netflowPort)
            netflowStatus = ok ? T("À escuta na porta UDP %ld", settings.netflowPort) : T("Não foi possível abrir a porta UDP %ld", settings.netflowPort)
        } else {
            NetFlowCollector.shared.stop()
            netflowStatus = T("Desligado")
        }
    }

    var netflowActive: Bool {
        guard settings.netflowEnabled, let last = NetFlowCollector.shared.lastPacket else { return false }
        return Date().timeIntervalSince(last) < 180
    }

    func refreshNetFlowStatus() {
        guard settings.netflowEnabled else { return }
        let c = NetFlowCollector.shared
        if let last = c.lastPacket {
            netflowStatus = T("%ld pacotes recebidos de %@ · último há %ld s", c.packets, c.exporter ?? "?", Int(Date().timeIntervalSince(last)))
        } else if c.isRunning {
            netflowStatus = T("À escuta na porta UDP %ld · ainda sem pacotes", settings.netflowPort)
        }
    }

    /// Corre a cada ciclo de monitorização.
    func integrationsTick() async {
        updateLocalNets()
        refreshNetFlowStatus()
        if settings.unifiEnabled { await syncUniFi() }
        if !quarantine.isEmpty {
            await sampleThisMac()
            await quarantineTick()
        }
    }

    func resolveOrigin() async {
        let o = settings.originOverride.split(separator: ",").compactMap { Double($0.trimmingCharacters(in: .whitespaces)) }
        if o.count == 2 {
            originGeo = GeoInfo(country: "", cc: "", city: T("Origem definida"), lat: o[0], lon: o[1], org: "")
            return
        }
        if publicIP == nil { publicIP = await NetUtils.publicIP() }
        if settings.geoOnline, let ip = publicIP {
            let g = await GeoIPService.shared.lookup([ip])
            if let geo = g[ip] { originGeo = geo; return }
        }
        originGeo = GeoInfo(country: "Portugal", cc: "PT", city: "Lisboa", lat: 38.72, lon: -9.14, org: "")
    }

    // MARK: - UniFi

    func saveUniFiPassword(_ pw: String) {
        Keychain.set(pw, account: "unifi:" + settings.unifiUser)
        unifiCtl = nil
    }

    func syncUniFi() async {
        guard settings.unifiEnabled, !settings.unifiURL.isEmpty else {
            unifiStatus = settings.unifiEnabled ? T("Indique o endereço do controlador") : T("Não configurado")
            return
        }
        do {
            if unifiCtl == nil {
                guard let pw = Keychain.get("unifi:" + settings.unifiUser),
                      let c = UniFiController(urlString: settings.unifiURL, user: settings.unifiUser, password: pw, site: settings.unifiSite) else {
                    unifiStatus = T("Falta a palavra-passe do controlador")
                    return
                }
                try await c.login()
                unifiCtl = c
            }
            guard let c = unifiCtl else { return }
            let cl = try await c.clients()
            let dv = try await c.devices()
            unifiClients = cl
            unifiDevices = dv
            unifiLastSync = Date()
            unifiStatus = T("Ligado · %ld clientes · %ld equipamentos geridos", cl.count, dv.count)
            mergeUniFiIntoInventory()
        } catch {
            unifiCtl = nil
            unifiStatus = error.localizedDescription
        }
    }

    func mergeUniFiIntoInventory() {
        var changed = false
        for c in unifiClients {
            guard let ip = c.ip, let i = devices.firstIndex(where: { $0.ip == ip }) else { continue }
            if devices[i].hostname == nil, let h = c.hostname ?? c.name { devices[i].hostname = h; changed = true }
            if let s = c.essid, !(devices[i].wifiSSIDs ?? []).contains(s), c.isWired == false {
                devices[i].wifiSSIDs = [s]
                changed = true
            }
        }
        for d in unifiDevices {
            guard let ip = d.ip, let i = devices.firstIndex(where: { $0.ip == ip }) else { continue }
            if devices[i].model != d.model { devices[i].model = d.model; changed = true }
            if devices[i].firmware != d.version { devices[i].firmware = d.version; changed = true }
            if !devices[i].kindLocked && !devices[i].isGateway {
                let k: DeviceKind? = d.type == "uap" ? .accessPoint : (d.type == "usw" ? .switchDevice : nil)
                if let k, devices[i].kind != k { devices[i].kind = k; changed = true }
            }
            if devices[i].customName == nil, let n = d.name, devices[i].hostname == nil { devices[i].hostname = n; changed = true }
        }
        if changed { save() }
    }

    // MARK: - Redes Wi-Fi por access point

    func wifiTopology() -> WiFiTopology {
        var topo = WiFiTopology()
        let online = devices.filter { $0.isOnline }
        let parents = TopologyLayout.parents(online)
        let byIP = Dictionary(devices.map { ($0.ip, $0) }, uniquingKeysWith: { a, _ in a })
        let byMAC = Dictionary(devices.compactMap { d in d.mac.map { ($0, d) } }, uniquingKeysWith: { a, _ in a })
        let none = T("Rede Wi-Fi (sem controlador)")

        func portText(_ ip: String) -> String {
            guard let p = parents[ip] else { return "—" }
            let sw = byIP[p.parent]?.displayName ?? p.parent
            return "\(sw) · \(p.port ?? "")"
        }

        if !unifiClients.isEmpty {
            topo.source = T("Controlador UniFi")
            let aps = unifiDevices.filter { $0.type == "uap" }
            for ap in aps {
                let clients = unifiClients.filter { !$0.isWired && $0.apMac == ap.mac }
                var groups: [String: SSIDGroup] = [:]
                let apName = ap.name ?? ap.ip.flatMap { byIP[$0]?.displayName } ?? ap.mac
                for c in clients {
                    let d = c.ip.flatMap { byIP[$0] } ?? byMAC[c.mac]
                    let ssid = c.essid ?? none
                    let row = WiFiClientRow(id: c.mac, name: d?.displayName ?? c.name ?? c.hostname ?? c.mac, ip: c.ip ?? "—", mac: c.mac,
                                            vendor: d?.vendor ?? OUIDatabase.shared.vendor(for: c.mac) ?? "—", band: c.band,
                                            rssi: c.signal, rate: c.txRateKbps.map { "\($0 / 1000) Mb/s" } ?? "—",
                                            uptime: c.uptime.map { formatDuration(Double($0)) } ?? "—", ssid: ssid,
                                            vlan: c.vlan.map { "VLAN \($0)" } ?? (c.network ?? ""), apID: ap.mac, apName: apName)
                    var g = groups[ssid] ?? SSIDGroup(ssid: ssid, vlan: row.vlan, clients: [])
                    g.clients.append(row)
                    groups[ssid] = g
                }
                let ipStr = ap.ip ?? "—"
                topo.aps.append(APNode(id: ap.mac, name: apName, model: ap.model ?? "", ip: ipStr, mac: ap.mac,
                                       port: ap.ip.map { portText($0) } ?? "—", channels: ap.channels ?? "—",
                                       groups: groups.values.sorted { $0.clients.count > $1.clients.count }))
            }
            for c in unifiClients where c.isWired {
                let d = c.ip.flatMap { byIP[$0] } ?? byMAC[c.mac]
                topo.wired.append(WiredRow(id: c.mac, name: d?.displayName ?? c.name ?? c.hostname ?? c.mac, ip: c.ip ?? "—",
                                           vendor: d?.vendor ?? "—", port: c.swPort.map { T("porta %ld", $0) } ?? "—"))
            }
        } else {
            topo.source = parents.isEmpty ? T("Inferido pelo Wi-Fi deste Mac") : T("Switch (SNMP) + Wi-Fi deste Mac")
            let aps = online.filter { $0.kind == .accessPoint }
            var assigned = Set<String>()
            for ap in aps {
                var rows: [WiFiClientRow] = []
                // Ligações indicadas manualmente
                for d in online where d.manualParent == ap.ip && d.manualWireless != false && d.ip != ap.ip {
                    let ssid = d.manualSSID ?? ((ap.wifiSSIDs ?? []).count == 1 ? ap.wifiSSIDs![0] : none)
                    rows.append(WiFiClientRow(id: d.ip, name: d.displayName, ip: d.ip, mac: d.mac ?? "—", vendor: d.vendor ?? "—",
                                              band: "—", rssi: nil, rate: "—", uptime: "—", ssid: ssid, vlan: "", apID: ap.ip, apName: ap.displayName))
                    assigned.insert(d.ip)
                }
                if let p = parents[ap.ip] {
                    for d in online where d.ip != ap.ip && !d.kind.isInfrastructure {
                        if !assigned.contains(d.ip), d.manualParent == nil, let q = parents[d.ip], q.parent == p.parent, q.port == p.port {
                            let ssid = (ap.wifiSSIDs ?? []).count == 1 ? ap.wifiSSIDs![0] : none
                            rows.append(WiFiClientRow(id: d.ip, name: d.displayName, ip: d.ip, mac: d.mac ?? "—", vendor: d.vendor ?? "—",
                                                      band: "—", rssi: nil, rate: "—", uptime: "—", ssid: ssid, vlan: "", apID: ap.ip, apName: ap.displayName))
                            assigned.insert(d.ip)
                        }
                    }
                }
                // Este Mac, se estiver ligado a este AP
                if let me = online.first(where: { $0.isSelf }), !assigned.contains(me.ip),
                   wifiAPs.contains(where: { $0.hasCurrentConnection && $0.matchedIP == ap.ip }), let st = lastWiFiStatus {
                    rows.append(WiFiClientRow(id: me.ip, name: me.displayName, ip: me.ip, mac: me.mac ?? "—", vendor: me.vendor ?? "Apple",
                                              band: st.band, rssi: st.rssi, rate: String(format: "%.0f Mb/s", st.txRate), uptime: "—",
                                              ssid: st.ssid ?? none, vlan: "", apID: ap.ip, apName: ap.displayName))
                    assigned.insert(me.ip)
                }
                var groups: [String: SSIDGroup] = [:]
                for r in rows {
                    var g = groups[r.ssid] ?? SSIDGroup(ssid: r.ssid, vlan: r.vlan, clients: [])
                    g.clients.append(r)
                    groups[r.ssid] = g
                }
                let chans = wifiAPs.first { $0.matchedIP == ap.ip }?.channels.joined(separator: " · ") ?? "—"
                topo.aps.append(APNode(id: ap.ip, name: ap.displayName, model: ap.model ?? ap.vendor ?? "", ip: ap.ip, mac: ap.mac ?? "—",
                                       port: portText(ap.ip), channels: chans, groups: groups.values.sorted { $0.clients.count > $1.clients.count }))
            }
            for d in online where !assigned.contains(d.ip) && !d.kind.isInfrastructure && !d.isGateway {
                if d.manualWireless == false, let mp = d.manualParent {
                    let via = byIP[mp]?.displayName ?? mp
                    topo.wired.append(WiredRow(id: d.ip, name: d.displayName, ip: d.ip, vendor: d.vendor ?? "—",
                                               port: d.manualPort.map { "\(via) · \($0)" } ?? via))
                } else if let p = parents[d.ip] {
                    topo.wired.append(WiredRow(id: d.ip, name: d.displayName, ip: d.ip, vendor: d.vendor ?? "—", port: p.port ?? "—"))
                } else {
                    let isMe = d.isSelf
                    let st = isMe ? lastWiFiStatus : nil
                    topo.unassigned.append(WiFiClientRow(id: d.ip, name: d.displayName, ip: d.ip, mac: d.mac ?? "—", vendor: d.vendor ?? "—",
                                                         band: st?.band ?? "—", rssi: st?.rssi, rate: st.map { String(format: "%.0f Mb/s", $0.txRate) } ?? "—",
                                                         uptime: "—", ssid: st?.ssid ?? T("Ligação por identificar"), vlan: "", apID: "", apName: "—"))
                }
            }
            topo.unassigned.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        }
        return topo
    }

    /// Ligações cliente → AP para desenhar no mapa (com a cor da rede).
    func wirelessLinks(_ topo: WiFiTopology) -> [String: (parent: String, label: String?, color: Color)] {
        var out: [String: (parent: String, label: String?, color: Color)] = [:]
        for d in devices where d.manualWireless == true {
            if let p = d.manualParent, !p.isEmpty {
                let ssid = d.manualSSID ?? "Wi-Fi"
                out[d.ip] = (p, ssid, ssidColor(ssid))
            }
        }
        for ap in topo.aps {
            let apIP = devices.contains { $0.ip == ap.ip } ? ap.ip : nil
            guard let parent = apIP else { continue }
            for g in ap.groups {
                for c in g.clients where devices.contains(where: { $0.ip == c.ip }) && out[c.ip] == nil {
                    out[c.ip] = (parent, g.ssid, ssidColor(g.ssid))
                }
            }
        }
        return out
    }

    /// Equipamentos a que outro se pode ligar (router, switches, APs).
    var attachableDevices: [Device] {
        devices.filter { $0.kind.isInfrastructure || $0.isGateway }.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }

    var knownSSIDs: [String] {
        var s = Set<String>()
        if let c = currentSSID, !c.isEmpty { s.insert(c) }
        for d in devices { for x in d.wifiSSIDs ?? [] { s.insert(x) } }
        for g in wifiAPs where g.isOwnNetwork { for x in g.ssids { s.insert(x) } }
        return s.sorted()
    }

    func setManualLink(_ ip: String, parent: String?, wireless: Bool?, port: String? = nil, ssid: String? = nil) {
        update(ip) { d in
            d.manualParent = parent
            d.manualWireless = parent == nil ? nil : wireless
            d.manualPort = parent == nil ? nil : port
            d.manualSSID = parent == nil ? nil : ssid
        }
    }

    // MARK: - Ligações atuais deste Mac (sem auditoria)

    func currentConnectionsRecord() async -> TrafficAuditRecord {
        let conns = await Task.detached(operation: { TrafficReader.connections() }).value
        var byIP: [String: (Int, Set<String>, Set<Int>)] = [:]
        for c in conns {
            let ip = c.remoteHost
            guard IPv4(ip) != nil, !IPClass.isPrivate(ip) else { continue }
            var e = byIP[ip] ?? (0, [], [])
            e.0 += 1
            e.1.insert(c.process)
            if let p = Int(c.remotePort) { e.2.insert(p) }
            byIP[ip] = e
        }
        let ips = Array(byIP.keys)
        if settings.geoOnline { _ = await GeoIPService.shared.lookup(ips) }
        let dests = byIP.map { (ip, e) -> DestinationUsage in
            let g = GeoIPService.shared.cached(ip)
            return DestinationUsage(ip: ip, domain: domainCache[ip].flatMap { $0.isEmpty ? nil : $0 }, org: g?.org, city: g?.city, country: g?.country, cc: g?.cc,
                                    lat: g?.lat, lon: g?.lon, down: 0, up: 0, conns: e.0, devices: e.1.sorted(), ports: e.2.sorted(),
                                    malicious: ThreatIntel.shared.isMalicious(ip))
        }
        return TrafficAuditRecord(start: Date(), end: Date(), devices: [], dests: dests.sorted { $0.conns > $1.conns }, sources: [T("Ligações atuais deste Mac")])
    }

    // MARK: - Auditoria de tráfego

    func startTrafficAudit() {
        guard !trafficAuditRunning else { return }
        auditAgg.reset()
        auditAgg.enabled = true
        unifiBaseline = Dictionary(unifiClients.map { ($0.mac, ($0.txBytes, $0.rxBytes)) }, uniquingKeysWith: { a, _ in a })
        trafficAuditStart = Date()
        trafficAuditRunning = true
        liveTraffic = nil
        trafficTask?.cancel()
        trafficTask = Task { [weak self] in
            await self?.sampleThisMac()
            var n = 0
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                guard let self, self.trafficAuditRunning else { return }
                await self.sampleThisMac()
                n += 1
                if n % 6 == 0, self.settings.unifiEnabled { await self.syncUniFi() }
                var rec = self.buildTrafficRecord(end: nil)
                if n % 3 == 0 { rec = await self.enrich(rec) }
                self.liveTraffic = rec
            }
        }
    }

    func stopTrafficAudit() {
        guard trafficAuditRunning else { return }
        trafficTask?.cancel()
        trafficTask = nil
        Task {
            await sampleThisMac()
            if settings.unifiEnabled { await syncUniFi() }
            auditAgg.enabled = false
            var rec = buildTrafficRecord(end: Date())
            trafficAuditRunning = false
            liveTraffic = nil
            rec = await enrich(rec)
            trafficAudits.insert(rec, at: 0)
            if trafficAudits.count > 30 { trafficAudits.removeLast(trafficAudits.count - 30) }
            save()
        }
    }

    /// Amostra as ligações deste Mac (quando não há NetFlow a cobrir a rede toda).
    func sampleThisMac() async {
        guard !netflowActive, let me = devices.first(where: { $0.isSelf })?.ip ?? interfaces.first(where: { $0.name == activeInterface })?.ip.string else { return }
        let sampler = macSampler
        let flows = await Task.detached(operation: { sampler.sample(localIP: me) }).value
        auditAgg.add(flows)
        liveAgg.add(flows)
    }

    func viaText(_ ip: String) -> String {
        if let c = unifiClients.first(where: { $0.ip == ip }) {
            if c.isWired { return c.swPort.map { T("cabo · porta %ld", $0) } ?? T("cabo") }
            let ap = unifiDevices.first { $0.mac == c.apMac }
            return "\(ap?.name ?? "AP") · \(c.essid ?? "Wi-Fi")"
        }
        if let d = device(ip) { return d.isSelf ? T("Este Mac") : d.kind.label }
        return "—"
    }

    func buildTrafficRecord(end: Date?) -> TrafficAuditRecord {
        let snap = auditAgg.snapshot()
        var devs: [String: DeviceUsage] = [:]
        for (ip, u) in snap.devices {
            devs[ip] = DeviceUsage(ip: ip, name: device(ip)?.displayName ?? ip, via: viaText(ip), down: u.down, up: u.up)
        }
        var sources: [String] = []
        if NetFlowCollector.shared.packets > 0 && settings.netflowEnabled { sources.append("NetFlow") }
        if !unifiBaseline.isEmpty || !unifiClients.isEmpty {
            var used = false
            for c in unifiClients {
                guard let ip = c.ip, devs[ip] == nil || !netflowActive else { continue }
                let base = unifiBaseline[c.mac] ?? (c.txBytes, c.rxBytes)
                let down = c.txBytes >= base.0 ? c.txBytes - base.0 : 0
                let up = c.rxBytes >= base.1 ? c.rxBytes - base.1 : 0
                guard down + up > 0 else { continue }
                let existing = devs[ip]
                devs[ip] = DeviceUsage(ip: ip, name: device(ip)?.displayName ?? c.name ?? c.hostname ?? ip, via: viaText(ip),
                                       down: max(down, existing?.down ?? 0), up: max(up, existing?.up ?? 0))
                used = true
            }
            if used { sources.append(T("Controlador UniFi")) }
        }
        if !netflowActive { sources.append(T("Este Mac")) }
        let dests = snap.dests.map { (ip, u) -> DestinationUsage in
            let g = GeoIPService.shared.cached(ip)
            return DestinationUsage(ip: ip, domain: domainCache[ip], org: g?.org, city: g?.city, country: g?.country, cc: g?.cc,
                                    lat: g?.lat, lon: g?.lon, down: u.down, up: u.up, conns: u.conns,
                                    devices: u.devices.map { device($0)?.displayName ?? $0 }.sorted(), ports: u.ports.sorted(),
                                    malicious: ThreatIntel.shared.isMalicious(ip))
        }
        return TrafficAuditRecord(start: trafficAuditStart ?? Date(), end: end,
                                  devices: devs.values.sorted { $0.total > $1.total },
                                  dests: dests.sorted { $0.total > $1.total }, sources: sources)
    }

    /// Acrescenta nomes (DNS inverso) e localização aos destinos.
    func enrich(_ rec: TrafficAuditRecord) async -> TrafficAuditRecord {
        var r = rec
        let top = Array(r.dests.prefix(400).map { $0.ip })
        let missing = top.filter { domainCache[$0] == nil }
        let names: [(String, String?)] = await parallelMap(missing, concurrency: 24) { ip in (ip, NetUtils.reverseDNS(ip)) }
        for (ip, n) in names { domainCache[ip] = n ?? "" }
        var geo: [String: GeoInfo] = [:]
        if settings.geoOnline { geo = await GeoIPService.shared.lookup(top) }
        for i in r.dests.indices {
            let ip = r.dests[i].ip
            if let d = domainCache[ip], !d.isEmpty { r.dests[i].domain = d }
            if let g = geo[ip] ?? GeoIPService.shared.cached(ip) {
                r.dests[i].org = g.org; r.dests[i].city = g.city; r.dests[i].country = g.country
                r.dests[i].cc = g.cc; r.dests[i].lat = g.lat; r.dests[i].lon = g.lon
            }
            r.dests[i].malicious = ThreatIntel.shared.isMalicious(ip)
        }
        return r
    }

    func refreshLiveEnrichment() {
        guard let rec = liveTraffic ?? trafficAudits.first else { return }
        Task {
            let e = await enrich(rec)
            if trafficAuditRunning { liveTraffic = e } else if let i = trafficAudits.firstIndex(where: { $0.id == e.id }) {
                trafficAudits[i] = e
                save()
            }
        }
    }

    // MARK: - Auditoria de segurança

    func runSecurityAudit() {
        guard !securityRunning else { return }
        securityRunning = true
        securityNotes = [:]
        Task {
            await performSecurityAudit()
            securityRunning = false
            securityPhase = nil
        }
    }

    private func performSecurityAudit() async {
        let t0 = Date()
        var notes: [String: String] = [:]

        // 1. Exposição local
        securityPhase = .exposure
        if !scanning && (settings.auditDeepPorts || lastScan == nil || Date().timeIntervalSince(lastScan ?? .distantPast) > 900) {
            let previous = settings.portProfile
            if settings.auditDeepPorts && previous == .rapido { settings.portProfile = .alargado }
            scanning = true
            await performScan()
            scanning = false
            if settings.portProfile != previous { settings.portProfile = previous }
        }
        var f = AuditEngine.run(devices: devices, wifiNetworks: lastWiFiNetworks, wifiStatus: lastWiFiStatus)
        let online = devices.filter { $0.isOnline }
        notes[AuditBlock.exposure.rawValue] = T("%ld equipamentos · %ld portas abertas", online.count, online.reduce(0) { $0 + $1.openPorts.count })
        securityNotes = notes

        // 2. Router e Internet
        securityPhase = .router
        if settings.auditUPnP, let r = await UPnPIGD.mappings(locations: ssdpLocations) {
            let active = r.maps.filter { $0.enabled }
            if !active.isEmpty {
                let sensitive: Set<Int> = [21, 22, 23, 80, 443, 445, 554, 3389, 5900, 8080, 8443]
                let risky = active.contains { sensitive.contains($0.internalPort) || sensitive.contains($0.externalPort) }
                let list = active.prefix(10).map { "\($0.proto) \($0.externalPort) → \($0.client):\($0.internalPort)\($0.desc.isEmpty ? "" : " (\($0.desc))")" }.joined(separator: "; ")
                let gw = devices.first { $0.isGateway }
                f.append(Finding(code: "upnp-maps", severity: risky ? .alta : .media, block: .router,
                                 title: T("O router tem %ld porta(s) abertas para a Internet por UPnP", active.count),
                                 detail: T("Mapeamentos ativos: %@.", list),
                                 recommendation: T("Desative o UPnP no router e feche os mapeamentos; use VPN para acesso remoto."),
                                 ip: gw?.ip, target: gw.map { "\($0.displayName) · \($0.ip)" }, link: gw.flatMap { AccessLinks.primary(for: $0)?.url.absoluteString }))
            }
            notes[AuditBlock.router.rawValue] = T("IP público %@ · %ld mapeamentos UPnP", r.externalIP ?? publicIP ?? "—", active.count)
        } else {
            notes[AuditBlock.router.rawValue] = T("IP público %@ · UPnP não respondeu", publicIP ?? "—")
        }
        securityNotes = notes

        // 3. Wi-Fi: pontos de acesso falsos
        securityPhase = .wifi
        let ownSSIDs = Set(wifiAPs.filter { $0.matchedIP != nil || $0.hasCurrentConnection }.flatMap { $0.ssids })
        let ownVendors = Set(wifiAPs.filter { $0.matchedIP != nil || $0.hasCurrentConnection }.compactMap { $0.vendor })
        for g in wifiAPs where g.matchedIP == nil && !g.hasCurrentConnection && !Set(g.ssids).isDisjoint(with: ownSSIDs) {
            if let v = g.vendor, !ownVendors.isEmpty, !ownVendors.contains(v) {
                f.append(Finding(code: "rogue-ap-" + g.id, severity: .alta, block: .wifi,
                                 title: T("Possível ponto de acesso falso"),
                                 detail: T("Foi detetado um AP de outro fabricante (%@) a emitir a sua rede %@ (BSSID %@, %ld dBm).", v, g.ssids.joined(separator: ", "), g.bssids.first ?? "", g.bestRSSI),
                                 recommendation: T("Confirme se o equipamento é seu. Se não for, mude a palavra-passe Wi-Fi e use WPA3.")))
            }
        }
        notes[AuditBlock.wifi.rawValue] = T("%ld redes · %ld APs próprios · %ld BSSID vizinhos", ownSSIDs.count, wifiAPs.filter { $0.isOwnNetwork }.count, lastWiFiNetworks.count)
        securityNotes = notes

        // 4. Segmentação: alcance a partir desta rede
        securityPhase = .segmentation
        if settings.auditSegmentation, let here = currentSubnet {
            var others: [String: [Device]] = [:]
            for d in devices where !here.contains(d.ip) {
                if let v = IPv4(d.ip) { others[Subnet(ip: v, prefix: 24).cidr, default: []].append(d) }
            }
            var tested = 0, reachable: [String: Int] = [:]
            for (net, list) in others {
                let targets = Array(list.prefix(6).map { $0.ip })
                let res: [Bool] = await parallelMap(targets, concurrency: 6) { ip in NetUtils.tcpLatency(ip) != nil }
                tested += targets.count
                reachable[net] = res.filter { $0 }.count
            }
            let ssid = (currentSSID ?? "").lowercased()
            let restricted = ["guest", "convid", "iot", "visit", "cctv"].contains { ssid.contains($0) }
            for (net, n) in reachable where n > 0 && restricted {
                f.append(Finding(code: "segmentation-reach-" + net, severity: .alta, block: .segmentation,
                                 title: T("A rede %@ alcança outra rede", currentSSID ?? ""),
                                 detail: T("A partir desta rede foi possível ligar a %ld equipamento(s) em %@.", n, net),
                                 recommendation: T("Bloqueie no router o tráfego desta VLAN para as restantes (permitindo só respostas).")))
            }
            notes[AuditBlock.segmentation.rawValue] = T("%ld redes · %ld testes de alcance", others.count, tested)
        } else {
            notes[AuditBlock.segmentation.rawValue] = T("Desligado nas opções")
        }
        securityNotes = notes

        // 5. Comportamento
        securityPhase = .behaviour
        if settings.auditBehaviour {
            if settings.threatLists { await ThreatIntel.shared.refreshIfNeeded() }
            if let last = trafficAudits.first {
                for d in last.dests where ThreatIntel.shared.isMalicious(d.ip) {
                    f.append(Finding(code: "malicious-" + d.ip, severity: .alta, block: .behaviour,
                                     title: T("Ligação a um IP de uma lista de ameaças"),
                                     detail: T("%@ contactou %@ (%@) durante a auditoria de tráfego de %@.", d.devices.joined(separator: ", "), d.ip, d.location,
                                               last.start.formatted(date: .abbreviated, time: .shortened)),
                                     recommendation: T("Ponha o equipamento em quarentena e verifique se tem malware ou firmware desatualizado.")))
                }
                for u in last.devices where u.up > 500_000_000 {
                    if let dev = device(u.ip), [.iot, .camera].contains(dev.kind) {
                        f.append(Finding(code: "upload-" + u.ip, severity: .baixa, block: .behaviour,
                                         title: T("Envio elevado de dados para a Internet"),
                                         detail: T("%@ enviou %@ durante a auditoria de tráfego.", dev.displayName, formatBytes(u.up)),
                                         recommendation: T("Confirme o serviço de nuvem do equipamento; limite-o se não for necessário."), ip: u.ip))
                    }
                }
                notes[AuditBlock.behaviour.rawValue] = T("%ld destinos · %ld entradas nas listas de ameaças", last.dests.count, ThreatIntel.shared.count)
            } else {
                notes[AuditBlock.behaviour.rawValue] = T("Sem auditoria de tráfego: faça uma para analisar destinos")
            }
        }
        securityNotes = notes

        // Comparação com a auditoria anterior
        let accepted = Set(settings.acceptedFindings)
        f = f.filter { !accepted.contains($0.id) }
        let prev = securityAudits.first
        let prevMap = Dictionary((prev?.findings ?? []).map { ($0.id, $0.severity) }, uniquingKeysWith: { a, _ in a })
        for i in f.indices {
            if let s = prevMap[f[i].id] { f[i].state = f[i].severity < s ? .worse : .same } else { f[i].state = prev == nil ? .same : .new }
        }
        let resolved = (prev?.findings ?? []).filter { p in !f.contains { $0.id == p.id } }.map { $0.title }
        f.sort { ($0.severity, $0.title) < ($1.severity, $1.title) }
        let rec = SecurityAuditRecord(date: Date(), duration: Date().timeIntervalSince(t0), score: AuditEngine.score(f),
                                      findings: f, blockNotes: notes, resolved: resolved)
        securityAudits.insert(rec, at: 0)
        if securityAudits.count > 50 { securityAudits.removeLast(securityAudits.count - 50) }
        findings = f
        save()
        Notifier.post(T("Auditoria de segurança concluída"), T("Pontuação %ld/100 · %ld problemas", rec.score, f.count))
    }

    func acceptRisk(_ f: Finding) {
        if !settings.acceptedFindings.contains(f.id) { settings.acceptedFindings.append(f.id) }
        findings.removeAll { $0.id == f.id }
        if let i = securityAudits.indices.first {
            securityAudits[i].findings.removeAll { $0.id == f.id }
            securityAudits[i].score = AuditEngine.score(securityAudits[i].findings)
        }
        save()
    }

    // MARK: - Quarentena

    func addToQuarantine(_ raw: String, reason: String) {
        let t = raw.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty, !quarantine.contains(where: { $0.target.lowercased() == t.lowercased() }) else { return }
        var target = t, external = true, label = t
        if IPv4(t) != nil {
            external = !isLocalAddress(t)
            label = device(t)?.displayName ?? t
        } else if t.split(separator: ":").count == 6 {
            let mac = NetUtils.normalizeMAC(t)
            target = mac
            external = false
            label = devices.first { $0.mac == mac }?.displayName ?? mac
        }
        var item = QuarantineItem(target: target, isExternal: external, label: label,
                                  reason: reason.isEmpty ? T("Adicionado manualmente") : reason)
        if let d = localDevice(for: item) { item.ports = d.openPorts.map { $0.port } }
        item.events.append(QuarantineEvent(severity: .info, text: T("Entrou em quarentena (%@)", item.reason)))
        quarantine.insert(item, at: 0)
        save()
    }

    func quarantineItem(for ip: String) -> QuarantineItem? {
        let mac = device(ip)?.mac
        return quarantine.first { $0.target == ip || (mac != nil && $0.target == mac) }
    }

    func isQuarantined(_ ip: String) -> Bool { quarantineItem(for: ip) != nil }

    func toggleQuarantine(_ ip: String) {
        if let q = quarantineItem(for: ip) {
            removeFromQuarantine(q.id)
        } else {
            // equipamentos da rede são guardados pelo MAC (o IP pode mudar)
            addToQuarantine(device(ip)?.mac ?? ip, reason: T("Adicionado a partir de Dispositivos"))
        }
    }

    func removeFromQuarantine(_ id: UUID) {
        guard let q = quarantine.first(where: { $0.id == id }) else { return }
        if q.mode == .block, !q.isExternal, let mac = localDevice(for: q)?.mac, let c = unifiCtl {
            Task { try? await c.setBlocked(mac: mac, blocked: false) }
        }
        quarantine.removeAll { $0.id == id }
        save()
    }

    func localDevice(for q: QuarantineItem) -> Device? {
        if q.isExternal { return nil }
        if IPv4(q.target) != nil { return device(q.target) }
        return devices.first { $0.mac == q.target }
    }

    func updateQuarantine(_ id: UUID, _ change: (inout QuarantineItem) -> Void) {
        guard let i = quarantine.firstIndex(where: { $0.id == id }) else { return }
        change(&quarantine[i])
        save()
    }

    func setQuarantineMode(_ id: UUID, _ mode: QuarantineMode) {
        guard let q = quarantine.first(where: { $0.id == id }), q.mode != mode else { return }
        let old = q.mode
        updateQuarantine(id) {
            $0.mode = mode
            $0.events.insert(QuarantineEvent(severity: .info, text: T("Nível alterado para %@", mode.label)), at: 0)
        }
        Task {
            var note: String? = nil
            let mac = localDevice(for: q)?.mac
            if q.isExternal {
                if mode == .block { note = T("Crie uma regra de firewall no router para bloquear %@. O oLAN assinala qualquer tentativa de ligação.", q.target) }
                if mode == .isolate { note = T("O isolamento aplica-se a equipamentos da rede; para IPs externos use Bloquear.") }
            } else {
                if mode == .block {
                    if let c = unifiCtl, let mac {
                        do { try await c.setBlocked(mac: mac, blocked: true); note = T("Bloqueado no controlador UniFi.") }
                        catch { note = T("O controlador recusou o bloqueio: %@", error.localizedDescription) }
                    } else {
                        note = T("Sem controlador UniFi ligado: bloqueie manualmente no router. O oLAN continua a vigiar.")
                    }
                }
                if old == .block, mode != .block, let c = unifiCtl, let mac {
                    try? await c.setBlocked(mac: mac, blocked: false)
                }
                if mode == .isolate {
                    note = T("O isolamento automático ainda não está disponível: mova o equipamento para a VLAN de quarentena no controlador ou no switch. O oLAN continua a vigiar.")
                }
            }
            updateQuarantine(id) { $0.actionNote = note }
        }
    }

    func quarantineTick() async {
        let snap = liveAgg.snapshot()
        liveAgg.reset()
        let hour = Calendar.current.dateInterval(of: .hour, for: Date())?.start ?? Date()
        var newDestIPs = Set<String>()
        var changed = false

        for i in quarantine.indices {
            var q = quarantine[i]
            var events: [QuarantineEvent] = []
            if !q.isExternal {
                let dev = localDevice(for: q)
                let ip = dev?.ip ?? q.target
                var down = snap.devices[ip]?.down ?? 0
                var up = snap.devices[ip]?.up ?? 0
                if let mac = dev?.mac, let c = unifiClients.first(where: { $0.mac == mac }) {
                    if let prev = unifiPrevCounters[mac] {
                        down = max(down, c.txBytes >= prev.0 ? c.txBytes - prev.0 : 0)
                        up = max(up, c.rxBytes >= prev.1 ? c.rxBytes - prev.1 : 0)
                    }
                    unifiPrevCounters[mac] = (c.txBytes, c.rxBytes)
                }
                if down + up > 0 {
                    if let j = q.samples.firstIndex(where: { $0.hour == hour }) {
                        q.samples[j].down += down; q.samples[j].up += up
                    } else {
                        q.samples.append(QuarantineSample(hour: hour, down: down, up: up))
                        if q.samples.count > 48 { q.samples.removeFirst(q.samples.count - 48) }
                    }
                }
                let hourUp = q.samples.first { $0.hour == hour }?.up ?? 0
                if Double(hourUp) > q.rules.uploadMBPerHour * 1_000_000, q.lastUploadAlertHour != hour {
                    q.lastUploadAlertHour = hour
                    events.append(QuarantineEvent(severity: .media, text: T("Upload de %@ nesta hora (limite %.0f MB)", formatBytes(hourUp), q.rules.uploadMBPerHour)))
                }
                for (dst, bytes) in snap.perDevice[ip] ?? [:] {
                    if q.dests[dst] == nil {
                        newDestIPs.insert(dst)
                        if q.rules.alertMalicious && ThreatIntel.shared.isMalicious(dst) {
                            events.append(QuarantineEvent(severity: .alta, text: T("Ligou a %@, que consta de uma lista de ameaças", dst)))
                        }
                        if q.rules.alertNewCountry, let g = GeoIPService.shared.cached(dst), !g.cc.isEmpty, !q.countries.contains(g.cc) {
                            if !q.countries.isEmpty {
                                events.append(QuarantineEvent(severity: .media, text: T("Novo país contactado: %@ (%@)", g.country, dst)))
                            }
                            q.countries.append(g.cc)
                        }
                    }
                    q.dests[dst, default: 0] += bytes
                }
                if q.rules.alertLateral {
                    for (src, dst, port) in snap.lateral where src == ip {
                        events.append(QuarantineEvent(severity: .alta, text: T("Tentou ligar a %@:%ld na rede local", device(dst)?.displayName ?? dst, port)))
                    }
                }
                if q.rules.alertNewPorts, let d = dev {
                    let now = Set(d.openPorts.map { $0.port })
                    let new = now.subtracting(q.ports)
                    if !new.isEmpty && !q.ports.isEmpty {
                        events.append(QuarantineEvent(severity: .media, text: T("Portas novas abertas: %@", new.sorted().map { String($0) }.joined(separator: ", "))))
                    }
                    if !now.isEmpty { q.ports = Array(now.union(q.ports)).sorted() }
                }
            } else {
                let hits = snap.dests.filter { ip, _ in ip == q.target || (domainCache[ip] ?? "").lowercased() == q.target.lowercased() }
                for (ip, u) in hits {
                    let who = u.devices.map { device($0)?.displayName ?? $0 }.joined(separator: ", ")
                    events.append(QuarantineEvent(severity: q.mode == .block ? .alta : .media, text: T("%@ comunicou com %@", who, ip)))
                    for s in u.devices { q.dests[s, default: 0] += u.down + u.up }
                    if let j = q.samples.firstIndex(where: { $0.hour == hour }) {
                        q.samples[j].down += u.down; q.samples[j].up += u.up
                    } else {
                        q.samples.append(QuarantineSample(hour: hour, down: u.down, up: u.up))
                        if q.samples.count > 48 { q.samples.removeFirst(q.samples.count - 48) }
                    }
                }
            }
            if !events.isEmpty {
                q.events.insert(contentsOf: events.reversed(), at: 0)
                if q.events.count > 300 { q.events.removeLast(q.events.count - 300) }
                for e in events where e.severity <= .media {
                    Notifier.post(T("Quarentena: %@", q.label), e.text)
                }
            }
            if q != quarantine[i] { quarantine[i] = q; changed = true }
        }
        if changed { save() }
        if settings.geoOnline && !newDestIPs.isEmpty {
            _ = await GeoIPService.shared.lookup(Array(newDestIPs))
        }
    }
}

func formatDuration(_ s: Double) -> String {
    let f = DateComponentsFormatter()
    f.allowedUnits = s >= 86_400 ? [.day, .hour] : [.hour, .minute]
    f.unitsStyle = .abbreviated
    f.maximumUnitCount = 2
    return f.string(from: s) ?? "—"
}
