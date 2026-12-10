import SwiftUI
import AppKit

enum DeviceFilter: String, CaseIterable, Identifiable {
    case todos = "Todos"
    case online = "Online"
    case offline = "Offline"
    case novos = "Por confirmar"
    case infra = "Infraestrutura"
    case web = "Com página web"
    case quarentena = "Em quarentena"
    var id: String { rawValue }
}

enum DeviceListStyle: String, CaseIterable, Identifiable {
    case tabela = "Tabela"
    case cartoes = "Cartões"
    var id: String { rawValue }
}

struct DevicesView: View {
    @EnvironmentObject var model: AppModel
    @State private var search = ""
    @State private var selection = Set<String>()
    @State private var sortOrder = [KeyPathComparator(\Device.ipValue)]
    @State private var filter: DeviceFilter = .todos
    @State private var kindFilter: DeviceKind? = nil
    @State private var style: DeviceListStyle = .tabela

    var rows: [Device] {
        let q = search.lowercased()
        return model.devices.filter { d in
            switch filter {
            case .todos: break
            case .online: if !d.isOnline { return false }
            case .offline: if d.isOnline { return false }
            case .novos: if d.known { return false }
            case .infra: if !d.kind.isInfrastructure { return false }
            case .web: if !AccessLinks.links(for: d).contains(where: { $0.isAdmin }) { return false }
            case .quarentena: if !model.isQuarantined(d.ip) { return false }
            }
            if let k = kindFilter, d.kind != k { return false }
            if q.isEmpty { return true }
            let hay = [d.displayName, d.ip, d.mac ?? "", d.vendor ?? "", d.hostname ?? "", d.kind.label, d.portsText,
                       d.bonjourServices.joined(separator: " "), d.tags.joined(separator: " "), d.notes, d.model ?? ""]
                .joined(separator: " ").lowercased()
            return hay.contains(q)
        }
        .sorted(using: sortOrder)
    }

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    Picker("", selection: $filter) {
                        ForEach(DeviceFilter.allCases) { Text(LocalizedStringKey($0.rawValue)).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 640)
                    Picker("Tipo", selection: $kindFilter) {
                        Text("Todos os tipos").tag(DeviceKind?.none)
                        ForEach(DeviceKind.allCases) { k in Label(k.label, systemImage: k.symbol).tag(DeviceKind?.some(k)) }
                    }
                    .frame(width: 190)
                    Spacer()
                    Picker("", selection: $style) {
                        Image(systemName: "list.bullet").tag(DeviceListStyle.tabela)
                        Image(systemName: "square.grid.2x2").tag(DeviceListStyle.cartoes)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 80)
                    TextField("Pesquisar nome, IP, MAC, fabricante, porta…", text: $search)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 260)
                }
                .padding(8)
                Divider()
                if model.devices.isEmpty {
                    EmptyStateView(title: "Sem equipamentos", message: "Faça a primeira análise para preencher o inventário.", action: { model.startScan() })
                } else if style == .tabela {
                    table
                } else {
                    cards
                }
                HStack {
                    Text("\(rows.count) de \(model.devices.count) equipamentos · \(model.onlineCount) online")
                        .font(.caption).foregroundColor(.secondary)
                    Spacer()
                    if let ip = selection.first, model.device(ip) != nil {
                        Button {
                            model.toggleQuarantine(ip)
                        } label: {
                            Label(model.isQuarantined(ip) ? T("Retirar da quarentena") : T("Pôr em quarentena"),
                                  systemImage: model.isQuarantined(ip) ? "shield.slash" : "exclamationmark.shield")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(model.isQuarantined(ip) ? .gray : .red)
                        .controlSize(.small)
                    }
                    Button("Marcar todos como conhecidos") { model.markAllKnown() }.font(.caption)
                    Button { model.exportCSV() } label: { Label("CSV", systemImage: "square.and.arrow.up") }.font(.caption)
                }
                .padding(.horizontal, 10).padding(.vertical, 5)
                .background(.bar)
            }
            .frame(minWidth: 640)

            Group {
                if let ip = selection.first, model.device(ip) != nil {
                    DeviceDetailView(ip: ip)
                } else {
                    VStack(spacing: 8) {
                        Image(systemName: "sidebar.right").font(.largeTitle).foregroundColor(.secondary)
                        Text("Selecione um equipamento").foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .frame(minWidth: 340, idealWidth: 400)
        }
    }

    private var table: some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("", value: \.statusSort) { d in
                Circle().fill(d.isOnline ? Color.green : Color.gray.opacity(0.5)).frame(width: 9, height: 9)
                    .help(d.isOnline ? T("Online") : T("Offline"))
            }
            .width(18)
            TableColumn("Nome", value: \.displayName) { d in
                HStack(spacing: 6) {
                    Image(systemName: d.kind.symbol).foregroundColor(d.kind.color).frame(width: 18)
                    Text(d.displayName).fontWeight(d.kind.isInfrastructure ? .semibold : .regular)
                    if !d.known {
                        Text("novo").font(.caption2.bold()).foregroundColor(.white)
                            .padding(.horizontal, 4).background(Capsule().fill(Color.blue))
                    }
                    if d.watched { Image(systemName: "eye").font(.caption2).foregroundColor(.secondary) }
                    if model.isQuarantined(d.ip) {
                        Label("quarentena", systemImage: "exclamationmark.shield.fill")
                            .labelStyle(.titleAndIcon)
                            .font(.caption2.bold()).foregroundColor(.white)
                            .padding(.horizontal, 5).background(Capsule().fill(Color.red))
                    }
                }
            }
            .width(min: 170, ideal: 220)
            TableColumn("IP", value: \.ipValue) { d in
                Text(d.ip).font(.system(.body, design: .monospaced))
            }
            .width(min: 100, ideal: 115)
            TableColumn("MAC", value: \.macSort) { d in
                Text(d.mac ?? "—").font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
            }
            .width(min: 120, ideal: 135)
            TableColumn("Fabricante", value: \.vendorSort) { d in Text(d.vendor ?? "—").lineLimit(1) }
                .width(min: 100, ideal: 160)
            TableColumn("Tipo", value: \.kindLabel) { d in Text(d.kind.label) }
                .width(min: 90, ideal: 120)
            TableColumn("Serviços") { d in
                Text(d.openPorts.isEmpty ? "—" : d.openPorts.map { $0.service == "—" ? String($0.port) : $0.service }.joined(separator: ", "))
                    .font(.caption).lineLimit(1)
                    .help(d.openPorts.map { "\($0.port) \($0.service)\($0.banner.map { " — " + $0 } ?? "")" }.joined(separator: "\n"))
            }
            .width(min: 110, ideal: 170)
            TableColumn("Acesso") { d in
                HStack(spacing: 6) {
                    ForEach(AccessLinks.links(for: d).prefix(4)) { l in
                        Button { NSWorkspace.shared.open(l.url) } label: { Image(systemName: l.symbol) }
                            .buttonStyle(.borderless)
                            .help("\(l.label)\n\(l.url.absoluteString)")
                    }
                }
            }
            .width(min: 60, ideal: 90)
            TableColumn("Latência", value: \.latencySort) { d in Text(formatMs(d.latencyMs)).monospacedDigit() }
                .width(min: 60, ideal: 70)
            TableColumn("Visto", value: \.lastSeen) { d in
                Text(d.lastSeen, style: .relative).font(.caption).foregroundColor(.secondary)
            }
            .width(min: 70, ideal: 90)
        }
        .contextMenu(forSelectionType: String.self) { ips in
            if let ip = ips.first, let d = model.device(ip) {
                Button(d.known ? T("Marcar como desconhecido") : T("Marcar como conhecido")) { model.update(ip) { $0.known.toggle() }; model.refreshAudit() }
                Button(d.watched ? T("Deixar de monitorizar") : T("Monitorizar latência")) { model.setWatched(ip, !d.watched) }
                Button("Análise completa de portas") { model.deepScan(ip) }
                Button(model.isQuarantined(ip) ? T("Retirar da quarentena") : T("Pôr em quarentena")) { model.toggleQuarantine(ip) }
                if d.openPorts.contains(where: { [80, 8080, 8000, 81].contains($0.port) }) {
                    Button("Abrir no navegador (HTTP)") { openWeb(d, https: false) }
                }
                if d.openPorts.contains(where: { [443, 8443].contains($0.port) }) {
                    Button("Abrir no navegador (HTTPS)") { openWeb(d, https: true) }
                }
                Button("Copiar IP") { copy(ip) }
                if let m = d.mac { Button("Copiar MAC") { copy(m) } }
                Divider()
                Button("Remover do inventário", role: .destructive) { model.removeDevice(ip) }
            }
        }
    }

    private var cards: some View {
        ScrollView {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 210), spacing: 12)], spacing: 12) {
                ForEach(rows) { d in
                    DeviceCard(device: d, selected: selection.contains(d.ip), quarantined: model.isQuarantined(d.ip))
                        .onTapGesture { selection = [d.ip] }
                }
            }
            .padding(12)
        }
    }

    private func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }

    private func openWeb(_ d: Device, https: Bool) {
        let port = d.openPorts.map { $0.port }.first { https ? [443, 8443].contains($0) : [80, 8080, 8000, 81].contains($0) } ?? (https ? 443 : 80)
        let scheme = https ? "https" : "http"
        let suffix = (port == 80 || port == 443) ? "" : ":\(port)"
        if let u = URL(string: "\(scheme)://\(d.ip)\(suffix)") { NSWorkspace.shared.open(u) }
    }
}

struct DeviceCard: View {
    let device: Device
    let selected: Bool
    var quarantined: Bool = false

    var body: some View {
        let d = device
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: d.kind.symbol)
                    .font(.system(size: 22))
                    .foregroundColor(d.isOnline ? d.kind.color : .gray)
                    .frame(width: 40, height: 40)
                    .background(RoundedRectangle(cornerRadius: 9).fill(d.kind.color.opacity(0.12)))
                VStack(alignment: .leading, spacing: 1) {
                    Text(d.displayName).font(.headline).lineLimit(1)
                    Text(d.kind.label).font(.caption).foregroundColor(.secondary)
                }
                Spacer()
                Circle().fill(d.isOnline ? Color.green : Color.gray.opacity(0.5)).frame(width: 9, height: 9)
            }
            if quarantined {
                Label("Em quarentena", systemImage: "exclamationmark.shield.fill").font(.caption.bold()).foregroundColor(.red)
            }
            Text(d.ip).font(.system(.callout, design: .monospaced))
            Text(d.vendor ?? T("Fabricante desconhecido")).font(.caption.bold()).foregroundColor(.secondary).lineLimit(1)
            Text(d.mac ?? "").font(.system(.caption2, design: .monospaced)).foregroundColor(.secondary)
            HStack(spacing: 4) {
                ForEach(d.openPorts.prefix(5)) { p in
                    Text("\(p.port)").font(.caption2.monospacedDigit())
                        .padding(.horizontal, 5).padding(.vertical, 1)
                        .background(Capsule().fill(Color.secondary.opacity(0.15)))
                }
                if d.openPorts.count > 5 { Text("+\(d.openPorts.count - 5)").font(.caption2).foregroundColor(.secondary) }
                Spacer()
                if let l = AccessLinks.primary(for: d) {
                    Button { NSWorkspace.shared.open(l.url) } label: { Image(systemName: l.symbol) }
                        .buttonStyle(.borderless).help(l.label)
                }
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(selected ? Color.accentColor : Color.secondary.opacity(0.15), lineWidth: selected ? 2.5 : 1))
        .opacity(d.isOnline ? 1 : 0.65)
    }
}

// MARK: - Detalhe

struct DeviceDetailView: View {
    @EnvironmentObject var model: AppModel
    let ip: String
    @State private var tagsText = ""

    var body: some View {
        if let d = model.device(ip) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    header(d)
                    let links = AccessLinks.links(for: d)
                    if !links.isEmpty {
                        GroupBox {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(links) { l in
                                    Button { NSWorkspace.shared.open(l.url) } label: {
                                        HStack {
                                            Image(systemName: l.symbol).frame(width: 20)
                                            VStack(alignment: .leading, spacing: 0) {
                                                Text(l.label).fontWeight(l.isAdmin ? .semibold : .regular)
                                                Text(l.url.absoluteString).font(.caption).foregroundColor(.secondary)
                                            }
                                            Spacer()
                                            Image(systemName: "arrow.up.right.square").foregroundColor(.secondary)
                                        }
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        } label: { Label("Acesso rápido", systemImage: "link") }
                    }
                    GroupBox("Identificação") {
                        VStack(alignment: .leading, spacing: 6) {
                            KeyValueRow(key: "IP", value: d.ip, mono: true)
                            KeyValueRow(key: "MAC", value: d.mac ?? "", mono: true)
                            KeyValueRow(key: "Fabricante", value: d.vendor ?? (d.mac == nil ? T("MAC desconhecido (fora da rede local?)") : T("Não identificado — atualize a base em Definições")))
                            KeyValueRow(key: "Hostname", value: d.hostname ?? "")
                            if !d.bonjourNames.isEmpty { KeyValueRow(key: "Nomes Bonjour", value: d.bonjourNames.joined(separator: ", ")) }
                            if let m = d.model { KeyValueRow(key: "Modelo", value: m) }
                            if let u = d.upnp { KeyValueRow(key: "UPnP", value: u) }
                            if let f = d.firmware { KeyValueRow(key: "Firmware", value: f) }
                            if let s = d.wifiSSIDs, !s.isEmpty { KeyValueRow(key: "SSID emitidos", value: s.joined(separator: ", ")) }
                            if let b = d.bssids, !b.isEmpty { KeyValueRow(key: "BSSID", value: b.joined(separator: "\n"), mono: true) }
                            if let src = d.discoverySources, !src.isEmpty { KeyValueRow(key: "Descoberto por", value: src.joined(separator: ", ")) }
                            KeyValueRow(key: "Latência", value: formatMs(d.latencyMs))
                            KeyValueRow(key: "Primeiro visto", value: d.firstSeen.formatted(date: .abbreviated, time: .shortened))
                            KeyValueRow(key: "Último visto", value: d.lastSeen.formatted(date: .abbreviated, time: .shortened))
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    GroupBox("Documentação") {
                        VStack(alignment: .leading, spacing: 8) {
                            TextField("Nome personalizado", text: Binding(
                                get: { model.device(ip)?.customName ?? "" },
                                set: { v in model.update(ip) { $0.customName = v.isEmpty ? nil : v } }))
                            Picker("Tipo", selection: Binding(
                                get: { model.device(ip)?.kind ?? .unknown },
                                set: { v in model.update(ip) { $0.kind = v; $0.kindLocked = true } })) {
                                ForEach(DeviceKind.allCases) { k in Label(k.label, systemImage: k.symbol).tag(k) }
                            }
                            HStack {
                                Toggle("Equipamento conhecido", isOn: Binding(
                                    get: { model.device(ip)?.known ?? false },
                                    set: { v in model.update(ip) { $0.known = v }; model.refreshAudit() }))
                                Toggle("Monitorizar latência", isOn: Binding(
                                    get: { model.device(ip)?.watched ?? false },
                                    set: { v in model.setWatched(ip, v) }))
                            }
                            TextField("Etiquetas (separadas por vírgulas)", text: $tagsText, onCommit: {
                                let tags = tagsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                                model.update(ip) { $0.tags = tags }
                            })
                            Text("Notas").font(.caption).foregroundColor(.secondary)
                            TextEditor(text: model.binding(ip, \.notes, default: ""))
                                .font(.callout)
                                .frame(height: 60)
                                .overlay(RoundedRectangle(cornerRadius: 5).stroke(Color.secondary.opacity(0.25)))
                        }
                    }

                    if !d.kind.isInfrastructure && !d.isGateway {
                        ManualLinkBox(ip: ip)
                    }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 6) {
                            if d.openPorts.isEmpty {
                                Text("Nenhuma porta aberta no perfil analisado.").foregroundColor(.secondary).font(.callout)
                            }
                            ForEach(d.openPorts) { p in
                                HStack(alignment: .top) {
                                    Text("\(p.port)").font(.system(.callout, design: .monospaced).bold()).frame(width: 50, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(d.webTitles?[String(p.port)].map { "\(p.service) — \($0)" } ?? p.service).font(.callout)
                                        if let b = p.banner { Text(b).font(.caption).foregroundColor(.secondary).textSelection(.enabled) }
                                    }
                                    Spacer()
                                    if [80, 8080, 8000, 81, 443, 8443, 5000, 5001, 8123, 8006, 9000, 10000, 32400].contains(p.port) {
                                        Button {
                                            let https = [443, 8443, 5001, 8006, 10000].contains(p.port)
                                            if let u = URL(string: "\(https ? "https" : "http")://\(d.ip):\(p.port)") { NSWorkspace.shared.open(u) }
                                        } label: { Image(systemName: "safari") }
                                        .buttonStyle(.borderless)
                                        .help("Abrir no navegador")
                                    }
                                }
                            }
                            HStack {
                                Button {
                                    model.deepScan(ip)
                                } label: {
                                    if model.deepScanning.contains(ip) {
                                        HStack { ProgressView().controlSize(.small); Text("A analisar 1–1024…") }
                                    } else {
                                        Label("Análise completa de portas", systemImage: "magnifyingglass")
                                    }
                                }
                                .disabled(model.deepScanning.contains(ip))
                            }
                            .padding(.top, 4)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    } label: { Label("Portas e serviços (\(d.openPorts.count))", systemImage: "door.left.hand.open") }

                    if !d.bonjourServices.isEmpty {
                        GroupBox("Serviços anunciados (Bonjour/mDNS)") {
                            FlowTags(tags: d.bonjourServices)
                        }
                    }

                    if let s = d.snmp { SNMPSection(info: s, devices: model.devices) }
                }
                .padding(14)
            }
            .onAppear { tagsText = d.tags.joined(separator: ", ") }
            .onChange(of: ip) { _ in tagsText = model.device(ip)?.tags.joined(separator: ", ") ?? "" }
        }
    }

    @ViewBuilder
    private func header(_ d: Device) -> some View {
        HStack(spacing: 12) {
            Image(systemName: d.kind.symbol)
                .font(.system(size: 30))
                .foregroundColor(d.kind.color)
                .frame(width: 58, height: 58)
                .background(RoundedRectangle(cornerRadius: 14).fill(d.kind.color.opacity(0.14)))
            VStack(alignment: .leading, spacing: 3) {
                Text(d.displayName).font(.title2.bold()).textSelection(.enabled)
                HStack(spacing: 6) {
                    Circle().fill(d.isOnline ? Color.green : Color.gray).frame(width: 8, height: 8)
                    Text(d.isOnline ? T("Online") : T("Offline"))
                    Text("·")
                    Text(d.kind.label)
                    if d.isGateway { Text("· Gateway").bold() }
                    if d.isSelf { Text("· Este Mac").bold() }
                }
                .font(.callout).foregroundColor(.secondary)
            }
            Spacer()
            Button {
                model.toggleQuarantine(d.ip)
            } label: {
                Label(model.isQuarantined(d.ip) ? T("Retirar da quarentena") : T("Pôr em quarentena"),
                      systemImage: model.isQuarantined(d.ip) ? "shield.slash" : "exclamationmark.shield")
            }
            .buttonStyle(.borderedProminent)
            .tint(model.isQuarantined(d.ip) ? .gray : .red)
        }
    }
}

struct FlowTags: View {
    let tags: [String]
    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 90), alignment: .leading)], alignment: .leading, spacing: 6) {
            ForEach(tags, id: \.self) { t in
                Text(t).font(.caption)
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(Capsule().fill(Color.accentColor.opacity(0.13)))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SNMPSection: View {
    let info: SNMPInfo
    let devices: [Device]

    func deviceName(forMAC mac: String) -> String? {
        devices.first { $0.mac == mac }.map { $0.displayName }
    }

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                KeyValueRow(key: "sysName", value: info.sysName)
                KeyValueRow(key: "Descrição", value: info.sysDescr)
                KeyValueRow(key: "Localização", value: info.sysLocation)
                KeyValueRow(key: "Contacto", value: info.sysContact)
                KeyValueRow(key: "Versão", value: "\(info.version) · comunidade \"\(info.community)\"")
                if let r = info.stpRoot {
                    KeyValueRow(key: "STP root", value: "\(r)\(info.stpRootPort.map { " · root port \($0)" } ?? "")", mono: true)
                }

                if !info.vlans.isEmpty {
                    Divider()
                    Text("VLANs (\(info.vlans.count))").font(.headline)
                    FlowTags(tags: info.vlans.map { "\($0.vlanID) \($0.name)" })
                }

                if !info.neighbors.isEmpty {
                    Divider()
                    Text("Vizinhos LLDP/CDP").font(.headline)
                    ForEach(info.neighbors) { n in
                        HStack {
                            Text(n.proto).font(.caption2.bold()).padding(.horizontal, 4).background(Capsule().fill(Color.indigo.opacity(0.2)))
                            Text(n.localPort).font(.system(.caption, design: .monospaced))
                            Image(systemName: "arrow.right").font(.caption2)
                            Text(n.remoteName).font(.caption.bold())
                            Text(n.remotePort).font(.caption).foregroundColor(.secondary)
                        }
                    }
                }

                if !info.interfaces.isEmpty {
                    Divider()
                    Text("Interfaces / portas (\(info.interfaces.count))").font(.headline)
                    ForEach(info.interfaces) { i in
                        HStack(alignment: .top, spacing: 6) {
                            Circle().fill(i.operUp ? Color.green : Color.gray.opacity(0.4)).frame(width: 8, height: 8).padding(.top, 4)
                            VStack(alignment: .leading, spacing: 1) {
                                HStack {
                                    Text(i.name).font(.system(.caption, design: .monospaced).bold())
                                    if !i.alias.isEmpty { Text(i.alias).font(.caption).foregroundColor(.secondary) }
                                    Spacer()
                                    if let v = i.pvid { Text("VLAN \(v)").font(.caption2).foregroundColor(.secondary) }
                                    if i.speedMbps > 0 { Text(i.speedMbps >= 1000 ? "\(i.speedMbps / 1000) Gb/s" : "\(i.speedMbps) Mb/s").font(.caption2).foregroundColor(.secondary) }
                                }
                                if !i.macsLearned.isEmpty {
                                    let named = i.macsLearned.prefix(4).map { deviceName(forMAC: $0) ?? $0 }
                                    Text("\(i.macsLearned.count) MAC: " + named.joined(separator: ", ") + (i.macsLearned.count > 4 ? "…" : ""))
                                        .font(.caption2).foregroundColor(.secondary)
                                }
                            }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: { Label("SNMP", systemImage: "server.rack") }
    }
}


// MARK: - Ligação indicada pelo utilizador

struct ManualLinkBox: View {
    @EnvironmentObject var model: AppModel
    let ip: String
    @State private var port = ""
    @State private var ssid = ""

    var body: some View {
        let d = model.device(ip)
        let parent = d?.manualParent
        let wireless = d?.manualWireless ?? true
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Picker("Ligado a", selection: Binding(
                    get: { parent ?? "" },
                    set: { v in
                        let p = v.isEmpty ? nil : v
                        let isAP = model.device(v)?.kind == .accessPoint
                        let s = ssid.isEmpty ? (model.device(v)?.wifiSSIDs?.first ?? model.currentSSID) : ssid
                        model.setManualLink(ip, parent: p, wireless: isAP ? true : (d?.manualWireless ?? false),
                                            port: port.isEmpty ? nil : port, ssid: s)
                    })) {
                    Text("Automático (deteção)").tag("")
                    ForEach(model.attachableDevices.filter { $0.ip != ip }) { a in
                        Label("\(a.displayName) · \(a.ip)", systemImage: a.kind.symbol).tag(a.ip)
                    }
                }
                if parent != nil {
                    Picker("Tipo de ligação", selection: Binding(
                        get: { wireless },
                        set: { w in model.setManualLink(ip, parent: parent, wireless: w, port: port.isEmpty ? nil : port,
                                                        ssid: ssid.isEmpty ? (d?.manualSSID ?? model.currentSSID) : ssid) })) {
                        Text("Wi-Fi").tag(true)
                        Text("Cabo").tag(false)
                    }
                    .pickerStyle(.segmented)
                    if wireless {
                        HStack {
                            TextField("Rede (SSID)", text: $ssid, onCommit: commit)
                            Menu {
                                ForEach(model.knownSSIDs, id: \.self) { x in Button(x) { ssid = x; commit() } }
                            } label: { Image(systemName: "chevron.down") }
                            .menuStyle(.borderlessButton).frame(width: 28)
                        }
                    } else {
                        TextField("Porta do switch (ex.: 5)", text: $port, onCommit: commit)
                    }
                    Text("Indicado por si: o mapa e o ecrã Redes Wi-Fi usam esta ligação em vez da deteção automática.")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: { Label("Ligação na rede", systemImage: "cable.connector") }
        .onAppear { load() }
        .onChange(of: ip) { _ in load() }
    }

    private func load() {
        port = model.device(ip)?.manualPort ?? ""
        ssid = model.device(ip)?.manualSSID ?? ""
    }

    private func commit() {
        guard let d = model.device(ip), let p = d.manualParent else { return }
        model.setManualLink(ip, parent: p, wireless: d.manualWireless ?? true,
                            port: port.isEmpty ? nil : port, ssid: ssid.isEmpty ? nil : ssid)
    }
}
