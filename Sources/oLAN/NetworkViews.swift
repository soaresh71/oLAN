import SwiftUI
import AppKit

// MARK: - Redes Wi-Fi: por access point / por rede (SSID)

enum WiFiNetworksMode: String, CaseIterable, Identifiable {
    case byAP, bySSID
    var id: String { rawValue }
    var label: String { self == .byAP ? T("Por access point") : T("Por rede (SSID)") }
}

struct WiFiNetworksView: View {
    @EnvironmentObject var model: AppModel
    @State private var mode: WiFiNetworksMode = .byAP
    @State private var search = ""

    var body: some View {
        let topo = model.wifiTopology()
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Redes Wi-Fi").font(.largeTitle.bold())
                        Text("\(topo.aps.count) access points · \(topo.bySSID.count) redes (SSID) · \(topo.allClients.count) clientes sem fios · \(topo.wired.count) por cabo · \(topo.unassigned.count) por identificar · fonte: \(topo.source)")
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                    Picker("", selection: $mode) {
                        ForEach(WiFiNetworksMode.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 300)
                    TextField("Pesquisar nome, IP, MAC…", text: $search)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 220)
                    Button {
                        Task { await model.syncUniFi() }
                        model.startScan()
                    } label: { Label("Atualizar", systemImage: "arrow.clockwise") }
                    .disabled(model.scanning)
                }

                if model.unifiClients.isEmpty {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "info.circle").foregroundColor(.blue)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Sem controlador ligado, os clientes de cada AP são deduzidos da tabela MAC→porta do switch (SNMP). Para ver todos os clientes Wi-Fi, a rede (SSID), o sinal e a banda, ligue o controlador dos APs em Definições.")
                                .font(.callout)
                            if !model.unifiStatus.isEmpty && model.settings.unifiEnabled {
                                Text(model.unifiStatus).font(.caption).foregroundColor(.orange)
                            }
                        }
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 10).fill(Color.blue.opacity(0.08)))
                }

                PathStrip(topo: topo)

                if topo.aps.isEmpty {
                    EmptyStateView(title: "Nenhum access point identificado",
                                   message: "Analise a rede, ligue o controlador dos APs ou marque os APs como \"Access Point\" na ficha do equipamento.",
                                   action: { model.startScan() })
                        .frame(height: 260)
                } else if mode == .byAP {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 330), spacing: 16, alignment: .top)], alignment: .leading, spacing: 16) {
                        ForEach(topo.aps) { ap in APCard(ap: ap, filter: search) }
                        if !topo.wired.isEmpty { WiredCard(rows: topo.wired, filter: search) }
                    }
                    if !topo.unassigned.isEmpty { UnassignedCard(rows: topo.unassigned, filter: search) }
                } else {
                    ForEach(topo.bySSID) { g in SSIDTable(group: g, filter: search) }
                    if !topo.unassigned.isEmpty {
                        SSIDTable(group: SSIDGroup(ssid: T("Ligação por identificar"), vlan: "", clients: topo.unassigned), filter: search)
                    }
                }
            }
            .padding(20)
        }
    }
}

private func matches(_ c: WiFiClientRow, _ q: String) -> Bool {
    let s = q.lowercased()
    return s.isEmpty || [c.name, c.ip, c.mac, c.vendor, c.apName].joined(separator: " ").lowercased().contains(s)
}

struct PathStrip: View {
    @EnvironmentObject var model: AppModel
    let topo: WiFiTopology

    var body: some View {
        let gw = model.devices.first { $0.isGateway }
        let switches = model.devices.filter { $0.isOnline && $0.kind == .switchDevice }
        HStack(spacing: 10) {
            chip("Internet", color: .blue)
            arrow
            chip("\(T("Router")) · \(gw?.ip ?? "—")", color: .teal)
            if !switches.isEmpty {
                arrow
                chip(switches.map { $0.displayName }.joined(separator: ", "), color: .indigo)
            }
            arrow
            Text(topo.aps.map { "\($0.name) (\($0.port))" }.joined(separator: "  |  "))
                .font(.callout).foregroundColor(.secondary).lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.secondary.opacity(0.15)))
    }

    private var arrow: some View { Image(systemName: "arrow.right").foregroundColor(.secondary).font(.caption) }

    private func chip(_ t: String, color: Color) -> some View {
        Text(t).font(.callout.weight(.semibold)).padding(.horizontal, 10).padding(.vertical, 5)
            .background(RoundedRectangle(cornerRadius: 8).fill(color.opacity(0.13)))
    }
}

struct APCard: View {
    @EnvironmentObject var model: AppModel
    let ap: APNode
    let filter: String

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Image(systemName: DeviceKind.accessPoint.symbol).font(.title2).foregroundColor(.teal)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(ap.name).font(.headline)
                        Text("\(ap.model) · \(ap.ip)").font(.caption).foregroundColor(.secondary)
                    }
                    Spacer()
                    Text("\(ap.clientCount) clientes").font(.caption.bold()).foregroundColor(.teal)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(Capsule().fill(Color.teal.opacity(0.14)))
                }
                HStack(spacing: 6) {
                    tag(ap.port)
                    tag(T("canais %@", ap.channels))
                    if let d = model.device(ap.ip), let l = AccessLinks.primary(for: d) {
                        Button { NSWorkspace.shared.open(l.url) } label: { Image(systemName: "safari") }
                            .buttonStyle(.borderless).help(l.label)
                    }
                }
            }
            .padding(14)
            .background(Color.teal.opacity(0.06))
            Divider()
            if ap.groups.isEmpty {
                Text("Sem clientes identificados neste AP").font(.callout).foregroundColor(.secondary).padding(14)
            }
            ForEach(ap.groups) { g in
                let rows = g.clients.filter { matches($0, filter) }
                if !rows.isEmpty {
                    HStack(spacing: 6) {
                        Circle().fill(ssidColor(g.ssid)).frame(width: 8, height: 8)
                        Text(g.ssid).font(.caption.bold())
                        Text(g.vlan).font(.caption2).foregroundColor(.secondary)
                    }
                    .padding(.horizontal, 14).padding(.top, 10).padding(.bottom, 2)
                    ForEach(rows) { c in ClientRowView(c: c) }
                }
            }
            Spacer(minLength: 8)
        }
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.secondary.opacity(0.15)))
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }

    private func tag(_ t: String) -> some View {
        Text(t).font(.caption2).padding(.horizontal, 7).padding(.vertical, 2)
            .background(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.3)))
    }
}

struct ClientRowView: View {
    let c: WiFiClientRow
    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text(c.name).font(.callout.weight(.semibold)).lineLimit(1)
                Text("\(c.ip) · \(c.vendor)").font(.caption).foregroundColor(.secondary).lineLimit(1)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 1) {
                if let r = c.rssi {
                    HStack(spacing: 4) {
                        SignalBars(rssi: r)
                        Text("\(r) dBm").font(.caption.bold()).foregroundColor(r > -60 ? .teal : (r > -70 ? .orange : .red))
                    }
                }
                Text("\(c.band) · \(c.rate)").font(.caption2).foregroundColor(.secondary)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 5)
    }
}

struct WiredCard: View {
    let rows: [WiredRow]
    let filter: String
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Ligados por cabo").font(.headline)
                Text("porta do switch via SNMP ou controlador").font(.caption).foregroundColor(.secondary)
            }
            .padding(14)
            Divider()
            ForEach(rows.filter { filter.isEmpty || ($0.name + $0.ip).lowercased().contains(filter.lowercased()) }) { w in
                HStack(spacing: 10) {
                    Text(w.port).font(.caption.bold()).foregroundColor(.teal)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 5).fill(Color.teal.opacity(0.13)))
                    VStack(alignment: .leading, spacing: 1) {
                        Text(w.name).font(.callout.weight(.semibold))
                        Text("\(w.ip) · \(w.vendor)").font(.caption).foregroundColor(.secondary)
                    }
                    Spacer()
                }
                .padding(.horizontal, 14).padding(.vertical, 5)
            }
            Spacer(minLength: 8)
        }
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(style: StrokeStyle(lineWidth: 1, dash: [5, 4])).foregroundColor(.secondary.opacity(0.4)))
    }
}

struct SSIDTable: View {
    let group: SSIDGroup
    let filter: String
    @State private var sortOrder = [KeyPathComparator(\WiFiClientRow.rssiSort, order: .reverse)]

    var body: some View {
        let rows = group.clients.filter { matches($0, filter) }.sorted(using: sortOrder)
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Circle().fill(ssidColor(group.ssid)).frame(width: 10, height: 10)
                Text(group.ssid).font(.title3.bold())
                Text(group.vlan).foregroundColor(.secondary)
                Spacer()
                Text("\(group.clients.count) clientes").foregroundColor(.secondary)
            }
            Table(rows, sortOrder: $sortOrder) {
                TableColumn("Dispositivo", value: \.name) { c in Text(c.name).fontWeight(.semibold) }
                TableColumn("IP", value: \.ip) { c in Text(c.ip).font(.system(.body, design: .monospaced)) }
                TableColumn("MAC · fabricante", value: \.vendor) { c in
                    VStack(alignment: .leading, spacing: 0) {
                        Text(c.mac).font(.system(.caption, design: .monospaced))
                        Text(c.vendor).font(.caption).foregroundColor(.secondary)
                    }
                }
                TableColumn("Access point", value: \.apName) { c in Text(c.apName) }
                TableColumn("Banda", value: \.band) { c in Text(c.band) }
                TableColumn("Sinal", value: \.rssiSort) { c in Text(c.rssi.map { "\($0) dBm" } ?? "—") }
                TableColumn("Ligado há", value: \.uptime) { c in Text(c.uptime) }
            }
            .frame(height: CGFloat(min(12, max(2, rows.count)) * 34 + 32))
        }
    }
}

struct UnassignedCard: View {
    @EnvironmentObject var model: AppModel
    let rows: [WiFiClientRow]
    let filter: String
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Image(systemName: "questionmark.circle").foregroundColor(.orange)
                    Text("Ligação por identificar").font(.headline)
                    Spacer()
                    Text("\(rows.count) dispositivos").font(.caption.bold()).foregroundColor(.orange)
                }
                Text("Estes dispositivos estão na rede, mas não é possível saber a que AP (ou porta) estão ligados: os APs não partilham essa informação sem o controlador ou a API do fabricante, e o switch não respondeu a SNMP. Use o botão de ligação para indicar onde cada um está.")
                    .font(.caption).foregroundColor(.secondary)
            }
            .padding(14)
            .background(Color.orange.opacity(0.06))
            Divider()
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 320), spacing: 0, alignment: .top)], alignment: .leading, spacing: 0) {
                ForEach(rows.filter { matches($0, filter) }) { c in
                    HStack(spacing: 0) {
                        ClientRowView(c: c)
                        Menu {
                            ForEach(model.attachableDevices.filter { $0.kind == .accessPoint }) { ap in
                                Button(T("Wi-Fi em %@", ap.displayName)) {
                                    model.setManualLink(c.ip, parent: ap.ip, wireless: true,
                                                        ssid: ap.wifiSSIDs?.first ?? model.currentSSID)
                                }
                            }
                            Divider()
                            ForEach(model.attachableDevices.filter { $0.kind != .accessPoint }) { sw in
                                Button(T("Cabo em %@", sw.displayName)) {
                                    model.setManualLink(c.ip, parent: sw.ip, wireless: false)
                                }
                            }
                        } label: { Image(systemName: "link.badge.plus") }
                        .menuStyle(.borderlessButton)
                        .frame(width: 30)
                        .help(T("Indicar onde está ligado"))
                        .padding(.trailing, 8)
                    }
                }
            }
            .padding(.vertical, 6)
        }
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.orange.opacity(0.35)))
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }
}
