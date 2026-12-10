import SwiftUI
import Charts
import AppKit

@main
struct OLANApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var model = AppModel()
    @StateObject private var wifi = WiFiService()
    @StateObject private var traffic = TrafficService()

    var body: some Scene {
        WindowGroup("oLAN") {
            ContentView()
                .environmentObject(model)
                .environmentObject(wifi)
                .environmentObject(traffic)
                .frame(minWidth: 1150, minHeight: 720)
        }
        .commands {
            CommandMenu("Rede") {
                Button("Analisar rede") { model.startScan() }
                    .keyboardShortcut("r", modifiers: [.command])
                Divider()
                Button("Exportar inventário CSV…") { model.exportCSV() }
                Button("Exportar dados JSON…") { model.exportJSON() }
                Button("Exportar relatório HTML…") { model.exportReport(wifi: wifi.networks, wifiStatus: wifi.status) }
                Button("Exportar mapa PNG…") { model.exportMapPNG() }
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

// MARK: - Navegação

enum SidebarItem: String, CaseIterable, Identifiable, Hashable {
    case painel, dispositivos, mapa, redesWifi, enderecamento, wifi, monitorizacao, consumo, seguranca, quarentena, alteracoes, definicoes
    var id: String { rawValue }
    var title: String {
        switch self {
        case .painel: return T("Painel")
        case .dispositivos: return T("Dispositivos")
        case .mapa: return T("Mapa da rede")
        case .redesWifi: return T("Redes Wi-Fi")
        case .enderecamento: return T("Endereçamento IP")
        case .wifi: return T("Sinal Wi-Fi")
        case .monitorizacao: return T("Monitorização")
        case .consumo: return T("Consumo e auditoria")
        case .seguranca: return T("Auditoria de segurança")
        case .quarentena: return T("Quarentena")
        case .alteracoes: return T("Alterações")
        case .definicoes: return T("Definições")
        }
    }
    var symbol: String {
        switch self {
        case .painel: return "square.grid.2x2"
        case .dispositivos: return "list.bullet.rectangle"
        case .mapa: return "point.3.connected.trianglepath.dotted"
        case .redesWifi: return "wifi.router"
        case .enderecamento: return "square.grid.4x3.fill"
        case .wifi: return "wifi"
        case .monitorizacao: return "waveform.path.ecg"
        case .consumo: return "arrow.up.arrow.down"
        case .seguranca: return "lock.shield"
        case .quarentena: return "exclamationmark.shield"
        case .alteracoes: return "clock.arrow.circlepath"
        case .definicoes: return "gearshape"
        }
    }
}

struct ContentView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wifi: WiFiService
    @State private var selection: SidebarItem? = .painel

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                Section("Rede") {
                    ForEach([SidebarItem.painel, .dispositivos, .mapa, .redesWifi, .enderecamento]) { item in
                        sidebarRow(item)
                    }
                }
                Section("Tráfego") {
                    ForEach([SidebarItem.consumo, .monitorizacao, .wifi]) { item in
                        sidebarRow(item)
                    }
                }
                Section("Segurança") {
                    ForEach([SidebarItem.seguranca, .quarentena]) { item in
                        sidebarRow(item)
                    }
                }
                Section("Histórico") {
                    ForEach([SidebarItem.alteracoes, .definicoes]) { item in
                        sidebarRow(item)
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 215)
            .onAppear { onAppearAll() }
            .onChange(of: wifi.networks) { nets in model.setWiFiContext(networks: nets, status: wifi.status) }
            .onChange(of: model.lastScan) { _ in wifi.scan() }
        } detail: {
            Group {
                switch selection ?? .painel {
                case .painel: DashboardView(selection: $selection)
                case .dispositivos: DevicesView()
                case .mapa: MapView()
                case .enderecamento: IPPlanView()
                case .redesWifi: WiFiNetworksView()
                case .wifi: WiFiView()
                case .monitorizacao: MonitorView()
                case .consumo: ConsumptionView(selection: $selection)
                case .seguranca: SecurityAuditView()
                case .quarentena: QuarantineView()
                case .alteracoes: EventsView()
                case .definicoes: SettingsView()
                }
            }
            .navigationTitle((selection ?? .painel).title)
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    if model.scanning {
                        ProgressView(value: model.progress).frame(width: 140)
                        Text(model.phase).font(.caption).foregroundColor(.secondary).lineLimit(1).frame(maxWidth: 320, alignment: .leading)
                    } else if let d = model.lastScan {
                        Text("Última análise: \(d.formatted(date: .abbreviated, time: .shortened))").font(.caption).foregroundColor(.secondary)
                    }
                    Button { model.startScan() } label: {
                        Label("Analisar rede", systemImage: "dot.radiowaves.left.and.right")
                    }
                    .disabled(model.scanning)
                    .help("Analisar a rede (⌘R)")
                }
            }
        }
    }

    private func onAppearAll() {
        if wifi.networks.isEmpty { wifi.scan() }
    }

    @ViewBuilder
    private func sidebarRow(_ item: SidebarItem) -> some View {
        HStack {
            Label(item.title, systemImage: item.symbol)
            Spacer()
            if item == .dispositivos && !model.devices.isEmpty {
                Text("\(model.onlineCount)").font(.caption).foregroundColor(.secondary)
            }
            if item == .consumo && model.trafficAuditRunning {
                Circle().fill(Color.orange).frame(width: 8, height: 8).help(T("Auditoria em curso"))
            }
            if item == .quarentena && !model.quarantine.isEmpty {
                Text("\(model.quarantine.count)").font(.caption).foregroundColor(.secondary)
            }
            if item == .seguranca {
                let n = model.findings.filter { $0.severity <= .media }.count
                if n > 0 {
                    Text("\(n)").font(.caption2.bold()).foregroundColor(.white)
                        .padding(.horizontal, 5).background(Capsule().fill(Color.orange))
                }
            }
        }
        .tag(item)
    }
}

// MARK: - Componentes

struct EmptyStateView: View {
    var title: LocalizedStringKey
    var message: LocalizedStringKey
    var action: (() -> Void)?

    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: "dot.radiowaves.left.and.right").font(.system(size: 44)).foregroundColor(.secondary)
            Text(title).font(.title2.bold())
            Text(message).foregroundColor(.secondary)
            if let action {
                Button("Analisar a rede agora", action: action).buttonStyle(.borderedProminent).controlSize(.large)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct StatCard: View {
    var title: LocalizedStringKey
    var value: String
    var symbol: String
    var color: Color
    var subtitle: String = ""

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .font(.system(size: 22))
                .foregroundColor(color)
                .frame(width: 44, height: 44)
                .background(RoundedRectangle(cornerRadius: 10).fill(color.opacity(0.13)))
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.caption).foregroundColor(.secondary)
                Text(value).font(.title2.bold()).monospacedDigit()
                if !subtitle.isEmpty {
                    Text(subtitle).font(.caption2).foregroundColor(.secondary).lineLimit(1)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.secondary.opacity(0.15)))
    }
}

struct KeyValueRow: View {
    var key: LocalizedStringKey
    var value: String
    var mono = false
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(key).foregroundColor(.secondary).frame(width: 120, alignment: .leading)
            Text(value.isEmpty ? "—" : value)
                .font(mono ? .system(.body, design: .monospaced) : .body)
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .font(.callout)
    }
}

// MARK: - Painel

struct DashboardView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wifi: WiFiService
    @Binding var selection: SidebarItem?

    var body: some View {
        if model.devices.isEmpty && !model.scanning {
            EmptyStateView(title: "Bem-vindo ao oLAN",
                           message: "Descubra todos os equipamentos, portas, serviços e ligações da sua rede.",
                           action: { model.startScan() })
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(alignment: .firstTextBaseline) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Rede \(model.currentSubnet?.cidr ?? "—")").font(.title.bold())
                            Text("Interface \(model.activeInterface ?? "—") · Gateway \(model.gatewayIP ?? "—") · DNS \(model.dnsServers.prefix(2).joined(separator: ", ")) · IP público \(model.publicIP ?? "—")")
                                .foregroundColor(.secondary).font(.callout).textSelection(.enabled)
                        }
                        Spacer()
                    }

                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 210), spacing: 12)], spacing: 12) {
                        StatCard(title: "Equipamentos online", value: "\(model.onlineCount)", symbol: "checkmark.circle", color: .green,
                                 subtitle: T("%ld no inventário", model.devices.count))
                        let newCount = model.devices.filter { $0.firstSeen > Date().addingTimeInterval(-86400) && $0.isOnline }.count
                        StatCard(title: "Novos (24 h)", value: "\(newCount)", symbol: "sparkles", color: .blue,
                                 subtitle: T("%ld por confirmar", model.devices.filter { !$0.known }.count))
                        StatCard(title: "Segurança", value: "\(model.securityScore)/100", symbol: "lock.shield",
                                 color: model.securityScore > 80 ? .green : (model.securityScore > 55 ? .orange : .red),
                                 subtitle: T("%ld alta · %ld média", model.findings.filter { $0.severity == .alta }.count, model.findings.filter { $0.severity == .media }.count))
                        let gwState = model.gatewayIP.flatMap { model.monitorStates[$0] }
                        StatCard(title: "Latência ao gateway", value: formatMs(gwState?.last), symbol: "bolt.horizontal",
                                 color: .purple, subtitle: T("média %@", formatMs(gwState?.average)))
                        let inet = model.monitorStates["1.1.1.1"]
                        StatCard(title: "Internet", value: inet?.up == false ? T("Em baixo") : formatMs(inet?.last), symbol: "globe",
                                 color: inet?.up == false ? .red : .teal, subtitle: T("perda %.0f%%", (inet?.loss ?? 0) * 100))
                        if let s = wifi.status, s.powerOn, s.rssi != 0 {
                            StatCard(title: "Wi-Fi \(s.ssid ?? "")", value: "\(s.rssi) dBm", symbol: "wifi",
                                     color: s.rssi > -60 ? .green : (s.rssi > -70 ? .orange : .red),
                                     subtitle: T("canal %ld · %@ · SNR %ld dB", s.channel, s.band, s.snr))
                        }
                    }

                    HStack(alignment: .top, spacing: 14) {
                        GroupBox {
                            if model.kindCounts.isEmpty {
                                Text("Sem dados").foregroundColor(.secondary).frame(maxWidth: .infinity, minHeight: 200)
                            } else {
                                Chart(model.kindCounts) { item in
                                    BarMark(x: .value("Quantidade", item.count), y: .value("Tipo", item.kind.label))
                                        .foregroundStyle(item.kind.color)
                                        .annotation(position: .trailing) { Text("\(item.count)").font(.caption) }
                                }
                                .chartLegend(.hidden)
                                .frame(height: max(180, CGFloat(model.kindCounts.count) * 28))
                            }
                        } label: { Label("Equipamentos por tipo", systemImage: "chart.bar") }
                        .frame(maxWidth: .infinity)

                        GroupBox {
                            VStack(alignment: .leading, spacing: 8) {
                                if model.events.isEmpty {
                                    Text("Sem alterações registadas").foregroundColor(.secondary)
                                }
                                ForEach(model.events.prefix(9)) { e in
                                    HStack(alignment: .top) {
                                        Image(systemName: e.type.symbol).foregroundColor(e.type.color)
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text(e.message).font(.callout).lineLimit(2)
                                            Text(e.date, style: .relative).font(.caption2).foregroundColor(.secondary)
                                        }
                                    }
                                }
                                Button("Ver todas") { selection = .alteracoes }.buttonStyle(.link)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        } label: { Label("Alterações recentes", systemImage: "clock.arrow.circlepath") }
                        .frame(maxWidth: .infinity)
                    }

                    GroupBox {
                        let infra = model.devices.filter { $0.kind.isInfrastructure && $0.isOnline }
                        if !model.unmatchedOwnAPs.isEmpty {
                            Text("\(model.unmatchedOwnAPs.count) access point(s) da sua rede detetado(s) pelo Wi-Fi sem IP visível — ver separador Wi-Fi ou o mapa.")
                                .font(.callout).foregroundColor(.orange)
                        }
                        if infra.isEmpty {
                            Text("Nenhum router/switch/AP identificado.").foregroundColor(.secondary)
                        } else {
                            LazyVGrid(columns: [GridItem(.adaptive(minimum: 250))], alignment: .leading, spacing: 10) {
                                ForEach(infra) { d in
                                    HStack {
                                        Image(systemName: d.kind.symbol).foregroundColor(d.kind.color).font(.title3)
                                        VStack(alignment: .leading) {
                                            Text(d.displayName).font(.callout.bold())
                                            Text("\(d.ip) · \(d.vendor ?? d.kind.label)").font(.caption).foregroundColor(.secondary)
                                            if let s = d.snmp {
                                                Text("SNMP \(s.version) · \(s.interfaces.count) interfaces · \(s.vlans.count) VLANs · \(s.neighbors.count) vizinhos")
                                                    .font(.caption2).foregroundColor(.secondary)
                                            }
                                        }
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } label: { Label("Infraestrutura", systemImage: "network") }

                    if model.snapshots.count > 1 {
                        GroupBox {
                            Chart(model.snapshots.suffix(60)) { s in
                                LineMark(x: .value("Data", s.date), y: .value("Online", s.online))
                                PointMark(x: .value("Data", s.date), y: .value("Online", s.online))
                            }
                            .frame(height: 150)
                        } label: { Label("Equipamentos online por análise", systemImage: "chart.xyaxis.line") }
                    }
                }
                .padding(20)
            }
        }
    }
}
