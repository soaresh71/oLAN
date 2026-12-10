import SwiftUI
import AppKit
import Charts

// MARK: - Endereçamento IP

struct IPPlanView: View {
    @EnvironmentObject var model: AppModel
    @State private var hovered: String?

    var body: some View {
        if let subnet = model.currentSubnet {
            let hosts = subnet.hosts(limit: 1024)
            let byIP = Dictionary(model.devices.map { ($0.ip, $0) }, uniquingKeysWith: { a, _ in a })
            let used = hosts.filter { byIP[$0.string]?.isOnline == true }.count
            let known = hosts.filter { byIP[$0.string] != nil }.count
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 12) {
                        StatCard(title: "Sub-rede", value: subnet.cidr, symbol: "network", color: .blue, subtitle: T("máscara %@", subnet.maskString))
                        StatCard(title: "Endereços utilizáveis", value: "\(subnet.hostCount)", symbol: "number", color: .indigo,
                                 subtitle: "\(subnet.hosts(limit: 2).first?.string ?? "") – \(IPv4(subnet.broadcast.value &- 1).string)")
                        StatCard(title: "Em uso agora", value: "\(used)", symbol: "checkmark.circle", color: .green,
                                 subtitle: String(format: "%.1f%% de ocupação", Double(used) / Double(max(1, subnet.hostCount)) * 100))
                        StatCard(title: "Já vistos", value: "\(known)", symbol: "clock", color: .orange, subtitle: T("%ld offline", known - used))
                    }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 16) {
                                legend(.green, T("Online"))
                                legend(.orange.opacity(0.6), T("Visto (offline)"))
                                legend(.blue, "Gateway")
                                legend(.purple, T("Este Mac"))
                                legend(Color.secondary.opacity(0.15), T("Livre"))
                                Spacer()
                                if let h = hovered {
                                    let d = byIP[h]
                                    Text(verbatim: "\(h)  \(d?.displayName ?? T("livre"))  \(d?.vendor ?? "")").font(.system(.callout, design: .monospaced))
                                }
                            }
                            LazyVGrid(columns: Array(repeating: GridItem(.fixed(30), spacing: 3), count: 32), spacing: 3) {
                                ForEach(hosts, id: \.value) { ip in
                                    let s = ip.string
                                    let d = byIP[s]
                                    RoundedRectangle(cornerRadius: 4)
                                        .fill(color(for: d))
                                        .frame(width: 30, height: 30)
                                        .overlay(Text("\(ip.value & 255)").font(.system(size: 9)).foregroundColor(d == nil ? .secondary : .white))
                                        .overlay(RoundedRectangle(cornerRadius: 4).stroke(hovered == s ? Color.primary : Color.clear, lineWidth: 1.5))
                                        .onHover { inside in if inside { hovered = s } }
                                        .help(d.map { "\(s)\n\($0.displayName)\n\($0.vendor ?? "")\n\($0.kind.label)" } ?? "\(s) — livre")
                                }
                            }
                        }
                    } label: { Label("Mapa de ocupação de endereços", systemImage: "square.grid.4x3.fill") }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(model.interfaces) { i in
                                HStack {
                                    Text(i.name).font(.system(.callout, design: .monospaced).bold()).frame(width: 70, alignment: .leading)
                                    Text("\(i.ip.string)/\(i.prefix)").font(.system(.callout, design: .monospaced))
                                    Text(i.subnet.cidr).foregroundColor(.secondary)
                                    Spacer()
                                    Text(i.mac ?? "").font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
                                    if i.name == model.activeInterface { Text("rota por omissão").font(.caption2.bold()).foregroundColor(.blue) }
                                }
                            }
                        }
                    } label: { Label("Interfaces deste Mac", systemImage: "cable.connector") }

                    let vlanDevices = model.devices.filter { !($0.snmp?.vlans.isEmpty ?? true) }
                    if !vlanDevices.isEmpty {
                        GroupBox {
                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(vlanDevices) { d in
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(d.displayName).font(.headline)
                                        FlowTags(tags: d.snmp?.vlans.map { "\($0.vlanID) · \($0.name)" } ?? [])
                                    }
                                }
                            }
                        } label: { Label("VLANs descobertas por SNMP", systemImage: "square.stack.3d.up") }
                    }
                }
                .padding(20)
            }
        } else {
            EmptyStateView(title: "Sub-rede desconhecida", message: "Analise a rede primeiro.", action: { model.startScan() })
        }
    }

    private func color(for d: Device?) -> Color {
        guard let d else { return Color.secondary.opacity(0.15) }
        if d.isGateway { return .blue }
        if d.isSelf { return .purple }
        return d.isOnline ? .green : Color.orange.opacity(0.6)
    }

    private func legend(_ c: Color, _ t: String) -> some View {
        HStack(spacing: 4) { RoundedRectangle(cornerRadius: 3).fill(c).frame(width: 12, height: 12); Text(t).font(.caption) }
    }
}

// MARK: - Wi-Fi

struct WiFiView: View {
    @EnvironmentObject var wifi: WiFiService
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if !wifi.locationAuthorized {
                    HStack {
                        Image(systemName: "location.slash").foregroundColor(.orange)
                        Text("O macOS só revela nomes de redes (SSID) e BSSID com autorização de Localização.")
                        Spacer()
                        Button("Autorizar") { wifi.requestLocation() }
                    }
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.12)))
                }

                if let s = wifi.status, s.powerOn {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 190), spacing: 12)], spacing: 12) {
                        StatCard(title: "Rede", value: s.ssid ?? "(sem permissão)", symbol: "wifi", color: .blue, subtitle: s.bssid ?? "")
                        StatCard(title: "Sinal (RSSI)", value: "\(s.rssi) dBm", symbol: "cellularbars",
                                 color: s.rssi > -60 ? .green : (s.rssi > -70 ? .orange : .red), subtitle: quality(s.rssi))
                        StatCard(title: "Ruído / SNR", value: "\(s.noise) dBm", symbol: "waveform", color: .purple, subtitle: "SNR \(s.snr) dB")
                        StatCard(title: "Canal", value: "\(s.channel)", symbol: "dial.medium", color: .teal, subtitle: "\(s.band) · \(s.width)")
                        StatCard(title: "Débito", value: String(format: "%.0f Mb/s", s.txRate), symbol: "speedometer", color: .indigo, subtitle: s.interfaceName)
                        StatCard(title: "Segurança", value: s.security, symbol: "lock", color: s.security.contains("WPA3") ? .green : .orange, subtitle: T("país %@", s.country ?? "—"))
                    }

                    GroupBox {
                        Chart {
                            ForEach(wifi.history) { p in
                                LineMark(x: .value("Hora", p.date), y: .value("dBm", p.rssi), series: .value("Série", "RSSI"))
                                    .foregroundStyle(.green)
                                LineMark(x: .value("Hora", p.date), y: .value("dBm", p.noise), series: .value("Série", "Ruído"))
                                    .foregroundStyle(.gray)
                            }
                            RuleMark(y: .value("Limite", -70)).foregroundStyle(.orange.opacity(0.5)).lineStyle(StrokeStyle(dash: [4, 4]))
                        }
                        .chartYScale(domain: -100 ... -20)
                        .frame(height: 170)
                    } label: { Label("Sinal e ruído (últimos 10 min) — verde: RSSI, cinzento: ruído", systemImage: "chart.xyaxis.line") }
                } else {
                    Text("Wi-Fi desligado ou inexistente neste Mac.").foregroundColor(.secondary)
                }

                GroupBox {
                    VStack(alignment: .leading, spacing: 8) {
                        let own = model.wifiAPs.filter { $0.isOwnNetwork }
                        if model.wifiAPs.isEmpty {
                            Text(wifi.locationAuthorized ? LocalizedStringKey("Carregue em \"Procurar redes\".") : LocalizedStringKey("Autorize a Localização para o macOS revelar os BSSID dos access points."))
                                .foregroundColor(.secondary)
                        } else if own.isEmpty {
                            Text("Nenhum AP associado à sua rede (\(model.currentSSID ?? T("SSID desconhecido"))). Verifique a autorização de Localização.")
                                .foregroundColor(.secondary)
                        }
                        ForEach(own) { g in
                            HStack(alignment: .top, spacing: 10) {
                                Image(systemName: DeviceKind.accessPoint.symbol)
                                    .foregroundColor(g.matchedIP == nil ? .orange : .teal).font(.title3).frame(width: 26)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack {
                                        Text(g.matchedIP.flatMap { model.device($0)?.displayName } ?? g.label).bold()
                                        if g.hasCurrentConnection { Text("ligado").font(.caption2.bold()).foregroundColor(.white).padding(.horizontal, 5).background(Capsule().fill(Color.green)) }
                                    }
                                    Text(verbatim: "\(g.vendor ?? T("Fabricante desconhecido")) · \(g.ssids.joined(separator: ", ")) · \(T("canais %@", g.channels.joined(separator: ", ")))")
                                        .font(.caption).foregroundColor(.secondary)
                                    Text(g.bssids.joined(separator: "  ")).font(.system(.caption2, design: .monospaced)).foregroundColor(.secondary)
                                }
                                Spacer()
                                SignalBars(rssi: g.bestRSSI)
                                Text("\(g.bestRSSI) dBm").font(.caption).monospacedDigit()
                                if let ip = g.matchedIP {
                                    Text(ip).font(.system(.callout, design: .monospaced))
                                    if let d = model.device(ip), let l = AccessLinks.primary(for: d) {
                                        Button { NSWorkspace.shared.open(l.url) } label: { Image(systemName: "safari") }.buttonStyle(.borderless).help(l.label)
                                    }
                                } else {
                                    Text("sem IP visível").font(.caption.bold()).foregroundColor(.orange)
                                }
                            }
                            Divider()
                        }
                        if !model.unmatchedOwnAPs.isEmpty { APTroubleshootingTips() }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                } label: { Label("Access points da sua rede (\(model.wifiAPs.filter { $0.isOwnNetwork }.count))", systemImage: "antenna.radiowaves.left.and.right") }

                HStack {
                    Text("Redes nas proximidades").font(.title3.bold())
                    Spacer()
                    if let e = wifi.lastError { Text(e).font(.caption).foregroundColor(.red) }
                    Button {
                        wifi.scan()
                    } label: {
                        if wifi.scanning { HStack { ProgressView().controlSize(.small); Text("A procurar…") } }
                        else { Label("Procurar redes", systemImage: "antenna.radiowaves.left.and.right") }
                    }
                    .disabled(wifi.scanning)
                }

                if !wifi.networks.isEmpty {
                    HStack(alignment: .top, spacing: 14) {
                        channelChart(band: "2,4 GHz", channels: Array(1...13), recommended: wifi.recommended24)
                        channelChart(band: "5 GHz", channels: nil, recommended: wifi.recommended5)
                    }

                    GroupBox {
                        Table(wifi.networks) {
                            TableColumn("SSID") { n in
                                HStack {
                                    if n.isCurrent { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
                                    Text(n.ssid.isEmpty ? T("(oculta/sem permissão)") : n.ssid)
                                }
                            }
                            TableColumn("BSSID") { n in Text(n.bssid).font(.system(.caption, design: .monospaced)) }
                            TableColumn("Sinal") { n in
                                HStack {
                                    SignalBars(rssi: n.rssi)
                                    Text("\(n.rssi) dBm").monospacedDigit()
                                }
                            }
                            TableColumn("Canal") { n in Text("\(n.channel)") }.width(50)
                            TableColumn("Banda") { n in Text(n.band) }.width(70)
                            TableColumn("Largura") { n in Text(n.width) }.width(70)
                            TableColumn("Segurança") { n in
                                Text(n.security).foregroundColor(n.security == WiFiNames.security[0] || n.security == "WEP" ? .red : .primary)
                            }
                        }
                        .frame(height: 320)
                    } label: { Label("\(wifi.networks.count) redes", systemImage: "list.bullet") }
                } else {
                    Text("Carregue em \"Procurar redes\" para analisar canais, sinal e segurança das redes vizinhas.")
                        .foregroundColor(.secondary)
                }

                Text("Nota: a análise é feita a partir da placa Wi-Fi deste Mac. Não substitui um site survey com mapa de cobertura nem um analisador de espectro.")
                    .font(.caption).foregroundColor(.secondary)
            }
            .padding(20)
        }
        .onAppear {
            if wifi.networks.isEmpty { wifi.scan() }
        }
        .onChange(of: wifi.networks) { nets in
            model.setWiFiContext(networks: nets, status: wifi.status)
        }
    }

    private func quality(_ rssi: Int) -> String {
        if rssi >= -50 { return T("excelente") }
        if rssi >= -60 { return T("bom") }
        if rssi >= -70 { return T("razoável") }
        return T("fraco")
    }

    @ViewBuilder
    private func channelChart(band: String, channels: [Int]?, recommended: Int?) -> some View {
        let nets = wifi.networks.filter { $0.band == band }
        GroupBox {
            if nets.isEmpty {
                Text("Sem redes nesta banda").foregroundColor(.secondary).frame(maxWidth: .infinity, minHeight: 160)
            } else {
                Chart(nets) { n in
                    PointMark(x: .value("Canal", n.channel), y: .value("dBm", n.rssi))
                        .foregroundStyle(n.isCurrent ? Color.green : Color.blue)
                        .symbolSize(n.isCurrent ? 140 : 60)
                    if band == "2,4 GHz" {
                        RuleMark(xStart: .value("de", n.channel - 2), xEnd: .value("a", n.channel + 2), y: .value("dBm", n.rssi))
                            .foregroundStyle((n.isCurrent ? Color.green : Color.blue).opacity(0.35))
                            .lineStyle(StrokeStyle(lineWidth: 3))
                    }
                }
                .chartYScale(domain: -100 ... -20)
                .frame(height: 170)
            }
            if let r = recommended {
                Text("Canal menos ocupado sugerido: \(r)").font(.caption.bold()).foregroundColor(.green)
            }
        } label: { Label("Ocupação de canais \(band)", systemImage: "chart.dots.scatter") }
        .frame(maxWidth: .infinity)
    }
}

struct SignalBars: View {
    let rssi: Int
    var level: Int { rssi > -55 ? 4 : rssi > -65 ? 3 : rssi > -75 ? 2 : 1 }
    var body: some View {
        HStack(alignment: .bottom, spacing: 1.5) {
            ForEach(1...4, id: \.self) { i in
                RoundedRectangle(cornerRadius: 1)
                    .fill(i <= level ? (level >= 3 ? Color.green : level == 2 ? Color.orange : Color.red) : Color.secondary.opacity(0.25))
                    .frame(width: 3, height: CGFloat(3 + i * 3))
            }
        }
    }
}

// MARK: - Monitorização

struct MonitorView: View {
    @EnvironmentObject var model: AppModel
    @State private var newTarget = ""

    var body: some View {
        let states = model.monitorTargets().compactMap { model.monitorStates[$0.0] } + [model.monitorStates["dns"]].compactMap { $0 }
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Toggle("Monitorização ativa", isOn: Binding(get: { model.settings.monitorEnabled }, set: { model.settings.monitorEnabled = $0 }))
                    Stepper("Intervalo: \(model.settings.monitorIntervalSec) s", value: Binding(get: { model.settings.monitorIntervalSec }, set: { model.settings.monitorIntervalSec = $0 }), in: 5...600, step: 5)
                        .frame(width: 200)
                    Spacer()
                    TextField("Adicionar IP ou nome (ex.: 8.8.8.8)", text: $newTarget).frame(width: 240)
                        .onSubmit(addTarget)
                    Button("Adicionar", action: addTarget)
                }
                Text("Para vigiar um equipamento da rede, ative \"Monitorizar latência\" na ficha do equipamento. Alertas: 3 falhas seguidas.")
                    .font(.caption).foregroundColor(.secondary)

                if states.isEmpty {
                    Text("A recolher as primeiras amostras…").foregroundColor(.secondary)
                }

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 420), spacing: 14)], spacing: 14) {
                    ForEach(states) { st in
                        GroupBox {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack(spacing: 18) {
                                    metric(T("Atual"), formatMs(st.last))
                                    metric(T("Valor médio"), formatMs(st.average))
                                    metric(T("Perda"), String(format: "%.1f%%", st.loss * 100))
                                    metric(T("Amostras"), "\(st.samples.count)")
                                    Spacer()
                                    if model.settings.extraTargets.contains(st.id) {
                                        Button { model.settings.extraTargets.removeAll { $0 == st.id } } label: { Image(systemName: "trash") }
                                            .buttonStyle(.borderless)
                                    }
                                }
                                Chart {
                                    ForEach(st.samples.suffix(240)) { s in
                                        if let ms = s.ms {
                                            LineMark(x: .value("Hora", s.date), y: .value("ms", ms))
                                                .interpolationMethod(.monotone)
                                            AreaMark(x: .value("Hora", s.date), y: .value("ms", ms))
                                                .foregroundStyle(.linearGradient(colors: [.accentColor.opacity(0.25), .clear], startPoint: .top, endPoint: .bottom))
                                                .interpolationMethod(.monotone)
                                        } else {
                                            RuleMark(x: .value("Hora", s.date)).foregroundStyle(.red.opacity(0.5))
                                        }
                                    }
                                }
                                .frame(height: 120)
                            }
                        } label: {
                            HStack {
                                Circle().fill(st.up == false ? Color.red : (st.up == true ? Color.green : Color.gray)).frame(width: 10, height: 10)
                                Text(st.label).bold()
                                if st.id != "dns" { Text(st.id).font(.caption).foregroundColor(.secondary) }
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
    }

    private func addTarget() {
        let t = newTarget.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty, !model.settings.extraTargets.contains(t) else { return }
        model.settings.extraTargets.append(t)
        newTarget = ""
        Task { await model.monitorTick() }
    }

    private func metric(_ k: String, _ v: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(k).font(.caption2).foregroundColor(.secondary)
            Text(v).font(.callout.bold()).monospacedDigit()
        }
    }
}

// MARK: - Tráfego

struct TrafficView: View {
    @EnvironmentObject var traffic: TrafficService
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Picker("Interface", selection: Binding(get: { traffic.interfaceName }, set: { traffic.setInterface($0) })) {
                        ForEach(model.interfaces.map { $0.name }.uniqued(), id: \.self) { Text($0).tag($0) }
                        if !model.interfaces.map({ $0.name }).contains(traffic.interfaceName) {
                            Text(traffic.interfaceName).tag(traffic.interfaceName)
                        }
                    }
                    .frame(width: 200)
                    Spacer()
                    if let r = traffic.rates.last {
                        Label(formatBits(r.inBps), systemImage: "arrow.down").foregroundColor(.blue)
                        Label(formatBits(r.outBps), systemImage: "arrow.up").foregroundColor(.orange)
                    }
                }

                GroupBox {
                    Chart {
                        ForEach(traffic.rates) { r in
                            LineMark(x: .value("Hora", r.date), y: .value("bit/s", r.inBps), series: .value("Sentido", "Entrada"))
                                .foregroundStyle(.blue)
                            LineMark(x: .value("Hora", r.date), y: .value("bit/s", r.outBps), series: .value("Sentido", "Saída"))
                                .foregroundStyle(.orange)
                        }
                    }
                    .chartYAxis {
                        AxisMarks { v in
                            AxisGridLine()
                            AxisValueLabel { if let d = v.as(Double.self) { Text(formatBits(d)) } }
                        }
                    }
                    .frame(height: 200)
                } label: { Label("Débito da interface (azul: entrada, laranja: saída)", systemImage: "chart.xyaxis.line") }

                HStack(alignment: .top, spacing: 14) {
                    GroupBox {
                        VStack(alignment: .leading) {
                            HStack {
                                Spacer()
                                Button { traffic.refreshProcesses() } label: {
                                    if traffic.busy { ProgressView().controlSize(.small) } else { Label("Atualizar", systemImage: "arrow.clockwise") }
                                }
                            }
                            if traffic.processes.isEmpty {
                                Text("Carregue em Atualizar para medir o consumo por aplicação.").foregroundColor(.secondary).font(.callout)
                            } else {
                                let top = Array(traffic.processes.prefix(12))
                                Chart(top) { p in
                                    BarMark(x: .value("bit/s", p.inBps), y: .value("Processo", p.name))
                                        .foregroundStyle(.blue)
                                    BarMark(x: .value("bit/s", p.outBps), y: .value("Processo", p.name))
                                        .foregroundStyle(.orange)
                                }
                                .chartXAxis {
                                    AxisMarks { v in
                                        AxisGridLine()
                                        AxisValueLabel { if let d = v.as(Double.self) { Text(formatBits(d)) } }
                                    }
                                }
                                .frame(height: CGFloat(max(160, top.count * 24)))
                            }
                        }
                    } label: { Label("Principais consumidores neste Mac", systemImage: "chart.bar.xaxis") }
                    .frame(maxWidth: .infinity)

                    GroupBox {
                        VStack(alignment: .leading) {
                            HStack {
                                Text("\(traffic.connections.count) ligações").font(.caption).foregroundColor(.secondary)
                                Spacer()
                                Button { traffic.refreshConnections() } label: { Label("Atualizar", systemImage: "arrow.clockwise") }
                            }
                            Table(traffic.connections) {
                                TableColumn("Processo") { c in Text(c.process) }
                                TableColumn("Destino") { c in Text(c.remoteHost).font(.system(.caption, design: .monospaced)) }
                                TableColumn("Porta") { c in Text("\(c.remotePort) \(Int(c.remotePort).map { PortCatalog.name($0) } ?? "")").font(.caption) }
                            }
                            .frame(height: 300)
                        }
                    } label: { Label("Ligações TCP ativas", systemImage: "link") }
                    .frame(maxWidth: .infinity)
                }

                Text("A análise de tráfego mede o que passa por este Mac. Para ver o tráfego de toda a rede é necessário NetFlow/sFlow no router ou uma porta espelho no switch.")
                    .font(.caption).foregroundColor(.secondary)
            }
            .padding(20)
        }
        .onAppear {
            traffic.start()
            if traffic.connections.isEmpty { traffic.refreshConnections() }
        }
    }
}

extension Array where Element: Hashable {
    func uniqued() -> [Element] {
        var seen = Set<Element>()
        return filter { seen.insert($0).inserted }
    }
}

// MARK: - Alterações

struct EventsView: View {
    @EnvironmentObject var model: AppModel
    @State private var typeFilter: EventType? = nil

    var rows: [ChangeEvent] { model.events.filter { typeFilter == nil || $0.type == typeFilter } }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("Tipo", selection: $typeFilter) {
                    Text("Todos").tag(EventType?.none)
                    ForEach(EventType.allCases, id: \.self) { t in Text(t.label).tag(EventType?.some(t)) }
                }
                .frame(width: 240)
                Spacer()
                Text("\(model.snapshots.count) análises registadas").font(.caption).foregroundColor(.secondary)
                Button("Limpar histórico") { model.events.removeAll(); model.save() }
            }
            .padding(8)
            Table(rows) {
                TableColumn("") { e in Image(systemName: e.type.symbol).foregroundColor(e.type.color) }.width(22)
                TableColumn("Data") { e in Text(e.date.formatted(date: .abbreviated, time: .standard)) }.width(min: 130, ideal: 160)
                TableColumn("Tipo") { e in Text(e.type.label) }.width(min: 100, ideal: 130)
                TableColumn("Equipamento") { e in Text(e.ip).font(.system(.body, design: .monospaced)) }.width(min: 90, ideal: 120)
                TableColumn("Descrição") { e in Text(e.message) }
            }
        }
    }
}

// MARK: - Definições

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var communities = ""
    @State private var language = AppLanguage.current
    @State private var languageChanged = false
    @State private var unifiPassword = ""
    @State private var testingUniFi = false

    var body: some View {
        Form {
            Section("Idioma") {
                Picker("Idioma da aplicação", selection: $language) {
                    ForEach(AppLanguage.allCases) { Text($0.label).tag($0) }
                }
                .onChange(of: language) { v in
                    AppLanguage.current = v
                    languageChanged = true
                }
                if languageChanged {
                    HStack {
                        Text("O novo idioma aplica-se depois de reiniciar o oLAN.").foregroundColor(.orange)
                        Spacer()
                        Button("Reiniciar agora") { relaunch() }
                    }
                }
            }
            Section("Controlador dos access points (UniFi)") {
                Toggle("Ligar ao controlador UniFi", isOn: $model.settings.unifiEnabled)
                TextField("Endereço (ex.: https://192.168.1.1 ou https://unifi.local:8443)", text: $model.settings.unifiURL)
                TextField("Utilizador (conta local, só leitura chega para ver clientes)", text: $model.settings.unifiUser)
                SecureField("Palavra-passe (guardada no Porta-chaves)", text: $unifiPassword)
                TextField("Site", text: $model.settings.unifiSite)
                HStack {
                    Button("Guardar e testar ligação") {
                        if !unifiPassword.isEmpty { model.saveUniFiPassword(unifiPassword); unifiPassword = "" }
                        testingUniFi = true
                        Task { await model.syncUniFi(); testingUniFi = false }
                    }
                    .disabled(model.settings.unifiURL.isEmpty || model.settings.unifiUser.isEmpty)
                    if testingUniFi { ProgressView().controlSize(.small) }
                    Text(model.unifiStatus).font(.caption).foregroundColor(.secondary)
                }
                Text("Com o controlador, o oLAN vê os clientes de cada AP (rede, sinal, banda), o consumo por equipamento e pode bloquear equipamentos em quarentena. Para bloquear, a conta precisa de permissão de administração.")
                    .font(.caption).foregroundColor(.secondary)
            }
            Section("NetFlow (tráfego de toda a rede)") {
                Toggle("Receber NetFlow v5 do router", isOn: $model.settings.netflowEnabled)
                Stepper("Porta UDP: \(model.settings.netflowPort)", value: $model.settings.netflowPort, in: 1024...65535)
                Text(model.netflowStatus).font(.caption).foregroundColor(.secondary)
                Text("Configure o router (ex.: MikroTik Traffic Flow, pfSense/OPNsense softflowd, OpenWrt) para enviar NetFlow v5 para o IP deste Mac. Sem NetFlow, a auditoria de tráfego mede este Mac e, com controlador, o total por equipamento.")
                    .font(.caption).foregroundColor(.secondary)
            }
            Section("Localização e ameaças") {
                Toggle("Localizar destinos na Internet (ip-api.com)", isOn: $model.settings.geoOnline)
                Text("Envia os IPs públicos contactados para ip-api.com para obter país, cidade e organização. Os resultados ficam guardados neste Mac.")
                    .font(.caption).foregroundColor(.secondary)
                TextField("Localização de origem para o mapa (latitude, longitude; vazio = automática)", text: $model.settings.originOverride)
                Toggle("Usar listas públicas de IPs maliciosos (abuse.ch, Emerging Threats)", isOn: $model.settings.threatLists)
                HStack {
                    Text(T("%ld entradas", ThreatIntel.shared.count)).font(.caption).foregroundColor(.secondary)
                    Spacer()
                    Button("Atualizar listas") { Task { await ThreatIntel.shared.refreshIfNeeded(force: true) } }
                }
            }
            Section("Descoberta") {
                TextField("Sub-rede a analisar (vazio = automático)", text: Binding(get: { model.settings.subnetOverride }, set: { model.settings.subnetOverride = $0 }),
                          prompt: Text(model.currentSubnet?.cidr ?? T("ex.: 192.168.1.0/24")))
                Picker("Perfil de portas", selection: Binding(get: { model.settings.portProfile }, set: { model.settings.portProfile = $0 })) {
                    ForEach(PortProfile.allCases) { Text($0.label).tag($0) }
                }
                TextField("Sub-redes adicionais (ex.: 192.168.1.0/24, 10.0.10.0/24)", text: Binding(
                    get: { model.settings.extraSubnets.joined(separator: ", ") },
                    set: { model.settings.extraSubnets = $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }))
                Text("Use para VLANs de gestão de switches/APs ou outras redes encaminhadas pelo router.").font(.caption).foregroundColor(.secondary)
                Toggle("Usar ping (ICMP) para equipamentos que não respondem por TCP", isOn: Binding(get: { model.settings.useICMP }, set: { model.settings.useICMP = $0 }))
                Picker("Análise automática", selection: Binding(get: { model.settings.autoScanMinutes }, set: { model.settings.autoScanMinutes = $0 })) {
                    Text("Desligada").tag(0)
                    Text("A cada 15 min").tag(15)
                    Text("A cada 30 min").tag(30)
                    Text("A cada hora").tag(60)
                    Text("A cada 6 horas").tag(360)
                    Text("Diária").tag(1440)
                }
            }
            Section("SNMP (switches, routers, APs, NAS, impressoras)") {
                Toggle("Consultar SNMP v1/v2c", isOn: Binding(get: { model.settings.snmpEnabled }, set: { model.settings.snmpEnabled = $0 }))
                TextField("Comunidades (separadas por vírgulas)", text: $communities)
                    .onSubmit(saveCommunities)
                Button("Guardar comunidades", action: saveCommunities)
                Text("Recolhe sysName/sysDescr, interfaces e estado, VLANs, PVID por porta, tabela MAC→porta (ligações físicas), vizinhos LLDP/CDP e spanning tree. SNMPv3 ainda não suportado.")
                    .font(.caption).foregroundColor(.secondary)
            }
            Section("Alertas") {
                Toggle("Notificar novos equipamentos", isOn: Binding(get: { model.settings.notifyNewDevices }, set: { model.settings.notifyNewDevices = $0 }))
                Toggle("Notificar quando um alvo monitorizado falha / recupera", isOn: Binding(get: { model.settings.notifyDown }, set: { model.settings.notifyDown = $0 }))
            }
            Section("Fabricantes (OUI)") {
                HStack {
                    Text(model.ouiStatus).foregroundColor(.secondary)
                    Spacer()
                    Button("Atualizar a partir do IEEE") { Task { await model.downloadOUI() } }
                }
            }
            Section("Dados") {
                HStack {
                    Button("Exportar CSV…") { model.exportCSV() }
                    Button("Exportar JSON…") { model.exportJSON() }
                    Button("Mostrar pasta de dados") { NSWorkspace.shared.open(Persistence.supportDir) }
                }
                Button("Apagar inventário", role: .destructive) {
                    model.devices.removeAll()
                    model.events.removeAll()
                    model.snapshots.removeAll()
                    model.save()
                    model.refreshAudit()
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { communities = model.settings.snmpCommunities.joined(separator: ", ") }
    }

    private func relaunch() {
        let url = Bundle.main.bundleURL
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        p.arguments = ["-n", url.path]
        try? p.run()
        NSApp.terminate(nil)
    }

    private func saveCommunities() {
        model.settings.snmpCommunities = communities.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}
