import SwiftUI
import Charts
import AppKit
import UniformTypeIdentifiers

// MARK: - Consumo e auditoria de tráfego

enum DeviceSort: String, CaseIterable, Identifiable {
    case down, up, total
    var id: String { rawValue }
    var label: String {
        switch self {
        case .down: return T("Download")
        case .up: return T("Upload")
        case .total: return T("Total")
        }
    }
}

struct ConsumptionView: View {
    @EnvironmentObject var model: AppModel
    @Binding var selection: SidebarItem?
    @State private var devSort: DeviceSort = .total
    @State private var destOrder = [KeyPathComparator(\DestinationUsage.total, order: .reverse)]
    @State private var recordID: UUID?
    @State private var destSelection = Set<String>()

    var record: TrafficAuditRecord? {
        if model.trafficAuditRunning { return model.liveTraffic }
        if let id = recordID, let r = model.trafficAudits.first(where: { $0.id == id }) { return r }
        return model.trafficAudits.first
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Consumo e auditoria").font(.largeTitle.bold())
                        Text("Quem gasta mais rede e com que destinos fala").foregroundColor(.secondary)
                    }
                    Spacer()
                    if !model.trafficAudits.isEmpty && !model.trafficAuditRunning {
                        Picker("Auditoria", selection: Binding(get: { recordID ?? model.trafficAudits.first?.id }, set: { recordID = $0 })) {
                            ForEach(model.trafficAudits) { r in
                                Text(r.start.formatted(date: .abbreviated, time: .shortened)).tag(Optional(r.id))
                            }
                        }
                        .frame(width: 260)
                    }
                }

                auditBar

                if let r = record {
                    kpis(r)
                    devicesSection(r)
                    destinationsSection(r)
                } else {
                    EmptyStateView(title: "Ainda não há auditorias de tráfego",
                                   message: "Carregue em \"Iniciar auditoria\", use a rede normalmente e termine quando quiser ver o resultado.",
                                   action: nil)
                        .frame(height: 260)
                }
            }
            .padding(20)
        }
    }

    // MARK: barra da sessão

    private var auditBar: some View {
        HStack(spacing: 16) {
            Circle().fill(model.trafficAuditRunning ? Color.orange : Color.teal).frame(width: 12, height: 12)
            VStack(alignment: .leading, spacing: 3) {
                if model.trafficAuditRunning, let s = model.trafficAuditStart {
                    Text("Auditoria em curso").font(.headline)
                    Text("Iniciada às \(s.formatted(date: .omitted, time: .shortened)) · a decorrer há \(formatDuration(Date().timeIntervalSince(s)))")
                        .font(.callout).foregroundColor(.white.opacity(0.75))
                } else if let r = model.trafficAudits.first, let e = r.end {
                    Text("Última auditoria terminada").font(.headline)
                    Text("\(r.start.formatted(date: .abbreviated, time: .shortened)) – \(e.formatted(date: .omitted, time: .shortened)) · \(formatDuration(r.duration))")
                        .font(.callout).foregroundColor(.white.opacity(0.75))
                } else {
                    Text("Nenhuma auditoria em curso").font(.headline)
                }
            }
            Spacer()
            VStack(alignment: .leading, spacing: 3) {
                sourceLine("NetFlow", model.netflowActive, model.settings.netflowEnabled ? model.netflowStatus : T("desligado"))
                sourceLine(T("Controlador UniFi"), !model.unifiClients.isEmpty, model.unifiClients.isEmpty ? T("não ligado") : model.unifiStatus)
                sourceLine(T("Este Mac"), true, model.netflowActive ? T("coberto pelo NetFlow") : T("ligações deste Mac"))
            }
            .font(.caption)
            if model.trafficAuditRunning {
                Button { model.stopTrafficAudit() } label: { Text("Terminar auditoria").bold().padding(.horizontal, 6) }
                    .buttonStyle(.borderedProminent).tint(.orange).controlSize(.large)
            } else {
                Button { model.startTrafficAudit() } label: { Text("Iniciar auditoria").bold().padding(.horizontal, 6) }
                    .buttonStyle(.borderedProminent).tint(.teal).controlSize(.large)
            }
        }
        .padding(16)
        .foregroundColor(.white)
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(red: 0.05, green: 0.23, blue: 0.27)))
    }

    private func sourceLine(_ name: String, _ ok: Bool, _ detail: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: ok ? "checkmark.circle.fill" : "circle").foregroundColor(ok ? .green : .white.opacity(0.5))
            Text(name).bold()
            Text(detail).foregroundColor(.white.opacity(0.7)).lineLimit(1)
        }
    }

    // MARK: indicadores

    private func kpis(_ r: TrafficAuditRecord) -> some View {
        let secs = max(1, r.duration)
        return LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: 12)], spacing: 12) {
            StatCard(title: "Download total", value: formatBytes(r.totalDown), symbol: "arrow.down.circle", color: .teal,
                     subtitle: T("média %@", formatBits(Double(r.totalDown) * 8 / secs)))
            StatCard(title: "Upload total", value: formatBytes(r.totalUp), symbol: "arrow.up.circle", color: .orange,
                     subtitle: T("média %@", formatBits(Double(r.totalUp) * 8 / secs)))
            StatCard(title: "Equipamentos ativos", value: "\(r.devices.count)", symbol: "desktopcomputer", color: .purple,
                     subtitle: T("de %ld no inventário", model.devices.count))
            StatCard(title: "Destinos", value: "\(r.dests.count)", symbol: "globe", color: .blue,
                     subtitle: T("em %ld países · fontes: %@", r.countries, r.sources.joined(separator: ", ")))
        }
    }

    // MARK: equipamentos

    private func devicesSection(_ r: TrafficAuditRecord) -> some View {
        let sorted = r.devices.sorted { a, b in
            switch devSort {
            case .down: return a.down > b.down
            case .up: return a.up > b.up
            case .total: return a.total > b.total
            }
        }
        let top = Array(sorted.prefix(20))
        let maxV = Double(max(1, top.map { max($0.down, $0.up) }.max() ?? 1))
        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    HStack(spacing: 14) {
                        legendDot(.teal, T("Download"))
                        legendDot(.orange, T("Upload"))
                    }
                    Spacer()
                    Picker("Ordenar por", selection: $devSort) {
                        ForEach(DeviceSort.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 280)
                }
                if top.isEmpty {
                    Text("Ainda sem tráfego registado.").foregroundColor(.secondary)
                }
                ForEach(Array(top.enumerated()), id: \.element.id) { i, d in
                    HStack(spacing: 12) {
                        Text("\(i + 1)").font(.callout.bold()).foregroundColor(.secondary).frame(width: 22, alignment: .trailing)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(d.name).font(.callout.weight(.semibold)).lineLimit(1)
                            Text("\(d.ip) · \(d.via)").font(.caption).foregroundColor(.secondary).lineLimit(1)
                        }
                        .frame(width: 220, alignment: .leading)
                        GeometryReader { geo in
                            VStack(alignment: .leading, spacing: 3) {
                                bar(width: geo.size.width * 0.82 * CGFloat(Double(d.down) / maxV), color: .teal, text: formatBytes(d.down))
                                bar(width: geo.size.width * 0.82 * CGFloat(Double(d.up) / maxV), color: .orange, text: formatBytes(d.up))
                            }
                        }
                        .frame(height: 30)
                        Text(formatBytes(d.total)).font(.callout.bold()).frame(width: 90, alignment: .trailing)
                        Menu {
                            Button("Pôr em quarentena") { model.addToQuarantine(d.ip, reason: T("Consumo elevado na auditoria de tráfego")) }
                        } label: { Image(systemName: "ellipsis.circle") }
                        .menuStyle(.borderlessButton).frame(width: 30)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: { Label("Equipamentos que mais consomem", systemImage: "chart.bar.xaxis") }
    }

    private func bar(width: CGFloat, color: Color, text: String) -> some View {
        HStack(spacing: 6) {
            RoundedRectangle(cornerRadius: 4).fill(color).frame(width: max(2, width), height: 10)
            Text(text).font(.caption2.bold()).foregroundColor(color)
        }
    }

    private func legendDot(_ c: Color, _ t: String) -> some View {
        HStack(spacing: 5) { RoundedRectangle(cornerRadius: 2).fill(c).frame(width: 12, height: 8); Text(t).font(.caption) }
    }

    // MARK: destinos

    private func destinationsSection(_ r: TrafficAuditRecord) -> some View {
        let rows = r.dests.sorted(using: destOrder)
        return GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Clique no cabeçalho de uma coluna para ordenar por volume, localização, organização, ligações ou equipamentos.")
                        .font(.caption).foregroundColor(.secondary)
                    Spacer()
                    Button { model.refreshLiveEnrichment() } label: { Label("Resolver nomes e localizações", systemImage: "location.magnifyingglass") }
                    Button { exportCSV(r) } label: { Label("CSV", systemImage: "square.and.arrow.up") }
                }
                Table(rows, selection: $destSelection, sortOrder: $destOrder) {
                    TableColumn("Domínio · IP", value: \.domainSort) { d in
                        VStack(alignment: .leading, spacing: 0) {
                            HStack(spacing: 4) {
                                if d.malicious { Image(systemName: "exclamationmark.octagon.fill").foregroundColor(.red).help(T("Consta de uma lista de ameaças")) }
                                Text(d.domain ?? d.ip).fontWeight(.semibold)
                            }
                            if d.domain != nil { Text(d.ip).font(.system(.caption, design: .monospaced)).foregroundColor(.secondary) }
                        }
                    }
                    .width(min: 160, ideal: 230)
                    TableColumn("Organização", value: \.orgSort) { d in Text(d.org ?? "—").lineLimit(1) }
                    TableColumn("Localização", value: \.locationSort) { d in
                        HStack(spacing: 4) {
                            if let cc = d.cc, !cc.isEmpty {
                                Text(cc).font(.caption2.bold()).padding(.horizontal, 4).background(RoundedRectangle(cornerRadius: 3).fill(Color.secondary.opacity(0.15)))
                            }
                            Text(d.location).lineLimit(1)
                        }
                    }
                    TableColumn("Download", value: \.down) { d in Text(formatBytes(d.down)).foregroundColor(.teal) }.width(80)
                    TableColumn("Upload", value: \.up) { d in Text(formatBytes(d.up)).foregroundColor(.orange) }.width(80)
                    TableColumn("Total", value: \.total) { d in Text(formatBytes(d.total)).bold() }.width(80)
                    TableColumn("Ligações", value: \.conns) { d in Text("\(d.conns)") }.width(60)
                    TableColumn("Equipamentos", value: \.deviceCount) { d in Text(d.devices.joined(separator: ", ")).lineLimit(1).help(d.devices.joined(separator: "\n")) }
                }
                .contextMenu(forSelectionType: String.self) { ips in
                    if let ip = ips.first {
                        Button("Pôr IP em quarentena") { model.addToQuarantine(ip, reason: T("Destino assinalado na auditoria de tráfego")) }
                        Button("Copiar IP") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(ip, forType: .string) }
                    }
                }
                .frame(height: CGFloat(min(16, max(4, rows.count)) * 36 + 34))
            }
        } label: { Label("IPs e domínios contactados (\(r.dests.count))", systemImage: "network") }
    }

    private func exportCSV(_ r: TrafficAuditRecord) {
        var s = T("Domínio;IP;Organização;Cidade;País;Download (bytes);Upload (bytes);Ligações;Equipamentos;Lista de ameaças") + "\n"
        for d in r.dests {
            let row = [d.domain ?? "", d.ip, d.org ?? "", d.city ?? "", d.country ?? "", String(d.down), String(d.up), String(d.conns),
                       d.devices.joined(separator: ", "), d.malicious ? T("Sim") : T("Não")]
            s += row.map(Exporter.csvEscape).joined(separator: ";") + "\n"
        }
        Exporter.save(data: Data(s.utf8), name: "destinos.csv", types: [.commaSeparatedText])
    }
}
