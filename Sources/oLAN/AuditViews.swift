import SwiftUI
import Charts
import AppKit

// MARK: - Auditoria de segurança

struct SecurityAuditView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wifi: WiFiService
    @State private var sevFilter: Severity? = nil
    @State private var confirmAccept: Finding?

    var current: SecurityAuditRecord? { model.securityAudits.first }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Auditoria de segurança").font(.largeTitle.bold())
                        if let c = current {
                            Text("Última auditoria: \(c.date.formatted(date: .abbreviated, time: .shortened)) · \(formatDuration(c.duration)) · só na sua própria rede")
                                .foregroundColor(.secondary)
                        } else {
                            Text("Deteta e recomenda; não explora falhas. Use-a apenas em redes onde tem autorização.").foregroundColor(.secondary)
                        }
                    }
                    Spacer()
                    Button { model.exportReport(wifi: wifi.networks, wifiStatus: wifi.status) } label: { Label("Exportar relatório", systemImage: "doc.richtext") }
                    Button {
                        model.setWiFiContext(networks: wifi.networks, status: wifi.status)
                        model.runSecurityAudit()
                    } label: {
                        if model.securityRunning {
                            HStack { ProgressView().controlSize(.small); Text("A auditar…") }
                        } else {
                            Text("Iniciar nova auditoria").bold()
                        }
                    }
                    .buttonStyle(.borderedProminent).tint(.teal).controlSize(.large)
                    .disabled(model.securityRunning || model.scanning)
                }

                HStack(alignment: .top, spacing: 16) {
                    scoreCard.frame(minWidth: 300, maxWidth: 380)
                    blocksCard
                    optionsCard.frame(width: 300)
                }

                findingsSection
                historySection
            }
            .padding(20)
        }
        .confirmationDialog(T("Aceitar este risco?"), isPresented: Binding(get: { confirmAccept != nil }, set: { if !$0 { confirmAccept = nil } }), presenting: confirmAccept) { f in
            Button("Aceitar risco") { model.acceptRisk(f) }
            Button("Cancelar", role: .cancel) {}
        } message: { f in
            Text("\"\(f.title)\" deixa de contar para a pontuação e de aparecer nas próximas auditorias.")
        }
    }

    private var scoreCard: some View {
        let score = current?.score ?? model.securityScore
        let prev = model.securityAudits.dropFirst().first
        let tint: Color = score > 80 ? .green : (score > 55 ? .orange : .red)
        return HStack(spacing: 20) {
            ZStack {
                Circle().stroke(Color.white.opacity(0.15), lineWidth: 12)
                Circle().trim(from: 0, to: CGFloat(score) / 100).stroke(tint, style: StrokeStyle(lineWidth: 12, lineCap: .round)).rotationEffect(.degrees(-90))
                VStack(spacing: 0) {
                    Text("\(score)").font(.system(size: 34, weight: .bold))
                    Text("de 100").font(.caption).opacity(0.7)
                }
            }
            .frame(width: 120, height: 120)
            VStack(alignment: .leading, spacing: 8) {
                Text(score > 80 ? T("Boa") : (score > 55 ? T("Razoável") : T("Fraca"))).font(.title2.bold())
                if let c = current, let p = prev {
                    let delta = c.score - p.score
                    Text(delta >= 0 ? T("+%ld pontos desde %@", delta, p.date.formatted(date: .abbreviated, time: .omitted)) : T("%ld pontos desde %@", delta, p.date.formatted(date: .abbreviated, time: .omitted)))
                        .font(.callout).opacity(0.8)
                    Text(T("%ld resolvido(s) · %ld novo(s) · %ld piorou", c.resolved.count, c.findings.filter { $0.state == .new }.count, c.findings.filter { $0.state == .worse }.count))
                        .font(.caption).opacity(0.75)
                }
                HStack(spacing: 6) {
                    ForEach(Severity.allCases, id: \.self) { s in
                        let n = (current?.findings ?? model.findings).filter { $0.severity == s }.count
                        Text("\(n) \(s.label.lowercased())").font(.caption.bold())
                            .padding(.horizontal, 7).padding(.vertical, 3)
                            .background(Capsule().fill(s.color))
                            .foregroundColor(s == .baixa ? .black : .white)
                    }
                }
            }
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .foregroundColor(.white)
        .background(RoundedRectangle(cornerRadius: 16).fill(Color(red: 0.05, green: 0.23, blue: 0.27)))
    }

    private var blocksCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(AuditBlock.allCases) { b in
                    HStack(spacing: 10) {
                        if model.securityRunning && model.securityPhase == b {
                            ProgressView().controlSize(.small).frame(width: 20)
                        } else if let note = model.securityNotes[b.rawValue] ?? current?.blockNotes[b.rawValue], !note.isEmpty {
                            Image(systemName: "checkmark.circle.fill").foregroundColor(.teal).frame(width: 20)
                        } else {
                            Image(systemName: "circle").foregroundColor(.secondary).frame(width: 20)
                        }
                        VStack(alignment: .leading, spacing: 1) {
                            Text(b.title).font(.callout.weight(.semibold))
                            Text(model.securityNotes[b.rawValue] ?? current?.blockNotes[b.rawValue] ?? T("por analisar")).font(.caption).foregroundColor(.secondary).lineLimit(1)
                        }
                        Spacer()
                        let n = (current?.findings ?? []).filter { $0.block == b }.count
                        if n > 0 { Text(T("%ld problema(s)", n)).font(.caption.bold()) }
                    }
                    .padding(.vertical, 7)
                    Divider()
                }
            }
        } label: { Label("Blocos analisados", systemImage: "square.stack.3d.up") }
    }

    private var optionsCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Toggle("Portas e serviços (perfil alargado)", isOn: $model.settings.auditDeepPorts)
                Toggle("Mapeamentos UPnP do router", isOn: $model.settings.auditUPnP)
                Toggle("Testar alcance entre redes", isOn: $model.settings.auditSegmentation)
                Toggle("Comparar com a auditoria de tráfego e listas de ameaças", isOn: $model.settings.auditBehaviour)
                if !model.settings.acceptedFindings.isEmpty {
                    Divider()
                    HStack {
                        Text("\(model.settings.acceptedFindings.count) riscos aceites").font(.caption).foregroundColor(.secondary)
                        Spacer()
                        Button("Repor") { model.settings.acceptedFindings = [] }.font(.caption)
                    }
                }
            }
            .toggleStyle(.checkbox)
            .font(.callout)
        } label: { Label("Opções da próxima auditoria", systemImage: "slider.horizontal.3") }
    }

    private var findingsSection: some View {
        let all = current?.findings ?? model.findings
        let shown = all.filter { sevFilter == nil || $0.severity == sevFilter }
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Problemas encontrados").font(.title3.bold())
                Spacer()
                Picker("", selection: $sevFilter) {
                    Text("Todas (\(all.count))").tag(Severity?.none)
                    ForEach(Severity.allCases, id: \.self) { s in
                        Text("\(s.label) (\(all.filter { $0.severity == s }.count))").tag(Severity?.some(s))
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 460)
            }
            if current == nil {
                Text("Ainda não fez nenhuma auditoria completa; abaixo estão os alertas da análise passiva. Carregue em \"Iniciar nova auditoria\".")
                    .font(.callout).foregroundColor(.secondary)
            }
            if shown.isEmpty {
                Text("Nenhum problema nesta categoria.").foregroundColor(.secondary)
            }
            ForEach(shown) { f in FindingCard(f: f, onAccept: { confirmAccept = f }) }
        }
    }

    private var historySection: some View {
        GroupBox {
            if model.securityAudits.isEmpty {
                Text("Sem auditorias anteriores.").foregroundColor(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            } else {
                VStack(spacing: 10) {
                    if model.securityAudits.count > 1 {
                        Chart(model.securityAudits.reversed()) { a in
                            LineMark(x: .value("Data", a.date), y: .value("Pontuação", a.score))
                            PointMark(x: .value("Data", a.date), y: .value("Pontuação", a.score))
                        }
                        .chartYScale(domain: 0...100)
                        .frame(height: 120)
                    }
                    Table(model.securityAudits) {
                        TableColumn("Data") { a in Text(a.date.formatted(date: .abbreviated, time: .shortened)) }
                        TableColumn("Pontuação") { a in Text("\(a.score)").bold() }.width(80)
                        TableColumn("Alta") { a in Text("\(a.count(.alta))").foregroundColor(.red) }.width(50)
                        TableColumn("Média") { a in Text("\(a.count(.media))").foregroundColor(.orange) }.width(50)
                        TableColumn("Baixa") { a in Text("\(a.count(.baixa))") }.width(50)
                        TableColumn("Resolvidos") { a in Text(a.resolved.isEmpty ? "—" : a.resolved.joined(separator: ", ")).lineLimit(1).help(a.resolved.joined(separator: "\n")) }
                    }
                    .frame(height: CGFloat(min(8, model.securityAudits.count) * 30 + 32))
                }
            }
        } label: { Label("Histórico de auditorias", systemImage: "clock.arrow.circlepath") }
    }
}

struct FindingCard: View {
    let f: Finding
    let onAccept: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Text(f.severity.label.uppercased()).font(.caption2.bold())
                .padding(.horizontal, 8).padding(.vertical, 4)
                .background(Capsule().fill(f.severity.color))
                .foregroundColor(f.severity == .baixa ? .black : .white)
                .frame(width: 92, alignment: .leading)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(f.title).font(.headline)
                    Text(f.state.label).font(.caption2.bold())
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 5).fill(f.state == .worse ? Color.red.opacity(0.18) : (f.state == .new ? Color.blue.opacity(0.15) : Color.secondary.opacity(0.12))))
                }
                Text("\(f.target ?? f.ip ?? "") · \(f.block.title)").font(.caption).foregroundColor(.secondary)
                Text(f.detail).font(.callout).textSelection(.enabled)
                HStack(alignment: .top, spacing: 4) {
                    Image(systemName: "lightbulb").foregroundColor(.yellow)
                    Text(f.recommendation).font(.callout).foregroundColor(.teal)
                }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 6) {
                if let l = f.link, let u = URL(string: l) {
                    Button { NSWorkspace.shared.open(u) } label: { Label("Abrir administração", systemImage: "arrow.up.right.square") }
                }
                Button("Aceitar risco", action: onAccept).buttonStyle(.borderless).font(.caption)
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.secondary.opacity(0.15)))
    }
}

// MARK: - Quarentena

struct QuarantineView: View {
    @EnvironmentObject var model: AppModel
    @State private var newTarget = ""
    @State private var newReason = ""
    @State private var selectedID: UUID?

    var selected: QuarantineItem? {
        model.quarantine.first { $0.id == selectedID } ?? model.quarantine.first
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Quarentena").font(.largeTitle.bold())
                        Text("IPs sob vigilância reforçada de consumo e segurança").foregroundColor(.secondary)
                    }
                    Spacer()
                    TextField("IP, MAC ou domínio…", text: $newTarget).textFieldStyle(.roundedBorder).frame(width: 200)
                    TextField("Motivo (opcional)", text: $newReason).textFieldStyle(.roundedBorder).frame(width: 200)
                    Button {
                        model.addToQuarantine(newTarget, reason: newReason)
                        selectedID = model.quarantine.first?.id
                        newTarget = ""; newReason = ""
                    } label: { Text("Pôr em quarentena").bold() }
                    .buttonStyle(.borderedProminent).tint(.teal)
                    .disabled(newTarget.trimmingCharacters(in: .whitespaces).isEmpty)
                }

                HStack(spacing: 12) {
                    ForEach(QuarantineMode.allCases) { m in
                        HStack(alignment: .top, spacing: 10) {
                            Text(m.label.uppercased()).font(.caption2.bold()).foregroundColor(m.color)
                                .padding(.horizontal, 8).padding(.vertical, 3)
                                .background(Capsule().fill(m.color.opacity(0.14)))
                            Text(m.explanation).font(.caption).foregroundColor(.secondary)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
                    }
                }

                if model.quarantine.isEmpty {
                    EmptyStateView(title: "A quarentena está vazia",
                                   message: "Adicione um IP aqui, ou use \"Pôr em quarentena\" na lista de dispositivos ou na auditoria de tráfego.",
                                   action: nil)
                        .frame(height: 240)
                } else {
                    HStack(alignment: .top, spacing: 16) {
                        list.frame(width: 320)
                        if let q = selected { QuarantineDetail(item: q).frame(maxWidth: .infinity) }
                    }
                }
            }
            .padding(20)
        }
    }

    private var list: some View {
        VStack(spacing: 4) {
            ForEach(model.quarantine) { q in
                Button { selectedID = q.id } label: {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack {
                            Text(q.label).font(.headline).lineLimit(1)
                            Spacer()
                            Text(q.mode.label.uppercased()).font(.caption2.bold()).foregroundColor(q.mode.color)
                                .padding(.horizontal, 7).padding(.vertical, 2)
                                .background(Capsule().fill(q.mode.color.opacity(0.14)))
                        }
                        Text("\(q.target) · \(q.isExternal ? T("IP externo") : T("equipamento da rede"))").font(.caption).foregroundColor(.secondary)
                        let alerts = q.events.filter { $0.severity <= .media }.count
                        Text(T("desde %@ · %ld alertas", q.since.formatted(date: .abbreviated, time: .shortened), alerts))
                            .font(.caption).foregroundColor(alerts > 0 ? .red : .secondary)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 10).fill(q.id == selected?.id ? Color.teal.opacity(0.12) : Color(nsColor: .controlBackgroundColor)))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(q.id == selected?.id ? Color.teal : Color.secondary.opacity(0.15), lineWidth: q.id == selected?.id ? 2 : 1))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
    }
}

struct QuarantineDetail: View {
    @EnvironmentObject var model: AppModel
    let item: QuarantineItem

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.isExternal ? T("IP externo") : T("Equipamento da rede")).font(.caption).foregroundColor(.secondary)
                            Text(item.label).font(.title2.bold())
                            Text(item.target).font(.system(.callout, design: .monospaced)).foregroundColor(.secondary)
                            Text("**Motivo:** \(item.reason)").font(.callout)
                            if let n = item.actionNote {
                                Text(n).font(.callout).foregroundColor(item.mode.color)
                            }
                        }
                        Spacer()
                        HStack(spacing: 6) {
                            ForEach(QuarantineMode.allCases) { m in
                                Button(m.label) { model.setQuarantineMode(item.id, m) }
                                    .buttonStyle(.bordered)
                                    .tint(m.color)
                                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(item.mode == m ? m.color : .clear, lineWidth: 2))
                            }
                            Button("Retirar") { model.removeFromQuarantine(item.id) }.buttonStyle(.bordered)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            GroupBox {
                if item.samples.isEmpty {
                    Text("Ainda sem consumo registado. Os dados chegam do controlador UniFi, do NetFlow do router ou, para este Mac, das suas ligações.")
                        .font(.callout).foregroundColor(.secondary).frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Chart {
                        ForEach(item.samples) { s in
                            BarMark(x: .value("Hora", s.hour, unit: .hour), y: .value("MB", Double(s.down) / 1_000_000))
                                .foregroundStyle(by: .value("Sentido", T("Download")))
                            BarMark(x: .value("Hora", s.hour, unit: .hour), y: .value("MB", Double(s.up) / 1_000_000))
                                .foregroundStyle(by: .value("Sentido", T("Upload")))
                        }
                        RuleMark(y: .value("Limite", item.rules.uploadMBPerHour))
                            .foregroundStyle(.red.opacity(0.5)).lineStyle(StrokeStyle(dash: [4, 4]))
                    }
                    .chartForegroundStyleScale([T("Download"): Color.teal, T("Upload"): Color.orange])
                    .frame(height: 170)
                }
            } label: { Label("Consumo por hora (MB) · linha vermelha: limite de upload", systemImage: "chart.bar") }

            HStack(alignment: .top, spacing: 16) {
                GroupBox {
                    VStack(alignment: .leading, spacing: 0) {
                        if item.events.isEmpty { Text("Sem eventos.").foregroundColor(.secondary) }
                        ForEach(item.events.prefix(40)) { e in
                            HStack(alignment: .top, spacing: 8) {
                                Circle().fill(e.severity.color).frame(width: 8, height: 8).padding(.top, 5)
                                Text(e.date.formatted(date: .omitted, time: .shortened)).font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
                                Text(e.text).font(.callout)
                                Spacer(minLength: 0)
                            }
                            .padding(.vertical, 5)
                            Divider()
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                } label: { Label("Eventos e alertas", systemImage: "bell") }

                VStack(spacing: 16) {
                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text("Alertar se o upload passar")
                                TextField("", value: Binding(get: { item.rules.uploadMBPerHour }, set: { v in model.updateQuarantine(item.id) { $0.rules.uploadMBPerHour = max(1, v) } }),
                                          format: .number)
                                    .frame(width: 60).textFieldStyle(.roundedBorder)
                                Text("MB por hora")
                            }
                            Toggle("Alertar se contactar um país novo", isOn: Binding(get: { item.rules.alertNewCountry }, set: { v in model.updateQuarantine(item.id) { $0.rules.alertNewCountry = v } }))
                            Toggle("Alertar se tentar ligar a equipamentos da rede", isOn: Binding(get: { item.rules.alertLateral }, set: { v in model.updateQuarantine(item.id) { $0.rules.alertLateral = v } }))
                            Toggle("Alertar se abrir portas novas", isOn: Binding(get: { item.rules.alertNewPorts }, set: { v in model.updateQuarantine(item.id) { $0.rules.alertNewPorts = v } }))
                            Toggle("Alertar em ligações a IPs de listas de ameaças", isOn: Binding(get: { item.rules.alertMalicious }, set: { v in model.updateQuarantine(item.id) { $0.rules.alertMalicious = v } }))
                        }
                        .toggleStyle(.checkbox)
                        .font(.callout)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    } label: { Label("Regras de alerta", systemImage: "checklist") }

                    GroupBox {
                        VStack(alignment: .leading, spacing: 0) {
                            let rows = item.dests.sorted { $0.value > $1.value }.prefix(12)
                            if rows.isEmpty { Text("Sem destinos registados.").foregroundColor(.secondary) }
                            ForEach(Array(rows), id: \.key) { entry in
                                let g = GeoIPService.shared.cached(entry.key)
                                HStack {
                                    VStack(alignment: .leading, spacing: 0) {
                                        Text(model.device(entry.key)?.displayName ?? model.domainCache[entry.key].flatMap { $0.isEmpty ? nil : $0 } ?? entry.key).font(.callout.bold())
                                        Text([g?.city, g?.country].compactMap { $0 }.joined(separator: ", ")).font(.caption).foregroundColor(.secondary)
                                    }
                                    Spacer()
                                    Text(formatBytes(entry.value)).font(.callout)
                                }
                                .padding(.vertical, 4)
                                Divider()
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    } label: { Label(item.isExternal ? LocalizedStringKey("Equipamentos que o contactaram") : LocalizedStringKey("Destinos"), systemImage: "arrow.triangle.branch") }
                }
                .frame(width: 360)
            }
        }
    }
}
