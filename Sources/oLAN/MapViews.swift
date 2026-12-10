import SwiftUI
import AppKit

// MARK: - Layout da topologia (árvore: Internet → gateway → switches/APs → equipamentos)

struct MapNode: Identifiable {
    var id: String
    var title: String
    var subtitle: String
    var kind: DeviceKind
    var online: Bool
    var isInternet: Bool = false
    var isNew: Bool = false
    var portsCount: Int = 0
    var pos: CGPoint = .zero
    var parent: String?
    var linkLabel: String?
    var wireless: Bool = false
    var edgeColor: Color? = nil
}

struct TopologyLayout {
    var nodes: [MapNode] = []
    var size: CGSize = CGSize(width: 800, height: 600)

    static let nodeW: CGFloat = 150
    static let nodeH: CGFloat = 74
    static let gapY: CGFloat = 70
    static let perRow = 5

    /// Determina o equipamento "pai" de cada um com base nas tabelas MAC/porta (FDB) e LLDP/CDP obtidas por SNMP.
    static func parents(_ devs: [Device]) -> [String: (parent: String, port: String?)] {
        var out: [String: (parent: String, port: String?)] = [:]
        let switches = devs.filter { d in d.snmp?.interfaces.contains { !$0.macsLearned.isEmpty } ?? false }
        for d in devs {
            guard let mac = d.mac, !d.isGateway else { continue }
            var best: (Device, SNMPInterface)? = nil
            for sw in switches where sw.ip != d.ip {
                for i in sw.snmp?.interfaces ?? [] where i.macsLearned.contains(mac) {
                    if best == nil || i.macsLearned.count < best!.1.macsLearned.count { best = (sw, i) }
                }
            }
            if let b = best {
                out[d.ip] = (b.0.ip, b.1.name.isEmpty ? T("porta %ld", b.1.index) : b.1.name)
            }
        }
        // Vizinhos LLDP/CDP
        for sw in devs {
            for n in sw.snmp?.neighbors ?? [] {
                let rn = n.remoteName.lowercased()
                guard !rn.isEmpty else { continue }
                if let other = devs.first(where: { o in
                    o.ip != sw.ip && !o.isGateway && out[o.ip] == nil &&
                    ([o.snmp?.sysName, o.hostname, o.customName, o.displayName].compactMap { $0?.lowercased() }.contains { !$0.isEmpty && (rn == $0 || rn.hasPrefix($0 + ".")) })
                }) {
                    out[other.ip] = (sw.ip, n.localPort)
                }
            }
        }
        // Remove ciclos diretos
        for (k, v) in out {
            if let back = out[v.parent], back.parent == k {
                let sw = devs.first { $0.ip == k }
                if sw?.kind == .switchDevice { out[k] = nil } else { out[v.parent] = nil }
            }
        }
        // Ligações indicadas pelo utilizador têm prioridade
        let present = Set(devs.map { $0.ip })
        for d in devs {
            guard let p = d.manualParent, !p.isEmpty, p != d.ip, present.contains(p) else { continue }
            let label = d.manualWireless == true ? (d.manualSSID ?? "Wi-Fi") : d.manualPort
            out[d.ip] = (p, label)
            if let back = out[p], back.parent == d.ip { out[p] = nil }
        }
        return out
    }

    init(devices: [Device], showOffline: Bool, newSince: Date? = nil,
         wireless: [String: (parent: String, label: String?, color: Color)] = [:]) {
        let devs = devices.filter { showOffline || $0.isOnline }
        guard !devs.isEmpty else { return }
        let gw = devs.first { $0.isGateway }
        let rootID = gw?.ip ?? "__lan"
        var parentMap = TopologyLayout.parents(devs)
        var wirelessSet: [String: Color] = [:]
        let present = Set(devs.map { $0.ip })
        for (ip, w) in wireless where present.contains(ip) && present.contains(w.parent) && ip != w.parent {
            parentMap[ip] = (w.parent, w.label)
            wirelessSet[ip] = w.color
        }
        var children: [String: [Device]] = [:]
        for d in devs where !d.isGateway {
            var p = parentMap[d.ip]?.parent ?? rootID
            if p != rootID && !devs.contains(where: { $0.ip == p }) { p = rootID; parentMap[d.ip] = nil }
            children[p, default: []].append(d)
        }
        // Infraestrutura primeiro, depois por tipo e IP
        for k in children.keys {
            children[k]?.sort { a, b in
                if a.kind.isInfrastructure != b.kind.isInfrastructure { return a.kind.isInfrastructure }
                if a.kind != b.kind { return a.kind.label < b.kind.label }
                return a.ipValue < b.ipValue
            }
        }

        let W = TopologyLayout.nodeW, H = TopologyLayout.nodeH, gapY = TopologyLayout.gapY
        let perRow = TopologyLayout.perRow
        let pad: CGFloat = 40

        func isBranch(_ d: Device) -> Bool { !(children[d.ip] ?? []).isEmpty || d.kind.isInfrastructure }

        var widthCache: [String: CGFloat] = [:]
        func width(_ id: String, depth: Int) -> CGFloat {
            if let c = widthCache[id] { return c }
            let kids = children[id] ?? []
            let branches = depth < 6 ? kids.filter { isBranch($0) } : []
            let leaves = kids.filter { !branches.map { $0.ip }.contains($0.ip) }
            let leafW = CGFloat(min(perRow, leaves.count)) * W
            let branchW = branches.reduce(CGFloat(0)) { $0 + width($1.ip, depth: depth + 1) }
            let w = max(W, leafW + branchW)
            widthCache[id] = w
            return w
        }

        var nodes: [MapNode] = []
        var maxY: CGFloat = 0
        var maxX: CGFloat = 0
        let newCut = newSince ?? .distantFuture

        func makeNode(_ d: Device, at p: CGPoint) -> MapNode {
            var sub = d.ip
            if let v = d.vendor, v != OUIDatabase.privateLabel { sub += " · " + v }
            if d.isVirtual == true { sub = T("Wi-Fi, sem IP") + " · " + (d.wifiSSIDs ?? []).joined(separator: ", ") }
            return MapNode(id: d.ip, title: d.displayName, subtitle: sub, kind: d.kind, online: d.isOnline,
                           isNew: d.firstSeen > newCut, portsCount: d.openPorts.count, pos: p,
                           parent: d.isGateway ? "__internet" : (parentMap[d.ip]?.parent ?? rootID),
                           linkLabel: parentMap[d.ip]?.port,
                           wireless: wirelessSet[d.ip] != nil, edgeColor: wirelessSet[d.ip])
        }

        func place(_ id: String, x: CGFloat, y: CGFloat, depth: Int) {
            let kids = children[id] ?? []
            let branches = depth < 6 ? kids.filter { isBranch($0) } : []
            let branchIDs = Set(branches.map { $0.ip })
            let leaves = kids.filter { !branchIDs.contains($0.ip) }
            let childY = y + H + gapY
            // folhas em grelha
            let leafCols = min(perRow, leaves.count)
            for (i, d) in leaves.enumerated() {
                let col = i % perRow
                let row = i / perRow
                let p = CGPoint(x: x + CGFloat(col) * W + W / 2, y: childY + CGFloat(row) * (H + 26) + H / 2)
                nodes.append(makeNode(d, at: p))
                maxY = max(maxY, p.y + H / 2)
                maxX = max(maxX, p.x + W / 2)
            }
            var bx = x + CGFloat(leafCols) * W
            for b in branches {
                let bw = width(b.ip, depth: depth + 1)
                let p = CGPoint(x: bx + bw / 2, y: childY + H / 2)
                nodes.append(makeNode(b, at: p))
                maxY = max(maxY, p.y + H / 2)
                maxX = max(maxX, p.x + W / 2)
                place(b.ip, x: bx, y: childY, depth: depth + 1)
                bx += bw
            }
        }

        let total = width(rootID, depth: 0)
        let rootY = pad + H + gapY
        let rootX = pad + total / 2
        nodes.append(MapNode(id: "__internet", title: "Internet", subtitle: "WAN", kind: .unknown, online: true,
                             isInternet: true, pos: CGPoint(x: rootX, y: pad + H / 2)))
        if let g = gw {
            nodes.append(makeNode(g, at: CGPoint(x: rootX, y: rootY + H / 2)))
        } else {
            nodes.append(MapNode(id: "__lan", title: T("Rede local"), subtitle: T("gateway não identificado"), kind: .router,
                                 online: true, pos: CGPoint(x: rootX, y: rootY + H / 2), parent: "__internet"))
        }
        place(rootID, x: pad, y: rootY, depth: 0)
        self.nodes = nodes
        self.size = CGSize(width: max(maxX, rootX + W / 2) + pad, height: max(maxY, rootY + H) + pad)
    }
}

// MARK: - Desenho do mapa

struct TopologyCanvas: View {
    let layout: TopologyLayout
    let selected: String?
    let onSelect: (String) -> Void

    var body: some View {
        let pos = Dictionary(layout.nodes.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        ZStack(alignment: .topLeading) {
            Canvas { ctx, _ in
                for n in layout.nodes {
                    guard let pid = n.parent, let p = pos[pid] else { continue }
                    let from = CGPoint(x: n.pos.x, y: n.pos.y - TopologyLayout.nodeH / 2)
                    let to = CGPoint(x: p.pos.x, y: p.pos.y + TopologyLayout.nodeH / 2)
                    var path = Path()
                    path.move(to: from)
                    let midY = (from.y + to.y) / 2
                    path.addCurve(to: to, control1: CGPoint(x: from.x, y: midY), control2: CGPoint(x: to.x, y: midY))
                    let highlighted = selected == n.id || selected == pid
                    let base: Color = n.edgeColor ?? Color.secondary
                    let color: Color = highlighted ? .accentColor : (n.online ? base.opacity(n.wireless ? 0.85 : 0.55) : base.opacity(0.25))
                    ctx.stroke(path, with: .color(color),
                               style: StrokeStyle(lineWidth: highlighted ? 2.5 : (n.wireless ? 1.6 : 1.3), dash: (n.wireless || !n.online) ? [5, 4] : []))
                    if let label = n.linkLabel {
                        let t = Text(label).font(.system(size: 9, weight: .medium)).foregroundColor(n.edgeColor ?? .secondary)
                        ctx.draw(t, at: CGPoint(x: from.x, y: from.y - 9))
                    }
                }
            }
            .frame(width: layout.size.width, height: layout.size.height)

            ForEach(layout.nodes) { n in
                NodeCard(node: n, selected: selected == n.id)
                    .position(n.pos)
                    .onTapGesture { onSelect(n.id) }
            }
        }
        .frame(width: layout.size.width, height: layout.size.height)
    }
}

struct NodeCard: View {
    let node: MapNode
    let selected: Bool

    var body: some View {
        let color: Color = node.isInternet ? .blue : node.kind.color
        VStack(spacing: 3) {
            ZStack(alignment: .topTrailing) {
                Image(systemName: node.isInternet ? "globe" : node.kind.symbol)
                    .font(.system(size: 20))
                    .foregroundColor(node.online ? color : .gray)
                    .frame(width: 34, height: 28)
                if !node.isInternet {
                    Circle()
                        .fill(node.online ? Color.green : Color.red)
                        .frame(width: 8, height: 8)
                        .overlay(Circle().stroke(Color(nsColor: .windowBackgroundColor), lineWidth: 1.5))
                        .offset(x: 4, y: -2)
                }
            }
            Text(node.title)
                .font(.system(size: 11, weight: .semibold))
                .lineLimit(1)
                .truncationMode(.middle)
            Text(node.subtitle)
                .font(.system(size: 9))
                .foregroundColor(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 5)
        .frame(width: TopologyLayout.nodeW - 14, height: TopologyLayout.nodeH - 6)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color(nsColor: .controlBackgroundColor))
                .shadow(color: .black.opacity(0.12), radius: 2, y: 1)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(selected ? Color.accentColor : color.opacity(node.online ? 0.45 : 0.2), lineWidth: selected ? 2.5 : 1)
        )
        .overlay(alignment: .topLeading) {
            if node.isNew {
                Text("NOVO")
                    .font(.system(size: 8, weight: .bold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 4).padding(.vertical, 1)
                    .background(Capsule().fill(Color.green))
                    .offset(x: -4, y: -6)
            }
        }
        .opacity(node.online ? 1 : 0.6)
        .help("\(node.title)\n\(node.subtitle)\(node.portsCount > 0 ? "\n\(node.portsCount) porta(s) aberta(s)" : "")")
    }
}

// MARK: - Vista de mapa

enum MapMode: String, CaseIterable, Identifiable {
    case topologia, radial
    var id: String { rawValue }
    var label: String { self == .topologia ? T("Topologia") : T("Por tipo") }
}

struct MapView: View {
    @EnvironmentObject var model: AppModel
    @State private var zoom: CGFloat = 1.0
    @State private var showOffline = false
    @State private var mode: MapMode = .topologia
    @State private var selected: String?

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    Picker("", selection: $mode) {
                        ForEach(MapMode.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .frame(minWidth: 160, maxWidth: 220)
                    Toggle("Mostrar offline", isOn: $showOffline).fixedSize()
                    Spacer()
                    Image(systemName: "minus.magnifyingglass")
                    Slider(value: $zoom, in: 0.4...1.8).frame(minWidth: 70, maxWidth: 140)
                    Image(systemName: "plus.magnifyingglass")
                    Button { zoom = 1 } label: { Text(verbatim: "100%") }.fixedSize()
                    Button { model.exportMapPNG() } label: { Label("PNG", systemImage: "square.and.arrow.up") }.fixedSize()
                }
                .padding(8)
                Divider()
                if model.devices.isEmpty {
                    EmptyStateView(title: "Ainda não há mapa", message: "Analise a rede para desenhar a topologia.", action: { model.startScan() })
                } else {
                    ScrollView([.horizontal, .vertical]) {
                        Group {
                            if mode == .topologia {
                                let layout = TopologyLayout(devices: model.devicesForMap, showOffline: showOffline,
                                                            newSince: Date().addingTimeInterval(-24 * 3600),
                                                            wireless: model.wirelessLinks(model.wifiTopology()))
                                TopologyCanvas(layout: layout, selected: selected, onSelect: { selected = $0 })
                                    .scaleEffect(zoom, anchor: .topLeading)
                                    .frame(width: layout.size.width * zoom, height: layout.size.height * zoom, alignment: .topLeading)
                            } else {
                                RadialMap(devices: model.devicesForMap.filter { showOffline || $0.isOnline }, selected: selected, onSelect: { selected = $0 })
                                    .scaleEffect(zoom, anchor: .topLeading)
                                    .frame(width: RadialMap.side * zoom, height: RadialMap.side * zoom, alignment: .topLeading)
                            }
                        }
                    }
                    .background(Color(nsColor: .textBackgroundColor).opacity(0.5))
                    MapLegend()
                }
            }
            .frame(minWidth: 600)

            Group {
                if let ip = selected, model.device(ip) != nil {
                    DeviceDetailView(ip: ip)
                } else if let ip = selected, ip.hasPrefix("wifi-"), let g = model.wifiAPs.first(where: { "wifi-" + $0.id == ip }) {
                    VirtualAPDetail(group: g)
                } else {
                    VStack(spacing: 8) {
                        Image(systemName: "cursorarrow.click.2").font(.largeTitle).foregroundColor(.secondary)
                        Text("Selecione um equipamento no mapa").foregroundColor(.secondary)
                        Text("As ligações físicas (porta do switch) aparecem quando os switches respondem a SNMP com tabelas MAC/LLDP.")
                            .font(.caption).foregroundColor(.secondary).multilineTextAlignment(.center).padding(.horizontal)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .frame(minWidth: 320, idealWidth: 380)
        }
    }
}

struct MapLegend: View {
    var body: some View {
        FlowLayout(spacing: 14, lineSpacing: 6) {
            ForEach([DeviceKind.router, .switchDevice, .accessPoint, .computer, .server, .nas, .printer, .camera, .media, .iot, .phone]) { k in
                HStack(spacing: 4) {
                    Image(systemName: k.symbol).foregroundColor(k.color)
                    Text(k.label).font(.caption2).lineLimit(1)
                }
                .fixedSize()
            }
            HStack(spacing: 4) {
                Rectangle().stroke(style: StrokeStyle(lineWidth: 1, dash: [3, 3])).frame(width: 18, height: 1)
                Text("Wi-Fi ou offline").font(.caption2).lineLimit(1)
            }
            .fixedSize()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(.bar)
    }
}

/// Dispõe os elementos em linhas, passando para a linha seguinte quando não cabem.
struct FlowLayout: Layout {
    var spacing: CGFloat = 8
    var lineSpacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxW = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, lineH: CGFloat = 0, widest: CGFloat = 0
        for v in subviews {
            let sz = v.sizeThatFits(.unspecified)
            if x > 0 && x + sz.width > maxW {
                y += lineH + lineSpacing
                x = 0
                lineH = 0
            }
            x += sz.width + spacing
            lineH = max(lineH, sz.height)
            widest = max(widest, x - spacing)
        }
        return CGSize(width: proposal.width ?? widest, height: y + lineH)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, lineH: CGFloat = 0
        for v in subviews {
            let sz = v.sizeThatFits(.unspecified)
            if x > bounds.minX && x + sz.width > bounds.maxX {
                y += lineH + lineSpacing
                x = bounds.minX
                lineH = 0
            }
            v.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(sz))
            x += sz.width + spacing
            lineH = max(lineH, sz.height)
        }
    }
}

// MARK: - Mapa radial por tipo

struct RadialMap: View {
    let devices: [Device]
    let selected: String?
    let onSelect: (String) -> Void
    static let side: CGFloat = 1100

    var body: some View {
        let center = CGPoint(x: RadialMap.side / 2, y: RadialMap.side / 2)
        let gw = devices.first { $0.isGateway }
        let others = devices.filter { !$0.isGateway }
        let groups = DeviceKind.allCases.compactMap { k -> (DeviceKind, [Device])? in
            let g = others.filter { $0.kind == k }
            return g.isEmpty ? nil : (k, g)
        }
        let placed = RadialMap.positions(groups: groups, center: center)
        ZStack(alignment: .topLeading) {
            Canvas { ctx, _ in
                for r in [170.0, 300.0, 430.0] {
                    ctx.stroke(Path(ellipseIn: CGRect(x: center.x - r, y: center.y - r, width: r * 2, height: r * 2)),
                               with: .color(.secondary.opacity(0.12)), lineWidth: 1)
                }
                for item in placed {
                    let d = item.device
                    var path = Path()
                    path.move(to: center)
                    path.addLine(to: item.point)
                    ctx.stroke(path, with: .color(selected == d.ip ? .accentColor : d.kind.color.opacity(d.isOnline ? 0.35 : 0.15)),
                               style: StrokeStyle(lineWidth: selected == d.ip ? 2.5 : 1, dash: d.isOnline ? [] : [4, 4]))
                }
                for (k, ps) in Dictionary(grouping: placed, by: { $0.kind }) {
                    guard let first = ps.first else { continue }
                    let angle = atan2(first.point.y - center.y, first.point.x - center.x)
                    let lp = CGPoint(x: center.x + cos(angle) * 120, y: center.y + sin(angle) * 120)
                    ctx.draw(Text(verbatim: "\(k.label) (\(ps.count))").font(.system(size: 10, weight: .semibold)).foregroundColor(k.color), at: lp)
                }
            }
            .frame(width: RadialMap.side, height: RadialMap.side)

            NodeCard(node: MapNode(id: gw?.ip ?? "__lan", title: gw?.displayName ?? T("Rede local"), subtitle: gw?.ip ?? "",
                                   kind: .router, online: true), selected: selected == gw?.ip)
                .position(center)
                .onTapGesture { if let g = gw { onSelect(g.ip) } }

            ForEach(placed) { item in
                let d = item.device
                VStack(spacing: 2) {
                    Image(systemName: d.kind.symbol)
                        .font(.system(size: 16))
                        .foregroundColor(d.isOnline ? d.kind.color : .gray)
                        .frame(width: 34, height: 34)
                        .background(Circle().fill(Color(nsColor: .controlBackgroundColor)))
                        .overlay(Circle().stroke(selected == d.ip ? Color.accentColor : d.kind.color.opacity(0.6), lineWidth: selected == d.ip ? 3 : 1.2))
                    Text(d.displayName).font(.system(size: 9, weight: .medium)).lineLimit(1).frame(maxWidth: 110)
                    Text(d.ip).font(.system(size: 8)).foregroundColor(.secondary)
                }
                .opacity(d.isOnline ? 1 : 0.55)
                .position(item.point)
                .onTapGesture { onSelect(d.ip) }
                .help("\(d.displayName)\n\(d.ip)\n\(d.vendor ?? "")")
            }
        }
        .frame(width: RadialMap.side, height: RadialMap.side)
    }

    struct Item: Identifiable {
        let kind: DeviceKind
        let point: CGPoint
        let device: Device
        var id: String { device.ip }
    }

    static func positions(groups: [(DeviceKind, [Device])], center: CGPoint) -> [Item] {
        let total = max(1, groups.reduce(0) { $0 + $1.1.count })
        var out: [Item] = []
        var start = -Double.pi / 2
        for (k, list) in groups {
            let span = 2 * Double.pi * Double(list.count) / Double(total)
            for (i, d) in list.enumerated() {
                let ring = i % 3
                let radius = [250.0, 360.0, 470.0][ring]
                let a = start + span * (Double(i) + 0.5) / Double(list.count)
                out.append(Item(kind: k, point: CGPoint(x: center.x + cos(a) * radius, y: center.y + sin(a) * radius), device: d))
            }
            start += span
        }
        return out
    }
}


// MARK: - AP visto só por Wi-Fi

struct VirtualAPDetail: View {
    let group: WiFiAPGroup
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    Image(systemName: DeviceKind.accessPoint.symbol)
                        .font(.system(size: 30)).foregroundColor(DeviceKind.accessPoint.color)
                        .frame(width: 58, height: 58)
                        .background(RoundedRectangle(cornerRadius: 14).fill(DeviceKind.accessPoint.color.opacity(0.14)))
                    VStack(alignment: .leading) {
                        Text(group.label).font(.title2.bold())
                        Text("Detetado pelo sinal Wi-Fi, sem IP correspondente").foregroundColor(.secondary)
                    }
                }
                GroupBox("Rádio") {
                    VStack(alignment: .leading, spacing: 6) {
                        KeyValueRow(key: "Fabricante", value: group.vendor ?? "")
                        KeyValueRow(key: "SSID", value: group.ssids.joined(separator: ", "))
                        KeyValueRow(key: "Canais", value: group.channels.joined(separator: ", "))
                        KeyValueRow(key: "Melhor sinal", value: "\(group.bestRSSI) dBm")
                        KeyValueRow(key: "BSSID", value: group.bssids.joined(separator: "\n"), mono: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                APTroubleshootingTips()
            }
            .padding(14)
        }
    }
}

struct APTroubleshootingTips: View {
    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 6) {
                Text("Porque é que um AP pode não aparecer com IP:").font(.callout.bold())
                Text("• Está numa VLAN/sub-rede de gestão diferente (ex.: 192.168.1.x enquanto o Mac está em 192.168.0.x). Acrescente essa sub-rede em Definições ▸ Sub-redes adicionais (tem de haver encaminhamento até lá).")
                Text("• Funciona em modo bridge sem IP próprio, ou é um repetidor/mesh gerido pelo router (só o router o conhece).")
                Text("• Não responde a ping nem a portas comuns: o oLAN encontra-o pelo ARP se estiver na mesma sub-rede; tente outra análise com o AP ativo.")
                Text("• Um switch não gerível é invisível (não tem IP). Um switch gerível aparece se responder a SNMP; ative o SNMP com a comunidade correta.")
                Text("• Os nomes e BSSID das redes Wi-Fi só são revelados com autorização de Localização para o oLAN.")
            }
            .font(.caption)
            .foregroundColor(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: { Label("Dicas", systemImage: "questionmark.circle") }
    }
}
