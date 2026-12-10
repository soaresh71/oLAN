import Foundation

/// Avaliação passiva (sem testes ativos) a partir do inventário e do Wi-Fi.
enum AuditEngine {

    static func run(devices: [Device], wifiNetworks: [WiFiNetwork], wifiStatus: WiFiStatus?) -> [Finding] {
        var f: [Finding] = []
        let online = devices.filter { $0.isOnline }

        func add(_ code: String, _ sev: Severity, _ block: AuditBlock, _ title: String, _ detail: String, _ reco: String, _ d: Device? = nil) {
            f.append(Finding(code: code, severity: sev, block: block, title: title, detail: detail, recommendation: reco,
                             ip: d?.ip, target: d.map { "\($0.displayName) · \($0.ip)" }, link: d.flatMap { AccessLinks.primary(for: $0)?.url.absoluteString }))
        }

        for d in online {
            let ports = Set(d.openPorts.map { $0.port })
            let name = "\(d.displayName) (\(d.ip))"

            if ports.contains(23) {
                add("telnet", .alta, .exposure, T("Telnet ativo"),
                    T("%@ aceita ligações Telnet (porta 23). O Telnet transmite tudo, incluindo palavras-passe, sem encriptação.", name),
                    T("Desative o Telnet e use SSH."), d)
            }
            if ports.contains(2375) {
                add("docker-api", .alta, .exposure, T("API Docker sem TLS"),
                    T("%@ expõe a API Docker (2375) sem autenticação. Quem a alcançar controla o host.", name),
                    T("Feche a porta 2375 ou use 2376 com TLS e certificados de cliente."), d)
            }
            if let s = d.snmp {
                let weak = ["public", "private"].contains(s.community.lowercased())
                add("snmp-v1v2", weak ? .alta : .media, .exposure,
                    weak ? T("SNMP com comunidade por omissão") : T("SNMP sem encriptação"),
                    T("%@ responde a SNMP %@ com a comunidade \"%@\". O SNMP v1/v2c não cifra nem autentica de forma robusta.", name, s.version, s.community),
                    T("Use SNMPv3 (authPriv). Se não for possível, altere a comunidade e limite o acesso por ACL ao IP de gestão."), d)
            }
            if ports.contains(21) {
                add("ftp", .media, .exposure, T("FTP ativo"),
                    T("%@ tem FTP (21) aberto; as credenciais circulam em claro.", name),
                    T("Use SFTP/FTPS ou desative o serviço."), d)
            }
            let dbPorts = [3306, 5432, 6379, 27017, 9200, 11211, 1433].filter { ports.contains($0) }
            if !dbPorts.isEmpty {
                add("database", .media, .exposure, T("Base de dados acessível na rede"),
                    T("%@ expõe: %@.", name, dbPorts.map { "\($0) (\(PortCatalog.name($0)))" }.joined(separator: ", ")),
                    T("Limite o acesso ao servidor de aplicação (firewall/bind a localhost) e exija autenticação."), d)
            }
            if ports.contains(3389) {
                add("rdp", .media, .exposure, T("Remote Desktop exposto"), T("%@ aceita RDP (3389).", name),
                    T("Ative NLA, use palavras-passe fortes e restrinja por firewall/VPN."), d)
            }
            if ports.contains(5900) && !d.isSelf {
                add("vnc", .media, .exposure, T("VNC / Partilha de ecrã"), T("%@ aceita VNC (5900).", name),
                    T("Confirme que exige autenticação forte e que só é acessível a partir de redes confiáveis."), d)
            }
            if ports.contains(445) && !d.isSelf && d.kind != .nas && d.kind != .server {
                add("smb", .baixa, .exposure, T("Partilha SMB ativa"), T("%@ tem SMB (445) aberto.", name),
                    T("Confirme que o SMBv1 está desativado e que as partilhas exigem autenticação."), d)
            }
            if ports.contains(1883) {
                add("mqtt", .baixa, .exposure, T("MQTT sem TLS"), T("%@ aceita MQTT em claro (1883).", name),
                    T("Exija utilizador/palavra-passe e prefira 8883 com TLS."), d)
            }
            if ports.contains(554) {
                add("rtsp", .baixa, .exposure, T("Fluxo RTSP de vídeo"), T("%@ disponibiliza RTSP (554).", name),
                    T("Altere as credenciais de fábrica e isole as câmaras numa VLAN de CCTV sem acesso à Internet."), d)
            }
            if d.isGateway {
                if d.upnp != nil {
                    add("upnp", .media, .router, T("UPnP ativo no router"),
                        T("O router (%@) responde a pedidos UPnP/SSDP. Equipamentos da rede podem abrir portas para a Internet automaticamente.", d.ip),
                        T("Desative o UPnP se não for necessário (consolas, VoIP), ou monitorize os mapeamentos."), d)
                }
                if ports.contains(80) && !ports.contains(443) {
                    add("router-http", .baixa, .router, T("Administração do router por HTTP"),
                        T("A interface web do router está disponível apenas sem encriptação."),
                        T("Ative HTTPS na gestão e altere a palavra-passe de fábrica."), d)
                }
            } else if ports.contains(80) && !ports.contains(443) && [.camera, .iot, .printer, .nas, .switchDevice, .accessPoint].contains(d.kind) {
                add("web-http", .baixa, .exposure, T("Interface web sem HTTPS"),
                    T("%@ disponibiliza gestão por HTTP sem alternativa HTTPS.", name),
                    T("Ative HTTPS (se suportado) e altere as credenciais de fábrica."), d)
            }
        }

        let sensitive = online.filter { [.iot, .camera].contains($0.kind) }
        let computers = online.filter { [.computer, .server, .nas].contains($0.kind) }
        if !sensitive.isEmpty && !computers.isEmpty {
            add("segmentation-iot", .media, .segmentation, T("IoT e câmaras na mesma rede que computadores"),
                T("%ld equipamento(s) IoT/câmara partilham a sub-rede com %ld computador(es)/servidor(es): %@.",
                  sensitive.count, computers.count, sensitive.prefix(6).map { $0.displayName }.joined(separator: ", ")),
                T("Crie VLANs separadas (ex.: 30 IoT, 40 CCTV) com regras que impeçam o acesso à LAN principal."))
        }

        let unknown = online.filter { !$0.known && !$0.isSelf && !$0.isGateway }
        if !unknown.isEmpty {
            add("unconfirmed", .info, .behaviour, T("%ld equipamento(s) por confirmar", unknown.count),
                unknown.prefix(12).map { "\($0.displayName) (\($0.ip))" }.joined(separator: ", ") + (unknown.count > 12 ? "…" : ""),
                T("Confirme cada equipamento na lista de Dispositivos (\"Equipamento conhecido\"). Assim, os novos destacam-se."))
        }
        let randomMAC = online.filter { $0.vendor == OUIDatabase.privateLabel }
        if !randomMAC.isEmpty {
            add("random-mac", .info, .behaviour, T("%ld equipamento(s) com MAC privado", randomMAC.count),
                T("Telemóveis e portáteis modernos usam endereços MAC aleatórios por rede: %@.", randomMAC.prefix(8).map { $0.displayName }.joined(separator: ", ")),
                T("Normal em iOS/Android/Windows. Para inventário estável, identifique-os pelo nome."))
        }

        if let st = wifiStatus, st.powerOn, st.rssi != 0 {
            let sec = st.security.lowercased()
            if sec.contains("aberta") || sec.contains("open") || sec.contains("wep") || sec == "wpa pessoal" || sec == "wpa personal" {
                add("wifi-weak", .alta, .wifi, T("Rede Wi-Fi com segurança fraca"), T("A rede atual usa %@.", st.security),
                    T("Configure WPA2-AES ou, de preferência, WPA3 no router/APs."))
            } else if sec.contains("wpa2") && !sec.contains("wpa3") {
                add("wifi-wpa2", .info, .wifi, T("Wi-Fi em WPA2"), T("A rede atual usa %@.", st.security),
                    T("Se todos os equipamentos suportarem, passe para WPA3 ou modo de transição WPA2/WPA3."))
            }
            if st.rssi < -70 {
                add("wifi-signal", .baixa, .wifi, T("Sinal Wi-Fi fraco"), T("RSSI de %ld dBm neste Mac.", st.rssi),
                    T("Aproxime-se do AP, reposicione-o ou acrescente um AP cablado."))
            }
            if st.snr < 20 {
                add("wifi-snr", .baixa, .wifi, T("Relação sinal/ruído baixa"), T("SNR de %ld dB.", st.snr),
                    T("Mude de canal (ver separador Wi-Fi) ou afaste fontes de interferência."))
            }
        }
        let openNets = wifiNetworks.filter { $0.security == WiFiNames.security[0] && !$0.isCurrent }
        if !openNets.isEmpty {
            add("wifi-open-nearby", .info, .wifi, T("%ld rede(s) Wi-Fi abertas nas proximidades", openNets.count),
                openNets.prefix(6).map { $0.ssid.isEmpty ? T("(oculta)") : $0.ssid }.joined(separator: ", "),
                T("Evite ligar-se a redes abertas; desative a ligação automática a redes conhecidas abertas."))
        }
        return f.sorted { $0.severity < $1.severity }
    }

    static func score(_ f: [Finding]) -> Int {
        max(0, 100 - f.reduce(0) { $0 + $1.severity.weight })
    }
}
