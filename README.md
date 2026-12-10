# oLAN — análise, mapa e segurança da rede para macOS

Português (Portugal) e inglês · macOS 13 Ventura ou superior · Intel e Apple Silicon

## Abrir e correr no Xcode
1. Descompacte `oLAN.zip`.
2. Faça duplo clique em **oLAN.xcodeproj**.
3. Carregue em **⌘R**.

### Assinatura
O projeto assina com o mesmo certificado do oKanban: **"oKanban Local"** (no Porta-chaves).
Se o Xcode disser que não encontra o certificado: alvo oLAN ▸ Signing & Capabilities ▸ Signing Certificate ▸ escolha "oKanban Local" (ou "Sign to Run Locally" para testar).

### Sem Xcode
`bash oLAN/build.sh` cria `oLAN.app` (também assinado com "oKanban Local", se existir).

## Idioma
Definições ▸ Idioma: Igual ao sistema / Português (Portugal) / English. Aplica-se depois de reiniciar a app.

## Permissões pedidas pelo macOS
- **Rede local** — obrigatória para a descoberta.
- **Localização** — só para ver nomes (SSID) e BSSID das redes Wi-Fi.
- **Notificações** — alertas de equipamentos novos, falhas e quarentena.

## Ecrãs
| Secção | O quê |
|---|---|
| Painel | Resumo: online, novos, segurança, latência, Wi-Fi, tipos |
| Dispositivos | Tabela/cartões, fabricante pelo MAC, serviços, links de administração, SNMP, quarentena |
| Mapa da rede | Internet → router → switch (porta) → APs → clientes Wi-Fi (linha tracejada com a cor da rede) |
| Redes Wi-Fi | Por access point (cartões) e por rede SSID (tabelas) |
| Endereçamento IP | Ocupação da sub-rede, interfaces, VLANs |
| Consumo e auditoria | Iniciar/terminar auditoria; equipamentos por download/upload; IPs e domínios ordenáveis |
| Ligações no mundo | Mapa-múndi animado com as ligações do seu local a cada destino |
| Monitorização / Sinal Wi-Fi | Latência, perda, alertas; sinal, ruído e canais |
| Auditoria de segurança | Pontuação, 5 blocos, problemas por gravidade, comparação com a anterior, histórico |
| Quarentena | Vigiar / Isolar / Bloquear IPs, MACs ou domínios, com regras de alerta |

## Fontes de dados (Definições)
- **Controlador UniFi** (opcional): clientes por AP, SSID, sinal, consumo por equipamento, bloqueio automático. Palavra-passe no Porta-chaves.
- **NetFlow v5** (opcional): tráfego de toda a rede enviado pelo router para a porta UDP 2055 deste Mac.
- **Este Mac**: sempre disponível; sem NetFlow/controlador, o consumo e os destinos referem-se a este Mac.
- **Switch gerível (SNMP)**: porta física de cada equipamento e dedução dos clientes de cada AP.
- **ip-api.com** (pode desligar): país, cidade e organização dos destinos.
- **abuse.ch e Emerging Threats** (pode desligar): listas públicas de IPs maliciosos.

## Limites conhecidos
- SNMPv3 ainda não suportado.
- "Isolar" automático ainda não está disponível (o oLAN continua a vigiar e indica o que fazer).
- Sem controlador nem NetFlow, o Mac não vê o tráfego dos outros equipamentos.
- Outros controladores (TP-Link Omada, Aruba Instant On) ainda não estão integrados.

Dados em `~/Library/Application Support/oLAN/`.
