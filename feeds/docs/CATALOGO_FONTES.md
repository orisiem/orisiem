# ORI FEEDS — Estudo e curadoria do catálogo de fontes

**Versão:** 1.0.0 · **Data:** 27/12/2026 · **Projeto:** ORI SIEM
**Pacote:** `ori_feeds` · **Escopo:** catálogo de feeds de CTI

> Nomes de fontes aparecem neste documento e no catálogo como **atribuição e
> proveniência** — dado de origem, não marca do produto. O produto (ORI SIEM)
> permanece genérico; o catálogo é configuração versionada.

---

## 1. Método

1. Levantamento das fontes públicas, gratuitas ou com nível gratuito, usadas
   em CTI no Brasil e no mundo.
2. Ficha técnica de cada fonte: tipo de dado, formato, frequência de
   atualização, licença/termos, confiabilidade, tamanho típico e valor para o ORI.
3. Aplicação dos critérios de seleção (§3).
4. **Lista final enxuta**: uma fonte por classe de indicador, sem duplicar sinal.
5. Classificação em `pull` (coleta automática), `opt_in` (exige credencial) e
   `reference` (fonte oficial sem feed de IOC em formato máquina).
6. Registro do que ficou de fora e por quê (§7).

Legenda de confiabilidade (escala 1–5, usada também em `reliability`):

| Nota | Significado |
|---|---|
| 5 | Fonte oficial ou referência mundial; precisão histórica muito alta |
| 4 | Fonte consolidada, curadoria reconhecida, falso positivo baixo |
| 3 | Fonte útil com curadoria heterogênea ou agregação de terceiros |
| 2 | Sinal fraco / alto ruído |
| 1 | Não recomendada |

---

## 2. Fichas técnicas das fontes — BRASIL

### 2.1 CERT.br / NIC.br — `certbr` (modo `reference`)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Avisos de segurança, estatísticas de incidentes, notificações de rede, guias, dados de honeypots |
| Formato | HTML, PDF, boletins; **não** publica feed de IOC em CSV/JSON/STIX |
| Frequência | Contínua (avisos) e mensal/anual (estatísticas) |
| Licença / termos | Conteúdo institucional público; uso com atribuição |
| Confiabilidade | 5 (referência nacional) |
| Tamanho típico | Páginas e PDFs (KB); sem massa de dados de IOC |
| Valor para o ORI | Atribuição, referência do analista, canal de notificação e contato; enriquecimento de contexto sobre incidentes no Brasil |

**Decisão:** `reference`. Não há feed de indicadores em formato máquina.
Registrado em `ori_feed_sources` com atribuição e licença; o conector está pronto
para o dia em que a fonte publicar feed.

### 2.2 CTIR Gov (GSI/PR) — `ctir_gov` (modo `reference`)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Alertas de incidentes em redes governamentais, recomendações, boletins |
| Formato | HTML/PDF; distribuição de alertas restrita a órgãos participantes |
| Frequência | Sob demanda (conforme incidente) |
| Licença / termos | Conteúdo institucional público; uso com atribuição |
| Confiabilidade | 5 |
| Tamanho típico | Documentos pontuais (KB) |
| Valor para o ORI | Contexto de ameaças contra o setor público brasileiro; referência para resposta a incidentes em ambiente gov |

**Decisão:** `reference`. Distribuição restrita a constituintes — não é feed público.

### 2.3 CAIS/RNP — `cais_rnp` (modo `reference`)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Alertas, estatísticas de incidentes e avisos na rede acadêmica brasileira (RNP) |
| Formato | HTML, boletins; sem feed de IOC em formato máquina |
| Frequência | Conforme incidente / periódica |
| Licença / termos | Conteúdo institucional público; uso com atribuição |
| Confiabilidade | 5 |
| Tamanho típico | Documentos pontuais (KB) |
| Valor para o ORI | Contexto acadêmico/educacional; referência e contato institucional |

**Decisão:** `reference`.

### 2.4 Serpro — `serpro` (modo `reference`)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Avisos, guias de segurança, boas práticas e notas de infraestrutura |
| Formato | HTML/PDF; não há feed público de CTI aplicável |
| Frequência | Esporádica |
| Licença / termos | Conteúdo institucional público; uso com atribuição |
| Confiabilidade | 4 |
| Tamanho típico | Documentos pontuais (KB) |
| Valor para o ORI | Referência de boas práticas e de infraestrutura pública; atribuição |

**Decisão:** `reference`. Nenhum feed de indicadores foi identificado.

### 2.5 Registro.br / NIC.br — `registro_br` (modo `reference`)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Dados de domínio `.br`: titular, servidores DNS, status, datas |
| Formato | Consulta whois/DNS sob demanda |
| Frequência | Tempo real por consulta |
| Licença / termos | Termos de consulta do Registro.br |
| Confiabilidade | 5 |
| Tamanho típico | Resposta por domínio (KB) |
| Valor para o ORI | Enriquecimento de domínio `.br` em investigação; validação de legitimidade |

**Decisão:** `reference`. É consulta sob demanda, não feed em massa — e o volume
de zone files `.br` completos seria desproporcional ao valor como indicador.

### 2.6 LACNIC — `lacnic` (modo `reference`)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | WhoIs de ASN e blocos IP da região da América Latina e Caribe |
| Formato | Consulta whois/RDAP sob demanda |
| Frequência | Tempo real por consulta |
| Licença / termos | Termos de consulta de registro do LACNIC |
| Confiabilidade | 5 |
| Tamanho típico | Resposta por objeto (KB) |
| Valor para o ORI | Enriquecimento de ASN/bloco IP regional; atribuição de rede |

**Decisão:** `reference`. Consulta pontual pelo módulo CTI, não ingestão.

### 2.7 Outras fontes brasileiras avaliadas (sem feed de IOC)

| Fonte | O que oferece | Por que não entrou como `pull` |
|---|---|---|
| NIC.br — Núcleo de Honeypots | Estatísticas agregadas de portas e ataques observados | Dados agregados/estatísticos, não indicadores acionáveis em formato máquina |
| Cetic.br | Indicadores de uso de TIC, pesquisas | Estatística socioeconômica, não CTI |
| RNP (portal institucional) | Avisos e documentos de segurança | Sem feed de IOC; o canal de incidentes é o CAIS/RNP (já registrado) |
| CERTs setoriais / CERT privados brasileiros | Avisos internos de constituintes | Distribuição restrita; sem publicação aberta de IOC |
| Listas comunitárias brasileiras de bloqueio | Domínios/IPs agregados | Sem proveniência rastreável nem licença clara; falso positivo alto |

**Conclusão do bloco Brasil:** não foi identificada, entre as fontes oficiais
brasileiras, nenhuma que publique **feed público de IOC em formato máquina com
licença de uso local**. Todas entram como `reference` — atribuição, referência do
analista e canal de notificação — e não como download automático. Essa é uma
limitação real do ecossistema, não do produto.

---

## 3. Critérios de seleção

| Critério | Exigência para entrar como `pull` |
|---|---|
| **Licença/termos** | Permite uso local do indicador; `redistribute=False` quando restrito |
| **Atualização** | ≤ 24 h para IOC perecível (URL, IP, phishing); ≤ 30 dias para CVE/hash |
| **Formato** | Máquina, estável, documentado, sem login obrigatório (ou nível gratuito) |
| **Precisão** | Taxa de falso positivo conhecida e compatível com o tipo |
| **Custo de disco** | Bytes por indicador útil; preferência por listas enxutas e de alta precisão |
| **Não duplicação** | **Uma fonte por classe de indicador**; a segunda só entra se trouxer sinal diferente |
| **Valor operacional** | Uso direto em detecção, correlação ou supressão de ruído no ORI |
| **Proveniência** | Origem rastreável, com organização responsável identificável |

Regra prática: **cada feed novo precisa justificar uma classe que nenhum outro
feed já cobre melhor.** Empate em classe → fica o de maior precisão por byte.

---

## 4. Fichas técnicas — MUNDO

### 4.1 Vulnerabilidades

#### CISA KEV — `cisa_kev` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | CVE com exploração ativa confirmada, vendor/produto, data de inclusão |
| Formato | JSON (`vulnerabilities[]`) |
| Frequência | Diária (com atualizações ao longo do dia) |
| Licença / termos | Domínio público (obra do governo dos EUA) |
| Confiabilidade | 5 |
| Tamanho típico | ~300 KB; ~1.200–1.500 CVEs |
| Valor para o ORI | **Máximo por byte**: exploração confirmada em campo, não teórica. Base para priorização de remediação |
| TTL / teto | 3650 dias / 8 MB |

#### NVD CVE API 2.0 — `nvd_cve` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | CVE, descrição, CVSS (v3.1), CWE, referências |
| Formato | JSON, consulta com janela `lastModStartDate`/`lastModEndDate` |
| Frequência | A cada ~2 h (NVD) — coletado por janela delta de 3 dias |
| Licença / termos | Domínio público (NIST) |
| Confiabilidade | 5 |
| Tamanho típico | Delta de 3 dias: 1–5 MB. Catálogo completo: > 250 MB |
| Valor para o ORI | Catálogo canônico de vulnerabilidades e severidade; correlação com KEV/EPSS |
| TTL / teto | 30 dias / 20 MB |

> A janela delta é o que mantém o feed barato: baixar o histórico inteiro a cada
> execução violaria o orçamento de disco e os termos de uso da API.

#### FIRST EPSS — `first_epss` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Score EPSS (probabilidade de exploração em 30 dias) e percentil por CVE |
| Formato | CSV comprimido (`.csv.gz`) |
| Frequência | Diária |
| Licença / termos | Uso livre com atribuição (FIRST) |
| Confiabilidade | 4 |
| Tamanho típico | ~10 MB comprimido; ~250 mil linhas |
| Valor para o ORI | Único na classe: ordena a fila de remediação por risco real de exploração |
| TTL / teto | 7 dias / 8 MB |

### 4.2 Malware, C2 e URL maliciosa (abuse.ch)

#### URLhaus — `urlhaus_recent` (pull, habilitado, requer chave)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | URLs de distribuição de malware, status, ameaça, tags |
| Formato | CSV (`csv_recent`) |
| Frequência | Contínua (minutos) |
| Licença / termos | CC0 / uso livre com atribuição ao abuse.ch |
| Confiabilidade | 5 |
| Tamanho típico | ~2 MB; ~10 mil URLs recentes |
| Valor para o ORI | Detecção de download de malware em tempo quase real; tags de família |
| TTL / teto | 3 dias / 12 MB |

#### ThreatFox — `threatfox_recent` (pull, habilitado, requer chave)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | IOC multiformato (IP:porta, domínio, URL, MD5, SHA-256) com família de malware e tipo de ameaça |
| Formato | CSV (`export/csv/recent`) |
| Frequência | Contínua |
| Licença / termos | CC0 / uso livre com atribuição ao abuse.ch |
| Confiabilidade | 4 |
| Tamanho típico | ~1 MB; milhares de IOCs recentes |
| Valor para o ORI | Cobertura multiformato com contexto de família — alimenta correlação por campanha |
| TTL / teto | 7 dias / 10 MB |

#### Feodo Tracker — `feodo_c2` (pull, habilitado, requer chave)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | IPs de C2 de botnet ativos (Emotet, QakBot, Dridex, BazarLoader) |
| Formato | Texto (um IP por linha) |
| Frequência | A cada ~5 minutos |
| Licença / termos | CC0 / uso livre com atribuição ao abuse.ch |
| Confiabilidade | 5 |
| Tamanho típico | ~5 KB; ~100 IPs |
| Valor para o ORI | **Maior precisão por byte do catálogo**: lista minúscula, altíssimo sinal |
| TTL / teto | 5 dias / 1 MB |

#### abuse.ch SSL Blacklist — `sslbl_ja3` (pull, habilitado, requer chave)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Fingerprints JA3 de malware, com IP/porta de destino e rótulo de família |
| Formato | CSV (`sslblacklist.csv`) |
| Frequência | Horária |
| Licença / termos | CC0 / uso livre com atribuição ao abuse.ch |
| Confiabilidade | 5 |
| Tamanho típico | ~500 KB; centenas de JA3 |
| Valor para o ORI | **Único na classe JA3**: detecta C2 mesmo com IP rotativo |
| TTL / teto | 30 dias / 4 MB |

#### MalwareBazaar — `malwarebazaar` (opt_in, desabilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Hashes (MD5/SHA-256), assinatura, família, metadados de amostras |
| Formato | API JSON (POST) — não é arquivo de feed |
| Frequência | Contínua, por consulta |
| Licença / termos | Uso livre com atribuição; download de amostras é restrito |
| Confiabilidade | 5 |
| Tamanho típico | Resposta por consulta (KB); dump completo é inviável |
| Valor para o ORI | Enriquecimento de hash e identificação de família |
| Decisão | `opt_in` — é API de consulta, não feed em massa; coleta automática não implementada |

### 4.3 Phishing

#### OpenPhish — `openphish` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | URLs de phishing ativas |
| Formato | Texto (uma URL por linha) |
| Frequência | A cada ~5 minutos |
| Licença / termos | Uso livre com atribuição (feed público OpenPhish) |
| Confiabilidade | 4 |
| Tamanho típico | ~100 KB; ~500 URLs |
| Valor para o ORI | Phishing em tempo quase real, sem chave de API |
| TTL / teto | 1 dia / 2 MB |

#### Phishing Army — `phishing_army` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Domínios e URLs de phishing agregados de várias listas |
| Formato | Texto (`phishing_army_blocklist_extended.txt`) |
| Frequência | Horária |
| Licença / termos | Uso livre com atribuição (projeto comunitário) |
| Confiabilidade | 3 |
| Tamanho típico | 10–20 MB; ~200 mil domínios |
| Valor para o ORI | Cobertura complementar à OpenPhish; bloqueio de DNS/proxy |
| TTL / teto | 3 dias / 25 MB |

#### PhishTank — `phishtank` (opt_in, desabilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | URLs de phishing verificadas pela comunidade, com alvo |
| Formato | CSV (`online-valid.csv`) |
| Frequência | Horária |
| Licença / termos | Termos PhishTank; requer app key |
| Confiabilidade | 4 |
| Tamanho típico | ~5 MB |
| Valor para o ORI | Alternativa/complemento à OpenPhish com verificação humana |
| Decisão | `opt_in` — exige app key; a classe já é coberta por OpenPhish + Phishing Army |

### 4.4 Rede e roteamento

#### Spamhaus DROP — `spamhaus_drop` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Netblocks (CIDR) sob controle de spammers/cibercriminosos, com anotação SBL |
| Formato | Texto (`drop.txt`, campos separados por `;`) |
| Frequência | Diária |
| Licença / termos | Uso livre para bloqueio; **vedada redistribuição comercial** |
| Confiabilidade | 5 |
| Tamanho típico | ~40 KB; ~1.500 CIDRs |
| Valor para o ORI | Referência mundial para bloqueio de rede; lista pequena e estável |
| TTL / teto | 2 dias / 2 MB |

#### Team Cymru Fullbogons — `cymru_bogons` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Prefixos IPv4 que não deveriam ser roteados (bogons completos) |
| Formato | Texto (um CIDR por linha) |
| Frequência | Diária |
| Licença / termos | Uso livre com atribuição (Team Cymru) |
| Confiabilidade | 5 |
| Tamanho típico | ~1,5 MB; centenas de milhares de prefixos |
| Valor para o ORI | **Supressão de ruído**: descarta tráfego/indicador sem rota válida antes da correlação |
| TTL / teto | 7 dias / 3 MB |

### 4.5 Reputação de IP

#### Emerging Threats compromised-ips — `et_compromised` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | IPs de hosts comprometidos confirmados |
| Formato | Texto (um IP por linha) |
| Frequência | Diária |
| Licença / termos | Uso livre (Emerging Threats Open Rules) |
| Confiabilidade | 4 |
| Tamanho típico | ~300 KB |
| Valor para o ORI | Complementa o Feodo em hosts infectados (não só C2) |
| TTL / teto | 5 dias / 2 MB |

#### SANS ISC / DShield — `dshield_block` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Top IPs/blocos atacantes observados pelo DShield |
| Formato | Texto (`block.txt`, campos separados por tabulação) |
| Frequência | Diária |
| Licença / termos | Uso livre com atribuição (SANS ISC) |
| Confiabilidade | 3 |
| Tamanho típico | ~30 KB; ~500 entradas |
| Valor para o ORI | Lista curta de atacantes mais ativos; bom custo/benefício |
| TTL / teto | 2 dias / 1 MB |

#### GreyNoise — `greynoise` (opt_in, desabilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Classificação de IP (ruído benigno vs. ator malicioso), RIOT/NOISE |
| Formato | API JSON por IP |
| Frequência | Consulta em tempo real |
| Licença / termos | Termos GreyNoise; requer chave |
| Confiabilidade | 4 |
| Tamanho típico | Resposta por IP (KB) |
| Valor para o ORI | **Redução de falso positivo** em alertas de IP |
| Decisão | `opt_in` — lookup por objeto, não feed; consumir pelo CTI |

#### Shadowserver — `shadowserver` (opt_in, desabilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Relatórios de rede: hosts infectados, serviços expostos, sinkholes, por ASN/rede |
| Formato | CSV por relatório, via FTP autenticado |
| Frequência | Diária/semanal por relatório |
| Licença / termos | Acesso restrito a membros/constituintes por credencial |
| Confiabilidade | 5 |
| Tamanho típico | 1–30 MB por relatório |
| Valor para o ORI | Visão de rede muito precisa (dados de sensores globais) |
| Decisão | `opt_in` — credencial e formato variável por relatório |

### 4.6 OSINT multiformato (MISP/STIX)

#### CIRCL MISP OSINT — `circl_misp_osint` (pull, habilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Eventos MISP com atributos (IP, domínio, URL, hash, e-mail, JA3) e tags |
| Formato | Feed MISP em diretório (`manifest.json` + eventos JSON) |
| Frequência | Contínua |
| Licença / termos | CC BY 4.0 / uso livre com atribuição |
| Confiabilidade | 4 |
| Tamanho típico | Manifest pequeno; cada evento 100 KB–5 MB |
| Valor para o ORI | Feed MISP de referência, curado; coleta limitada aos N eventos mais recentes (`max_events=40`) |
| TTL / teto | 30 dias / 40 MB |

#### DigitalSide Threat-Intel — `digitalside_misp` (pull, **desabilitado**)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Eventos MISP com IOCs próprios (URLs, hashes, domínios) |
| Formato | Feed MISP em diretório |
| Frequência | Diária |
| Licença / termos | Uso condicionado declarado pela fonte (restrição não comercial) |
| Confiabilidade | 3 |
| Tamanho típico | Dezenas de MB acumulados |
| Valor para o ORI | Complementa o CIRCL com curadoria independente |
| Decisão | `pull` porém **desabilitado**: a licença precisa de revisão jurídica antes de habilitar |

#### MISP / TAXII 2.1 — `misp_taxii` (opt_in, desabilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Objetos STIX 2.1 (indicators, observed-data) de instância MISP própria ou comunitária |
| Formato | TAXII 2.1 (`/taxii2/`, coleções, paginação por `next`) |
| Frequência | Conforme a instância |
| Licença / termos | Definida pela instância de origem |
| Confiabilidade | 4 |
| Tamanho típico | Variável (lotes de até 16 MB por página) |
| Valor para o ORI | Canal de compartilhamento interno/parceiro (ISAC, CERT) |
| Decisão | `opt_in` — template; exige URL, `api_root`, `collection_id` e token |

#### AlienVault OTX — `otx_pulses` (opt_in, desabilitado)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Pulses assinados com indicadores e contexto de campanha |
| Formato | API JSON (`pulses/subscribed`) |
| Frequência | Contínua, por consulta |
| Licença / termos | Termos OTX; requer conta gratuita e chave |
| Confiabilidade | 3 |
| Tamanho típico | 50 pulses ≈ 1–5 MB |
| Valor para o ORI | Contexto de campanha e enriquecimento |
| Decisão | `opt_in` — curadoria heterogênea, exige chave |

### 4.7 Referência mundial (consulta, não feed)

#### VirusTotal — `virustotal` (reference)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Reputação e detecções por hash/IP/domínio/URL, relações |
| Formato | API JSON v3 |
| Frequência | Consulta sob demanda |
| Licença / termos | Termos e cota próprios (gratuito/comercial) |
| Confiabilidade | 4 |
| Tamanho típico | Resposta por objeto (KB) |
| Valor para o ORI | Enriquecimento profundo por objeto |
| Decisão | `reference` — lookup com cota, não ingestão |

#### Google Safe Browsing — `safe_browsing` (reference)

| Campo | Conteúdo |
|---|---|
| Tipo de dado | Classificação de URL contra listas de phishing/malware |
| Formato | API JSON; requer chave |
| Frequência | Consulta sob demanda |
| Licença / termos | Termos da API |
| Confiabilidade | 5 |
| Tamanho típico | Resposta por URL (KB) |
| Valor para o ORI | Excelente cobertura de phishing em consulta pontual |
| Decisão | `reference` — lookup, não feed local |

---

## 5. Lista final enxuta — 29 fontes

**15 `pull` (14 habilitadas + 1 desabilitada) · 6 `opt_in` · 8 `reference`**

### 5.1 `pull` habilitadas (14)

| # | Feed | Fonte | Classe | Formato | Freq. | Licença | Confiab. | Tam. típico | TTL | Teto |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `cisa_kev` | CISA KEV | vuln. explorada | JSON | diária | domínio público | 5 | 300 KB | 3650 d | 8 MB |
| 2 | `nvd_cve` | NVD CVE 2.0 | vuln. + CVSS | JSON delta | 2 h | domínio público | 5 | 1–5 MB | 30 d | 20 MB |
| 3 | `first_epss` | FIRST EPSS | prob. exploração | CSV.gz | diária | uso livre c/ atrib. | 4 | ~10 MB | 7 d | 8 MB |
| 4 | `urlhaus_recent` | URLhaus | URL maliciosa | CSV | contínua | CC0 | 5 | ~2 MB | 3 d | 12 MB |
| 5 | `threatfox_recent` | ThreatFox | IOC multiformato | CSV | contínua | CC0 | 4 | ~1 MB | 7 d | 10 MB |
| 6 | `feodo_c2` | Feodo Tracker | C2 de botnet | texto | 5 min | CC0 | 5 | ~5 KB | 5 d | 1 MB |
| 7 | `sslbl_ja3` | abuse.ch SSLBL | JA3/C2 | CSV | horária | CC0 | 5 | ~500 KB | 30 d | 4 MB |
| 8 | `openphish` | OpenPhish | phishing | texto | 5 min | uso livre | 4 | ~100 KB | 1 d | 2 MB |
| 9 | `phishing_army` | Phishing Army | phishing | texto | horária | uso livre | 3 | 10–20 MB | 3 d | 25 MB |
| 10 | `spamhaus_drop` | Spamhaus DROP | netblock | texto | diária | uso p/ bloqueio | 5 | ~40 KB | 2 d | 2 MB |
| 11 | `cymru_bogons` | Team Cymru | netblock | texto | diária | uso livre | 5 | ~1,5 MB | 7 d | 3 MB |
| 12 | `et_compromised` | ET compromised-ips | IP comprometido | texto | diária | uso livre | 4 | ~300 KB | 5 d | 2 MB |
| 13 | `dshield_block` | SANS ISC/DShield | IP atacante | texto | diária | uso livre | 3 | ~30 KB | 2 d | 1 MB |
| 14 | `circl_misp_osint` | CIRCL MISP OSINT | IOC OSINT | MISP feed | contínua | CC BY 4.0 | 4 | eventos 100 KB–5 MB | 30 d | 40 MB |

### 5.2 `pull` desabilitada (1)

| # | Feed | Fonte | Classe | Motivo de estar desabilitada |
|---|---|---|---|---|
| 15 | `digitalside_misp` | DigitalSide | IOC OSINT | Licença restritiva declarada pela fonte — revisão jurídica antes de habilitar |

### 5.3 `opt_in` (6)

| # | Feed | Fonte | Classe | Requisito |
|---|---|---|---|---|
| 16 | `malwarebazaar` | MalwareBazaar | hash/malware | API POST; chave abuse.ch |
| 17 | `otx_pulses` | AlienVault OTX | IOC/campanha | Chave OTX |
| 18 | `phishtank` | PhishTank | phishing | App key |
| 19 | `greynoise` | GreyNoise | reputação de IP | Chave; lookup por IP |
| 20 | `shadowserver` | Shadowserver | relatórios de rede | Credencial de membro; FTP |
| 21 | `misp_taxii` | MISP/TAXII 2.1 | IOC (STIX) | Template; token e coleção |

### 5.4 `reference` (8)

| # | Feed | Fonte | Classe | Papel |
|---|---|---|---|---|
| 22 | `certbr` | CERT.br/NIC.br | referência BR | Avisos, estatísticas, canal de notificação |
| 23 | `ctir_gov` | CTIR Gov | referência BR | Alertas gov (distribuição restrita) |
| 24 | `cais_rnp` | CAIS/RNP | referência BR | Rede acadêmica |
| 25 | `serpro` | Serpro | referência BR | Guias e boas práticas |
| 26 | `registro_br` | Registro.br | referência BR | Enriquecimento de domínio `.br` |
| 27 | `lacnic` | LACNIC | referência BR | Enriquecimento de ASN/IP regional |
| 28 | `virustotal` | VirusTotal | referência mundo | Enriquecimento por objeto |
| 29 | `safe_browsing` | Google Safe Browsing | referência mundo | Classificação de URL |

---

## 6. Justificativa individual — fontes ESCOLHIDAS

| Feed | Justificativa |
|---|---|
| `cisa_kev` | Único catálogo de **exploração ativa confirmada**; ~1.200 CVEs em 300 KB. Melhor relação valor/byte do catálogo e base de priorização de remediação. |
| `nvd_cve` | Fonte **canônica** de CVE e CVSS; complementa o KEV com severidade. A janela delta de 3 dias mantém o custo em MB, não em centenas de MB. |
| `first_epss` | **Único na classe** de probabilidade de exploração; transforma a lista de CVEs em fila ordenada por risco. |
| `urlhaus_recent` | Maior base pública de **URLs de distribuição de malware** em tempo quase real, com tags de família. |
| `threatfox_recent` | Cobre **IP/domínio/URL/hash** com contexto de família de malware — a espinha dorsal da correlação por campanha. |
| `feodo_c2` | Lista de ~100 IPs de C2 com precisão altíssima; custo de disco praticamente nulo (1 MB de teto). |
| `sslbl_ja3` | **Único na classe JA3**; detecta C2 mesmo quando o IP gira, o que IP puro não resolve. |
| `openphish` | Phishing em tempo quase real **sem chave de API**; TTL de 1 dia reflete a vida curta das páginas. |
| `phishing_army` | Complementa a OpenPhish com **cobertura agregada** (domínios e URLs), útil para bloqueio em DNS/proxy. |
| `spamhaus_drop` | **Referência mundial** de netblocks criminosos; ~1.500 CIDRs em 40 KB. |
| `cymru_bogons` | Não é ameaça, é **supressão de ruído**: elimina prefixos sem rota válida antes da correlação. |
| `et_compromised` | Cobre **hosts comprometidos** (não só C2), fechando a lacuna deixada pelo Feodo. |
| `dshield_block` | Lista curta de **atacantes mais ativos**; barato e complementar à reputação de IP. |
| `circl_misp_osint` | Feed **MISP curado de referência**, com atributos e tags; coleta limitada a `max_events=40` para caber no orçamento. |
| `digitalside_misp` | Curadoria independente reconhecida; **habilitada como `pull` porém desligada** por licença restritiva — entra quando a revisão jurídica autorizar. |
| `malwarebazaar` | Enriquecimento de **hash e família** de altíssima qualidade; `opt_in` porque é API de consulta, não feed em massa. |
| `otx_pulses` | Contexto de **campanha** útil ao analista; `opt_in` por exigir chave e ter curadoria heterogênea. |
| `phishtank` | Phishing **verificado por humanos**; `opt_in` por exigir app key e ter classe já coberta. |
| `greynoise` | Reduz **falso positivo** em alertas de IP; `opt_in` porque é lookup por objeto. |
| `shadowserver` | Dados de sensor de altíssima precisão; `opt_in` por credencial e formato variável. |
| `misp_taxii` | Canal de **compartilhamento interno/parceiro** em STIX 2.1; conector pronto, `opt_in` como template. |
| `certbr` | **Referência nacional** obrigatória em atribuição e contexto; sem feed de IOC em formato máquina. |
| `ctir_gov` | Contexto de ameaças ao **setor público**; distribuição restrita a constituintes. |
| `cais_rnp` | Contexto da **rede acadêmica** brasileira; canal de notificação. |
| `serpro` | Referência de **boas práticas** e infraestrutura pública; atribuição. |
| `registro_br` | **Enriquecimento de domínio `.br`** sob demanda — não é indicador de ameaça. |
| `lacnic` | **Enriquecimento de ASN/IP** da região; consulta pontual. |
| `virustotal` | Enriquecimento **profundo por objeto**; cota e termos impedem ingestão. |
| `safe_browsing` | Cobertura excelente de **phishing por consulta**; é API, não feed local. |

---

## 7. Justificativa individual — fontes DEIXADAS DE FORA

| Fonte | Classe | Por que ficou de fora |
|---|---|---|
| CVEProject `cvelistV5` (GitHub) | vuln. | Histórico completo passa de 1 GB; o delta do NVD cobre a mesma informação |
| Feodo Tracker full blocklist / agregadas | C2 | Duplica `feodo_c2` com mais ruído e mais bytes |
| URLhaus full / `csv_online` | URL | `csv_recent` já concentra o sinal vivo; export completo é histórico infinito |
| ThreatFox full export | IOC | Idem: export completo contraria a política de "só indicadores vivos" |
| IPsum (stamparm) | IP | Agregação de terceiros; duplica Spamhaus/ET/DShield sem proveniência melhor |
| The Block List Project | phishing | Redundante com Phishing Army |
| Botvrij.eu | IOC | Duplica CIRCL MISP com curadoria menor |
| abuse.ch MalwareBazaar dump | hash | Amostras/hashes em massa: custo alto, valor difuso |
| Spamhaus DROPv6 / EDROP | netblock | Classe já coberta; IPv6 pode ser reavaliado em versão futura |
| Tor exit nodes | reputação | Não é ameaça por si só; ruído alto |
| Google Safe Browsing (como `pull`) | phishing | É API de consulta, não feed — por isso ficou como `reference` |
| VirusTotal (como `pull`) | reputação | Cota e termos; lookup no CTI — por isso `reference` |
| Shodan / Censys | infraestrutura | Comercial, não feed de IOC |
| Feeds comerciais de phishing (PhishLabs e similares) | phishing | Restritos/licenciados |
| Listas genéricas de "bad reputation" (hosts files) | IP/domínio | Falso positivo alto, sem proveniência rastreável |
| CERTs estrangeiros (JPCERT, CERT-EU, NCSC) | avisos | Publicam avisos, não feeds de IOC em formato máquina |
| Zone files `.br` completos | domínio | Volume gigantesco e não é indicador de ameaça |
| NIC.br — Núcleo de Honeypots | estatística | Dados agregados, não indicadores acionáveis |
| Cetic.br | estatística | Pesquisa socioeconômica de TIC, não CTI |
| Listas comunitárias brasileiras de bloqueio | IP/domínio | Sem proveniência nem licença claras; falso positivo alto |

**Critério de exclusão aplicado:** (a) duplica classe já coberta; (b) formato de
consulta em vez de feed; (c) licença restritiva ou comercial; (d) volume
desproporcional ao valor; (e) ausência de proveniência rastreável.

---

## 8. Justificativa por classe de indicador

| Classe | Fontes | Por que não há redundância |
|---|---|---|
| Vulnerabilidade explorada | CISA KEV | Sinal único: exploração confirmada |
| Vulnerabilidade + severidade | NVD CVE | Catálogo canônico; sinal diferente do KEV |
| Probabilidade de exploração | FIRST EPSS | Único na classe |
| URL maliciosa | URLhaus | Melhor volume + tags |
| IOC multiformato | ThreatFox | Cobre 5 tipos com família de malware |
| C2 de botnet | Feodo Tracker | Lista mínima, precisão máxima |
| JA3/C2 | SSLBL | Único na classe |
| Phishing | OpenPhish + Phishing Army | Tempo real + cobertura agregada |
| Netblock criminoso | Spamhaus DROP | Referência mundial |
| Supressão de ruído | Team Cymru Fullbogons | Função distinta: não é ameaça, é filtro |
| IP comprometido | ET compromised-ips | Complementa C2 com hosts infectados |
| IP atacante | DShield | Lista curta e barata |
| OSINT multiformato | CIRCL MISP | Curadoria de referência |
| Referência institucional BR | 6 fontes `reference` | Contexto, atribuição e canal de notificação |
| Consulta por objeto | VirusTotal, Safe Browsing | Enriquecimento, não ingestão |

---

## 9. Orçamento de disco do catálogo

| Bloco | Feeds | Soma dos tetos |
|---|---|---|
| Vulnerabilidades | `cisa_kev`, `nvd_cve`, `first_epss` | 36 MB |
| Malware/C2 | `urlhaus_recent`, `threatfox_recent`, `feodo_c2`, `sslbl_ja3` | 27 MB |
| Phishing | `openphish`, `phishing_army` | 27 MB |
| Rede | `spamhaus_drop`, `cymru_bogons` | 5 MB |
| Reputação de IP | `et_compromised`, `dshield_block` | 3 MB |
| OSINT MISP | `circl_misp_osint` | 40 MB |
| **Total habilitado** | **14 feeds** | **138 MB** |

- Orçamento padrão: **500 MB** (≈ 3,6× o teto somado dos feeds habilitados).
- Uso típico em regime estável: **120–170 MB**.
- `digitalside_misp` (desabilitado) acrescentaria 20 MB; os 6 `opt_in` somam 126 MB
  se todos forem ativados — ainda dentro do orçamento de 500 MB.
- A poda por valor (`priority*3 + reliability*2`) preserva primeiro KEV, Feodo,
  URLhaus e SSLBL, que são as fontes de maior valor por byte.

---

## 10. Conformidade e atribuição

- Todo indicador gravado carrega `of_source`, `of_source_url` e `of_license`
  (proveniência por registro), além do registro da fonte em `ori_feed_sources`.
- Fontes com `redistribute=False` (OpenPhish, Phishing Army, Spamhaus, DigitalSide,
  PhishTank, OTX, GreyNoise, Shadowserver, MISP/TAXII, VirusTotal, Safe Browsing)
  **não têm seus dados redistribuídos** pelo ORI; o uso é local.
- Fontes CC0/domínio público (abuse.ch, CISA, NIST, Team Cymru, ET, DShield)
  permitem uso com atribuição preservada.
- Nenhum dado é baixado das fontes em modo `reference`; elas existem para
  atribuição, referência e encaminhamento de notificações.
- URLs marcadas `verified=False` no catálogo (`first_epss`, `phishing_army`,
  `dshield_block`, `circl_misp_osint`, `digitalside_misp` e os `opt_in`) devem ser
  reconferidas com `python -m ori_feeds validate` antes do uso em produção.

---

## 11. Changelog do catálogo

**1.0.0 — 27/12/2026**
- Levantamento e curadoria de 29 fontes (15 `pull`, 6 `opt_in`, 8 `reference`).
- 14 feeds habilitados por padrão, teto somado de 138 MB, orçamento padrão de 500 MB.
- Fontes brasileiras oficiais (CERT.br/NIC.br, CTIR Gov, CAIS/RNP, Serpro,
  Registro.br, LACNIC) registradas como `reference` com justificativa documentada.
- 20 fontes avaliadas e excluídas, com motivo registrado (§7).