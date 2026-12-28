"""Catálogo curado de fontes do ORI FEEDS.

`mode`:
  pull      -> coleta automática habilitada (respeita licença e termos)
  opt_in    -> exige credencial/registro; habilitar manualmente
  reference -> fonte oficial/relevante sem feed público de IOC em formato
               máquina; registrada para atribuição, referência do analista
               e contato. Nunca é baixada.

`verified`: True quando a URL/estrutura foi conferida contra a fonte.
            Use `ori-feeds validate` para reconferir online.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

MB = 1024 * 1024


@dataclass(frozen=True)
class FeedMeta:
    feed_id: str
    name: str
    org: str
    country: str            # BR | US | CH | EU | GLOBAL
    category: str           # vuln | malware | phishing | c2 | netblock | reputation | mixed
    url: str
    fmt: str                # text | csv | json | misp | stix | taxii
    parser: dict[str, Any] = field(default_factory=dict)
    license: str = "ver termos da fonte"
    terms_url: str = ""
    redistribute: bool = False
    reliability: int = 3    # 1..5 (precisão histórica)
    priority: int = 3       # 1..5 (valor para o ORI; usado na poda)
    confidence: int = 70    # confiança base do feed (0..100)
    severity: str = ""      # severidade base; vazio => derivada da confiança
    ttl_days: int = 7       # TTL padrão dos indicadores
    max_bytes: int = 8 * MB # teto de disco por feed
    enabled: bool = False
    requires_key: bool = False
    auth_header: str = ""
    mode: str = "pull"
    notes: str = ""
    verified: bool = True


def _f(**kw: Any) -> FeedMeta:
    return FeedMeta(**kw)


FEEDS: dict[str, FeedMeta] = {}


def _add(meta: FeedMeta) -> None:
    FEEDS[meta.feed_id] = meta


# --------------------------------------------------------------------------
# 1. VULNERABILIDADES
# --------------------------------------------------------------------------
_add(_f(
    feed_id="cisa_kev",
    name="CISA Known Exploited Vulnerabilities",
    org="CISA (EUA)",
    country="US",
    category="vuln",
    url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    fmt="json",
    parser={
        "items_path": "vulnerabilities",
        "value_path": "cveID",
        "itype": "cve",
        "tags_paths": ["vendorProject", "product"],
        "ttl_days": 3650,
        "confidence": 95,
        "severity": "high",
    },
    license="Domínio público (obra do governo dos EUA)",
    terms_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    redistribute=True,
    reliability=5, priority=5, confidence=95, severity="high", ttl_days=3650,
    max_bytes=8 * MB, enabled=True,
    notes="Exploração ativa confirmada. Sinal de maior valor por byte do catálogo.",
))

_add(_f(
    feed_id="nvd_cve",
    name="NVD CVE API 2.0 (janela incremental)",
    org="NIST / NVD (EUA)",
    country="US",
    category="vuln",
    url=("https://services.nvd.nist.gov/rest/json/cves/2.0"
         "?lastModStartDate={start}&lastModEndDate={end}"),
    fmt="json",
    parser={
        "items_path": "vulnerabilities[].cve",
        "value_path": "id",
        "itype": "cve",
        "severity_path": "metrics.cvssMetricV31.cvssData.baseSeverity",
        "ttl_days": 30,
        "confidence": 85,
        "window_days": 3,
    },
    license="Domínio público (NIST)",
    terms_url="https://nvd.nist.gov/developers/terms-use",
    redistribute=True,
    reliability=5, priority=4, confidence=85, ttl_days=30,
    max_bytes=20 * MB, enabled=True,
    notes="Janela de 3 dias por execução evita baixar o histórico completo (~250 MB).",
))

_add(_f(
    feed_id="first_epss",
    name="FIRST EPSS (EPSS scores atuais)",
    org="FIRST.org",
    country="GLOBAL",
    category="vuln",
    url="https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    fmt="csv",
    parser={
        "comment": "#",
        "delimiter": ",",
        "value_column": "cve",
        "itype": "cve",
        "tags_columns": ["epss", "percentile"],
        "ttl_days": 7,
        "confidence": 70,
    },
    license="Uso livre com atribuição (FIRST EPSS)",
    terms_url="https://www.first.org/epss/",
    redistribute=True,
    reliability=4, priority=4, confidence=70, ttl_days=7,
    max_bytes=8 * MB, enabled=True,
    notes="Score EPSS guardado como tag (epss=0.91). Valide a URL no primeiro uso.",
    verified=False,
))

# --------------------------------------------------------------------------
# 2. MALWARE / C2 / URL MALICIOSA (abuse.ch — chave gratuita obrigatória)
# --------------------------------------------------------------------------
_add(_f(
    feed_id="urlhaus_recent",
    name="URLhaus — URLs maliciosas recentes",
    org="abuse.ch / URLhaus",
    country="CH",
    category="malware",
    url="https://urlhaus.abuse.ch/downloads/csv_recent/",
    fmt="csv",
    parser={
        "comment": "#",
        "delimiter": ",",
        "value_column": "url",
        "itype": "url",
        "tags_columns": ["threat", "tags"],
        "ttl_days": 3,
        "confidence": 90,
    },
    license="CC0 / uso livre com atribuição ao abuse.ch",
    terms_url="https://urlhaus.abuse.ch/api/",
    redistribute=True,
    reliability=5, priority=5, confidence=90, severity="high", ttl_days=3,
    max_bytes=12 * MB, enabled=True, requires_key=True, auth_header="Auth-Key",
    notes="Distribuição de malware em tempo quase real. Chave gratuita em abuse.ch.",
))

_add(_f(
    feed_id="threatfox_recent",
    name="ThreatFox — IOCs recentes",
    org="abuse.ch / ThreatFox",
    country="CH",
    category="mixed",
    url="https://threatfox.abuse.ch/export/csv/recent/",
    fmt="csv",
    parser={
        "comment": "#",
        "delimiter": ",",
        "value_column": "ioc_value",
        "itype_column": "ioc_type",
        "tags_columns": ["malware_printable", "threat_type"],
        "ttl_days": 7,
        "confidence": 85,
    },
    license="CC0 / uso livre com atribuição ao abuse.ch",
    terms_url="https://threatfox.abuse.ch/api/",
    redistribute=True,
    reliability=4, priority=5, confidence=85, severity="high", ttl_days=7,
    max_bytes=10 * MB, enabled=True, requires_key=True, auth_header="Auth-Key",
    notes="ioc_type: ip:port|domain|url|md5_hash|sha256_hash (mapeado para o modelo ORI).",
))
# --------------------------------------------------------------------------
# 3. C2 / BOTNET / IP MALICIOSO
# --------------------------------------------------------------------------
_add(_f(
    feed_id="feodo_c2",
    name="Feodo Tracker — IPs de C2 de botnet",
    org="abuse.ch / Feodo Tracker",
    country="CH",
    category="c2",
    url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    fmt="text",
    parser={"itype": "ip", "comment": "#", "ttl_days": 5, "confidence": 95},
    license="CC0 / uso livre com atribuição ao abuse.ch",
    terms_url="https://feodotracker.abuse.ch/",
    redistribute=True,
    reliability=5, priority=5, confidence=95, severity="critical", ttl_days=5,
    max_bytes=1 * MB, enabled=True, requires_key=True, auth_header="Auth-Key",
    notes="~100 IPs de C2 ativos (Emotet, QakBot, Dridex, BazarLoader). Precisão altíssima por byte.",
))

_add(_f(
    feed_id="sslbl_ja3",
    name="abuse.ch SSL Blacklist — JA3 e C2",
    org="abuse.ch / SSLBL",
    country="CH",
    category="c2",
    url="https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
    fmt="csv",
    parser={
        "comment": "#", "delimiter": ",",
        "value_column": "JA3", "itype": "ja3",
        "tags_columns": ["Label", "DstIP", "DstPort"],
        "ttl_days": 30, "confidence": 90,
    },
    license="CC0 / uso livre com atribuição ao abuse.ch",
    terms_url="https://sslbl.abuse.ch/",
    redistribute=True,
    reliability=5, priority=4, confidence=90, severity="high", ttl_days=30,
    max_bytes=4 * MB, enabled=True, requires_key=True, auth_header="Auth-Key",
    notes="Única fonte da classe JA3. IP/porta do C2 preservados como tags do indicador.",
))

# --------------------------------------------------------------------------
# 4. PHISHING
# --------------------------------------------------------------------------
_add(_f(
    feed_id="openphish",
    name="OpenPhish — feed público de phishing",
    org="OpenPhish",
    country="US",
    category="phishing",
    url="https://openphish.com/feed.txt",
    fmt="text",
    parser={"itype": "url", "comment": "#", "ttl_days": 1, "confidence": 85},
    license="Uso livre com atribuição (feed público OpenPhish)",
    terms_url="https://openphish.com/feeds.html",
    redistribute=False,
    reliability=4, priority=4, confidence=85, severity="high", ttl_days=1,
    max_bytes=2 * MB, enabled=True,
    notes="Phishing em tempo quase real, sem chave. TTL curto: páginas somem em horas.",
))

_add(_f(
    feed_id="phishing_army",
    name="Phishing Army — blocklist agregada",
    org="Phishing Army (comunidade)",
    country="GLOBAL",
    category="phishing",
    url="https://phishing.army/download/phishing_army_blocklist_extended.txt",
    fmt="text",
    parser={"itype": "auto", "comment": "#", "ttl_days": 3, "confidence": 75},
    license="Uso livre com atribuição (projeto comunitário)",
    terms_url="https://phishing.army/",
    redistribute=False,
    reliability=3, priority=3, confidence=75, severity="medium", ttl_days=3,
    max_bytes=25 * MB, enabled=True, verified=False,
    notes="Agrega várias listas de phishing. Cobertura complementar à OpenPhish.",
))

# --------------------------------------------------------------------------
# 5. NETBLOCK / ROTEAMENTO INVÁLIDO
# --------------------------------------------------------------------------
_add(_f(
    feed_id="spamhaus_drop",
    name="Spamhaus DROP — netblocks sequestrados",
    org="Spamhaus",
    country="EU",
    category="netblock",
    url="https://www.spamhaus.org/drop/drop.txt",
    fmt="text",
    parser={"itype": "cidr", "comment": ";", "separator": ";", "ttl_days": 2, "confidence": 80},
    license="Uso livre para bloqueio; vedada redistribuição comercial",
    terms_url="https://www.spamhaus.org/drop/",
    redistribute=False,
    reliability=5, priority=4, confidence=80, severity="high", ttl_days=2,
    max_bytes=2 * MB, enabled=True,
    notes="~1.500 CIDRs sob controle de spammers/cibercriminosos. Referência mundial.",
))

_add(_f(
    feed_id="cymru_bogons",
    name="Team Cymru — Fullbogons IPv4",
    org="Team Cymru",
    country="US",
    category="netblock",
    url="https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt",
    fmt="text",
    parser={"itype": "cidr", "comment": "#", "ttl_days": 7, "confidence": 70},
    license="Uso livre com atribuição (Team Cymru)",
    terms_url="https://www.team-cymru.org/Services/Bogons/",
    redistribute=True,
    reliability=5, priority=3, confidence=70, severity="medium", ttl_days=7,
    max_bytes=3 * MB, enabled=True,
    notes="Base para suprimir ruído de roteamento inválido em correlação.",
))

# --------------------------------------------------------------------------
# 6. REPUTAÇÃO DE IP ATACANTE
# --------------------------------------------------------------------------
_add(_f(
    feed_id="et_compromised",
    name="Emerging Threats — compromised-ips",
    org="Proofpoint / Emerging Threats",
    country="US",
    category="reputation",
    url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    fmt="text",
    parser={"itype": "ip", "comment": "#", "ttl_days": 5, "confidence": 80},
    license="Uso livre (Emerging Threats Open Rules)",
    terms_url="https://rules.emergingthreats.net/",
    redistribute=True,
    reliability=4, priority=3, confidence=80, severity="high", ttl_days=5,
    max_bytes=2 * MB, enabled=True,
    notes="Hosts comprometidos confirmados. Complementa o Feodo em hosts infectados.",
))

_add(_f(
    feed_id="dshield_block",
    name="SANS ISC / DShield — top atacantes",
    org="SANS Internet Storm Center",
    country="US",
    category="reputation",
    url="https://feeds.dshield.org/block.txt",
    fmt="text",
    parser={"itype": "ip", "comment": "#", "columns": 0, "ttl_days": 2, "confidence": 65},
    license="Uso livre com atribuição (SANS ISC)",
    terms_url="https://isc.sans.edu/block.txt",
    redistribute=True,
    reliability=3, priority=3, confidence=65, severity="medium", ttl_days=2,
    max_bytes=1 * MB, enabled=True, verified=False,
    notes="Lista curta dos IPs mais ativos. Usa o primeiro campo (IP inicial do bloco).",
))

# --------------------------------------------------------------------------
# 7. FEEDS MISP (manifest.json + eventos)
# --------------------------------------------------------------------------
_add(_f(
    feed_id="circl_misp_osint",
    name="CIRCL MISP OSINT feed",
    org="CIRCL (Luxemburgo)",
    country="EU",
    category="mixed",
    url="https://www.circl.lu/doc/misp/feed-osint/",
    fmt="misp_feed",
    parser={"manifest": True, "max_events": 40, "ttl_days": 30, "confidence": 70},
    license="CC BY 4.0 / uso livre com atribuição (MISP OSINT feed)",
    terms_url="https://www.circl.lu/services/misp-malware-information-sharing-platform/",
    redistribute=True,
    reliability=4, priority=4, confidence=70, severity="medium", ttl_days=30,
    max_bytes=40 * MB, enabled=True, verified=False,
    notes="Feed MISP de referência. Coleta incremental limitada aos N eventos mais recentes.",
))

_add(_f(
    feed_id="digitalside_misp",
    name="DigitalSide Threat-Intel (MISP feed)",
    org="DigitalSide",
    country="IT",
    category="mixed",
    url="https://osint.digitalside.it/Threat-Intel/digitalside-misp-feed/",
    fmt="misp_feed",
    parser={"manifest": True, "max_events": 30, "ttl_days": 30, "confidence": 65},
    license="Ver termos da fonte — uso condicionado declarado pela fonte",
    terms_url="https://osint.digitalside.it/",
    redistribute=False,
    reliability=3, priority=3, confidence=65, severity="medium", ttl_days=30,
    max_bytes=20 * MB, enabled=False, verified=False,
    notes="Curadoria própria reconhecida, mas licença precisa de revisão jurídica antes de habilitar.",
))

# --------------------------------------------------------------------------
# 8. OPT-IN (credencial/registro; desabilitados por padrão)
# --------------------------------------------------------------------------
_add(_f(
    feed_id="malwarebazaar",
    name="MalwareBazaar — hashes de amostras",
    org="abuse.ch / MalwareBazaar",
    country="CH",
    category="malware",
    url="https://mb-api.abuse.ch/api/v1/",
    fmt="json",
    parser={"api": "post", "ttl_days": 30, "confidence": 85},
    license="Uso livre com atribuição; download de amostras é restrito",
    terms_url="https://bazaar.abuse.ch/api/",
    redistribute=False,
    reliability=5, priority=4, confidence=85, severity="high", ttl_days=30,
    max_bytes=20 * MB, enabled=False, requires_key=True, auth_header="Auth-Key",
    mode="opt_in", verified=False,
    notes="API POST de consulta (não é feed em massa). Coleta automática não suportada nesta versão.",
))

_add(_f(
    feed_id="otx_pulses",
    name="AlienVault OTX — pulses assinados",
    org="AlienVault / AT&T Cybersecurity",
    country="US",
    category="mixed",
    url="https://otx.alienvault.com/api/v1/pulses/subscribed?page=1&limit=50",
    fmt="json",
    parser={"items_path": "results[].indicators", "value_path": "indicator",
            "itype_path": "type", "ttl_days": 14, "confidence": 70},
    license="Termos OTX (requer conta gratuita)",
    terms_url="https://otx.alienvault.com/api",
    redistribute=False,
    reliability=3, priority=3, confidence=70, severity="medium", ttl_days=14,
    max_bytes=20 * MB, enabled=False, requires_key=True, auth_header="X-OTX-API-KEY",
    mode="opt_in", verified=False,
    notes="Enriquecimento por pulse. Habilitar com chave pessoal em api_keys.otx.",
))

_add(_f(
    feed_id="phishtank",
    name="PhishTank — URLs verificadas",
    org="OpenDNS / Cisco",
    country="US",
    category="phishing",
    url="https://data.phishtank.com/data/{key}/online-valid.csv",
    fmt="csv",
    parser={"delimiter": ",", "value_column": "url", "itype": "url",
            "tags_columns": ["target"], "ttl_days": 2, "confidence": 85},
    license="Termos PhishTank (requer app key)",
    terms_url="https://phishtank.org/developer_info.php",
    redistribute=False,
    reliability=4, priority=4, confidence=85, severity="high", ttl_days=2,
    max_bytes=15 * MB, enabled=False, requires_key=True, auth_header="",
    mode="opt_in", verified=False,
    notes="Substitui o antigo feed público. Precisa de app key; {key} é substituído na URL.",
))

_add(_f(
    feed_id="greynoise",
    name="GreyNoise — classificação de IP",
    org="GreyNoise Intelligence",
    country="US",
    category="reputation",
    url="https://api.greynoise.io/v3/community/{ip}",
    fmt="json",
    parser={"lookup": True, "ttl_days": 1, "confidence": 70},
    license="Termos GreyNoise (consulta por IP)",
    terms_url="https://docs.greynoise.io/",
    redistribute=False,
    reliability=4, priority=3, confidence=70, severity="medium", ttl_days=1,
    max_bytes=1 * MB, enabled=False, requires_key=True, auth_header="key",
    mode="opt_in", verified=False,
    notes="Serviço de enriquecimento por IP, não feed em massa. Consumir pelo módulo CTI.",
))

_add(_f(
    feed_id="shadowserver",
    name="Shadowserver — relatórios de rede",
    org="Shadowserver Foundation",
    country="GLOBAL",
    category="reputation",
    url="https://ftp.shadowserver.org/",
    fmt="csv",
    parser={"delimiter": ",", "ttl_days": 7, "confidence": 80},
    license="Acesso restrito a membros/constituintes por credencial",
    terms_url="https://www.shadowserver.org/what-we-do/network-reporting/",
    redistribute=False,
    reliability=5, priority=4, confidence=80, severity="high", ttl_days=7,
    max_bytes=30 * MB, enabled=False, requires_key=True, auth_header="",
    mode="opt_in", verified=False,
    notes="Relatórios por ASN/rede via FTP autenticado. Formato varia por relatório.",
))

_add(_f(
    feed_id="misp_taxii",
    name="MISP/Taxii 2.1 (instância própria ou comunitária)",
    org="MISP / Taxii",
    country="GLOBAL",
    category="mixed",
    url="https://misp.example.org/taxii2/",
    fmt="taxii",
    parser={"collection_id": "", "api_root": "", "ttl_days": 14, "confidence": 75},
    license="Definida pela instância MISP de origem",
    terms_url="https://www.misp-standard.org/",
    redistribute=False,
    reliability=4, priority=4, confidence=75, severity="medium", ttl_days=14,
    max_bytes=40 * MB, enabled=False, requires_key=True, auth_header="Authorization",
    mode="opt_in", verified=False,
    notes="Template. Preencha url, api_root e collection_id e informe token em api_keys.misp.",
))

# --------------------------------------------------------------------------
# 9. REFERÊNCIA — BRASIL (fonte oficial, sem feed de IOC em formato máquina)
# --------------------------------------------------------------------------
_add(_f(
    feed_id="certbr",
    name="CERT.br / NIC.br",
    org="CERT.br — Núcleo de Informação e Coordenação do Ponto BR",
    country="BR",
    category="reference",
    url="https://www.cert.br/",
    fmt="reference",
    parser={},
    license="Conteúdo institucional público; uso com atribuição",
    terms_url="https://www.cert.br/",
    redistribute=False,
    reliability=5, priority=5, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Avisos, estatísticas de incidentes, honeypots e guias de segurança. Não publica feed de IOC em CSV/JSON/STIX. Canal de notificação e referência do analista; o conector já está pronto caso passe a publicar.",
))

_add(_f(
    feed_id="ctir_gov",
    name="CTIR Gov (GSI/PR)",
    org="Centro de Tratamento de Incidentes de Segurança em Redes Governamentais",
    country="BR",
    category="reference",
    url="https://www.gov.br/gsi/pt-br",
    fmt="reference",
    parser={},
    license="Conteúdo institucional público; uso com atribuição",
    terms_url="https://www.gov.br/gsi/pt-br",
    redistribute=False,
    reliability=5, priority=5, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Alertas de incidentes em redes gov. Distribuição restrita a órgãos participantes. Registrado para atribuição e encaminhamento de notificações.",
))

_add(_f(
    feed_id="cais_rnp",
    name="CAIS/RNP",
    org="Centro de Atendimento a Incidentes de Segurança — RNP",
    country="BR",
    category="reference",
    url="https://www.rnp.br/cais",
    fmt="reference",
    parser={},
    license="Conteúdo institucional público; uso com atribuição",
    terms_url="https://www.rnp.br/cais",
    redistribute=False,
    reliability=5, priority=4, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Alertas e estatísticas de incidentes na rede acadêmica brasileira. Sem feed de IOC em formato máquina.",
))

_add(_f(
    feed_id="serpro",
    name="Serpro — avisos e boas práticas",
    org="Serviço Federal de Processamento de Dados",
    country="BR",
    category="reference",
    url="https://www.serpro.gov.br/",
    fmt="reference",
    parser={},
    license="Conteúdo institucional público; uso com atribuição",
    terms_url="https://www.serpro.gov.br/",
    redistribute=False,
    reliability=4, priority=4, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Não há feed público de CTI aplicável. Registrado para atribuição e referência em guias de segurança e infraestrutura.",
))

_add(_f(
    feed_id="registro_br",
    name="Registro.br — dados de domínio .br",
    org="Registro.br / NIC.br",
    country="BR",
    category="reference",
    url="https://registro.br/",
    fmt="reference",
    parser={},
    license="Consulta whois/DNS sujeita aos termos do Registro.br",
    terms_url="https://registro.br/",
    redistribute=False,
    reliability=5, priority=3, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Enriquecimento de domínio .br (titular, NS, status). Consulta sob demanda pelo CTI, não em massa.",
))

_add(_f(
    feed_id="lacnic",
    name="LACNIC — whois e delegações",
    org="LACNIC",
    country="BR",
    category="reference",
    url="https://www.lacnic.net/",
    fmt="reference",
    parser={},
    license="Termos LACNIC de consulta de registro",
    terms_url="https://www.lacnic.net/",
    redistribute=False,
    reliability=5, priority=3, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Enriquecimento de ASN/bloco IP da região. Consulta pontual, não feed.",
))

# --------------------------------------------------------------------------
# 10. REFERÊNCIA — MUNDO
# --------------------------------------------------------------------------
_add(_f(
    feed_id="virustotal",
    name="VirusTotal — API de reputação",
    org="VirusTotal / Google",
    country="US",
    category="reference",
    url="https://www.virustotal.com/api/v3/",
    fmt="reference",
    parser={},
    license="API comercial/gratuita com cota e termos próprios",
    terms_url="https://www.virustotal.com/gui/join-us",
    redistribute=False,
    reliability=4, priority=4, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Enriquecimento por objeto (hash/IP/domínio/URL), não feed. Integrar pelo módulo CTI com cota própria.",
))

_add(_f(
    feed_id="safe_browsing",
    name="Google Safe Browsing — API",
    org="Google",
    country="US",
    category="reference",
    url="https://developers.google.com/safe-browsing",
    fmt="reference",
    parser={},
    license="Termos da API; chave obrigatória",
    terms_url="https://developers.google.com/safe-browsing/v4",
    redistribute=False,
    reliability=5, priority=4, confidence=0, severity="", ttl_days=0,
    max_bytes=0, enabled=False, mode="reference",
    notes="Consulta de URL/lista por chave. Cobertura de phishing excelente, porém é lookup, não feed local.",
))


def get(feed_id: str) -> FeedMeta | None:
    return FEEDS.get(feed_id)


def by_mode(mode: str) -> list[FeedMeta]:
    return [f for f in FEEDS.values() if f.mode == mode]


def pull_feeds(enabled_only: bool = True) -> list[FeedMeta]:
    return [f for f in FEEDS.values()
            if f.mode == "pull" and (f.enabled or not enabled_only)]


def total_cap_bytes() -> int:
    """Soma dos tetos de disco de todos os feeds de coleta."""
    return sum(f.max_bytes for f in FEEDS.values() if f.mode == "pull")