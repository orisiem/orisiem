# Feeds CTI e vulnerabilidades

## Princípio

Conector é nosso; dado é de quem publica. Todo feed deve registrar fonte, licença/termos, proveniência, confiança, TTL, data de coleta e política de redistribuição. Feed restrito não deve ser redistribuído nem usado para treinar IA sem autorização.

> **Atenção comercial:** "grátis" nem sempre é "livre para uso comercial".
> abuse.ch (URLhaus/ThreatFox/MalwareBazaar), AbuseIPDB, AlienVault OTX e
> VirusTotal têm gratuidade **não comercial** — em produto/MSSP podem exigir
> assinatura ou contrato. Matriz completa e verificada em
> [Supply chain e licenças](supply-chain-licencas.md).

## Prioridade CTI

### P0 — base aberta e interoperável (inclusive uso comercial)

- STIX/TAXII (padrões OASIS)
- abuse.ch Feodo Tracker e SSLBL (CC0)
- Emerging Threats Open (manter avisos; ET Pro é comercial, fora do repo)
- Sigma/SigmaHQ (DRL-1.1: manter autor e link, inclusive na tela de match)
- MITRE ATT&CK, CAPEC e CWE (termos MITRE: reproduzir copyright + licença)
- CERT.br e fontes governamentais aplicáveis (verificar termos por fonte)

### P1 — BYOK, contrato ou termos específicos

- MISP (AGPL-3.0) e OpenCTI (core Apache-2.0; EE proprietário) como
  plataformas hospedadas — hoje só parser de formato, sem hospedagem
- abuse.ch ThreatFox, URLhaus e MalwareBazaar (grátis só sem fins
  lucrativos; comercial pode exigir assinatura via Spamhaus)
- AbuseIPDB (tier gratuito não comercial; plano pago para uso comercial)
- VirusTotal com chave/contrato do cliente (API pública é não comercial)
- AlienVault OTX conforme EULA vigente (grátis não comercial)
- Snort rules, YARA/YARA-X conforme licença do conjunto de regras
- GreyNoise, Shodan/Censys e urlscan conforme contrato

## Prioridade de vulnerabilidades

- CISA KEV (CC0-1.0)
- EPSS/FIRST (uso livre, atribuição solicitada)
- CVE (termos MITRE) / NVD (domínio público; aviso de não-endosso da API)
- OSV (licença **por fonte** do registro: CC-BY-4.0, CC0, CC-BY-SA etc.)
- GitHub Advisory Database (CC-BY-4.0, com atribuição)
- CWE/CAPEC (termos MITRE)
- Exploit-DB e outras fontes somente com licença compatível

## Score de risco

A priorização combina:

1. exploração conhecida (KEV);
2. contexto de exploração e urgência;
3. EPSS;
4. CVSS;
5. exposição à internet;
6. criticidade do ativo e do negócio;
7. compensações existentes.

O score deve ser explicável na interface: o analista precisa ver por que um item subiu na fila.

## Governança

- Deduplicar IOCs por tipo e valor normalizado.
- Aplicar decaimento de confiança e expiração por tipo.
- Allowlist deve vencer IOC para ativos conhecidos-bons.
- Registrar falso positivo e feedback do analista.
- Respeitar rate limits e cache.
- Segredos somente em cofre/variáveis de ambiente, nunca no repositório.
- Conectores reais só após aprovação, teste de licença (incluindo finalidade comercial/MSSP) e revisão de privacidade.
