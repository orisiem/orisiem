# Referência do código ORI SIEM

> Arquivo gerado por `scripts/generate_docs_index.py` via AST, sem importar
> nem executar o projeto. Mostra somente API pública de topo e métodos
> públicos; detalhes internos ficam nas docstrings e nos guias por módulo.

## `src/`

### `src/ori_api_cli/__init__.py`

ORI SIEM API/CLI — importar IOC, enriquecer alerta, score, feeds.

Sem símbolos públicos de topo.

### `src/ori_api_cli/__main__.py`

``python3 -m ori_api_cli ...`` — ver :mod:`ori_api_cli.cli`.

Sem símbolos públicos de topo.

### `src/ori_api_cli/api.py`

API programática do ORI SIEM (camada original sobre o núcleo CTI).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ApiError` | classe | Erro de entrada/uso da API (arquivo, formato, alerta inválido). |
| `parse_momento(value: Any) -> datetime \| None` | função | ISO-8601 (com ``Z``) ou epoch → datetime ciente de fuso (UTC). |
| `Score` | classe | Score 0–100 com os componentes que o formaram (auditável). |
| `Score.to_dict(self) -> dict[str, Any]` | método | Serializa o score em dict pronto para JSON (cópias das listas). |
| `calcular_score(alerta: dict[str, Any], matches: Iterable[Any] \| None = None) -> dict[str, Any]` | função | Score explicável 0–100 de um alerta (função pura, sem IOC store). |
| `OriApi` | classe | Fachada com estado: um :class:`IndicatorStore` + as 4 operações. |
| `OriApi.importar_texto(self, texto: str, *, formato: str = 'auto', fonte: str = 'entrada', nome: str = 'stdin', agora: Any = None) -> dict[str, Any]` | método | Importa IOCs de texto JSON/JSONL/CSV já em memória. |
| `OriApi.importar_arquivos(self, arquivos: Iterable[str \| Path], *, fonte_padrao: str \| None = None, formato_entrada: str = 'auto', agora: Any = None) -> dict[str, Any]` | método | Importa IOCs de arquivos locais JSON/JSONL/CSV (sem rede). |
| `OriApi.resumo_importacao(self, entradas: list[dict[str, Any]]) -> dict[str, Any]` | método | Agrega entradas de importação e o estado final da store. |
| `OriApi.exportar_indicadores(self) -> list[dict[str, Any]]` | método | IOCs normalizados/deduplicados, prontos p/ gravar em JSON. |
| `OriApi.enriquecer_alerta(self, alerta: dict[str, Any], *, agora: Any = None) -> dict[str, Any]` | método | Cópia do alerta + bloco ``ori`` (matches, feeds, score). |
| `OriApi.calcular_score(self, alerta: dict[str, Any], matches: Iterable[Any] \| None = None) -> dict[str, Any]` | método | Score do alerta; sem matches e com IOCs carregados, casa antes. |
| `OriApi.listar_feeds(self, *, agora: Any = None) -> dict[str, Any]` | método | Agrega os IOCs por fonte/feed (indicador multi-fonte conta |
| `enriquecer_alerta(alerta: dict[str, Any], arquivos_ioc: Iterable[str \| Path] = (), *, min_confianca: float = 50.0, agora: Any = None) -> dict[str, Any]` | função | Atalho: cria a API, importa os IOCs e enriquece o alerta. |
| `listar_feeds(arquivos_ioc: Iterable[str \| Path], *, min_confianca: float = 50.0, agora: Any = None) -> dict[str, Any]` | função | Atalho: importa os arquivos e lista os feeds agregados. |

### `src/ori_api_cli/cli.py`

CLI original do ORI SIEM: importar IOC, enriquecer alerta, score, feeds.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `construir_parser() -> argparse.ArgumentParser` | função | Monta o parser argparse com os quatro subcomandos da CLI. |
| `main(argv: list[str] \| None = None, *, stdout: TextIO \| None = None, stderr: TextIO \| None = None, stdin: TextIO \| None = None) -> int` | função | Ponto de entrada da CLI; devolve o código de saída (0/2/3). |

### `src/ori_api_cli/fixtures.py`

Fixtures sintéticas do ORI SIEM API/CLI — nenhum dado real.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `iocs_json_sinteticos() -> list[dict[str, Any]]` | função | Registros de IOC p/ importar como JSON (4 registros, 3 distintos). |
| `iocs_csv_sinteticos() -> str` | função | Texto CSV de IOCs (3 registros, feeds sintéticos A e B). |
| `alerta_sintetico() -> dict[str, Any]` | função | Alerta ``high`` que casa com o IP e o domínio das fixtures. |
| `alerta_sem_match_sintetico() -> dict[str, Any]` | função | Alerta ``low`` sem nenhum IOC conhecido. |

### `src/ori_cti_connectors/__init__.py`

Conectores CTI do ORI SIEM — parser + mock, sem rede e sem chave.

Sem símbolos públicos de topo.

### `src/ori_cti_connectors/connectors_cti.py`

Conectores CTI originais: MISP, OpenCTI, STIX/TAXII, OTX, AbuseIPDB,

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ConnectorRequest` | classe | Pedido que um transporte real executaria. Sem segredo dentro: |
| `ConnectorConfig` | classe | Configuração sem segredo. ``api_key_env`` é o *nome* da |
| `Transport` | classe | Contrato do transporte injetável (mock hoje; HTTP no futuro, |
| `Transport.fetch(self, request: ConnectorRequest) -> Any` | método | Executa o pedido e devolve o payload bruto do provedor. |
| `MockTransport` | classe | Transporte offline: devolve fixture inventada e registra pedidos. |
| `MockTransport.fetch(self, request: ConnectorRequest) -> Any` | método | Registra o pedido e devolve payload injetado ou fixture. |
| `UnconfiguredTransport` | classe | Transporte 'real' ainda não configurado: falha fechado, sem rede. |
| `UnconfiguredTransport.fetch(self, request: ConnectorRequest) -> Any` | método | Falha fechado: transporte real não configurado, sem rede. |
| `BaseConnector` | classe | Base comum: parse com quarentena + fetch via transporte injetado. |
| `BaseConnector.build_request(self, **params) -> ConnectorRequest` | método | Monta o pedido (sem segredo) para o transporte executar. |
| `BaseConnector.fetch(self, transport: Transport \| None = None, now: datetime \| None = None, **params) -> ConnectorResult` | método | Sem transporte -> mock offline. Nunca abre rede por conta própria. |
| `BaseConnector.fetch_mock(self, now: datetime \| None = None) -> ConnectorResult` | método | Busca via MockTransport offline e já faz o parse. |
| `BaseConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Parse do payload do provedor; cada subclasse implementa. |
| `MISPConnector` | classe | MISP ``/attributes/restSearch`` (e ``Event.Attribute``). |
| `MISPConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Converte atributos MISP em IOCs, com quarentena/skipped. |
| `OpenCTIConnector` | classe | OpenCTI GraphQL (``data.indicators.edges[].node``) e bundle STIX. |
| `OpenCTIConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Converte indicadores/objetos OpenCTI em IOCs normalizados. |
| `TaxiiConnector` | classe | STIX/TAXII 2.1: envelope ``{id, more, next, objects[]}`` de uma |
| `TaxiiConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Valida o envelope TAXII e delega o parse STIX à base. |
| `OTXConnector` | classe | AlienVault OTX: pulses (``results[].indicators[]``). |
| `OTXConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Converte indicadores dos pulses OTX em IOCs normalizados. |
| `AbuseIPDBConnector` | classe | AbuseIPDB ``check`` (objeto) e ``blacklist`` (lista) em ``data``. |
| `AbuseIPDBConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Converte reputação AbuseIPDB em IOCs de IP (TTL curto). |
| `URLhausConnector` | classe | URLhaus (abuse.ch): ``urls[]`` recentes / consulta de URL. |
| `URLhausConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Converte URLs do URLhaus em IOCs, conforme o status. |
| `MalwareBazaarConnector` | classe | MalwareBazaar (abuse.ch): amostras recentes em ``data[]``. |
| `MalwareBazaarConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Emite um IOC por hash de cada amostra do MalwareBazaar. |
| `ThreatFoxConnector` | classe | ThreatFox (abuse.ch): IOCs recentes em ``data[]``. |
| `ThreatFoxConnector.parse(self, payload: Any, now: datetime \| None = None) -> ConnectorResult` | método | Converte IOCs do ThreatFox, tratando ip:port à parte. |
| `get_connector(name: str, config: ConnectorConfig \| None = None) -> BaseConnector` | função | Instancia o conector pelo nome; desconhecido é erro. |
| `parse_payload(provider: str, payload: Any, now: datetime \| None = None) -> ConnectorResult` | função | Atalho: parse do payload pelo conector do provedor. |
| `aggregate_results(results: Iterable[ConnectorResult], provider: str = 'all') -> ConnectorResult` | função | Agrega resultados com dedupe entre provedores (confiança funde). |
| `fetch_all_mock(now: datetime \| None = None, providers: Iterable[str] \| None = None) -> ConnectorResult` | função | Roda todos os conectores contra as fixtures e agrega com dedupe. |
| `ingest_into_store(result: ConnectorResult, store: Any, now: datetime \| None = None) -> int` | função | Ingere no ``IndicatorStore`` do núcleo preservando a confiança |

### `src/ori_cti_connectors/fixtures.py`

Fixtures/mock payloads inventados, sem chave e sem dado real.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `misp_payload(now: datetime) -> dict[str, Any]` | função | Fixture MISP sintética (com inválido e tipo fora de escopo). |
| `opencti_payload(now: datetime) -> dict[str, Any]` | função | Fixture OpenCTI sintética (pattern STIX, IN e revogado). |
| `otx_payload(now: datetime) -> dict[str, Any]` | função | Fixture OTX sintética (pulse com CVE fora de escopo). |
| `abuseipdb_payload(now: datetime) -> dict[str, Any]` | função | Fixture AbuseIPDB sintética (com IP em allowlist). |
| `urlhaus_payload(now: datetime) -> dict[str, Any]` | função | Fixture URLhaus sintética (URL online e offline). |
| `malwarebazaar_payload(now: datetime) -> dict[str, Any]` | função | Fixture MalwareBazaar sintética (hashes da string vazia). |
| `threatfox_payload(now: datetime) -> dict[str, Any]` | função | Fixture ThreatFox sintética (ip:port, domínio e hash). |
| `taxii_payload(now: datetime) -> dict[str, Any]` | função | Fixture TAXII 2.1 sintética: envelope com objetos STIX 2.1. |
| `mock_payload(provider: str, now: datetime \| None = None) -> dict[str, Any]` | função | Cópia profunda da fixture do provedor (mutar não afeta o resto). |
| `all_mock_payloads(now: datetime \| None = None) -> dict[str, dict[str, Any]]` | função | Todas as fixtures por provedor, no mesmo relógio. |

### `src/ori_cti_connectors/models.py`

Modelo canônico de IOC e regras de normalização/dedupe/confiança/TTL.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ConnectorError` | classe | Payload irreconhecível, IOC inválido ou transporte indisponível. |
| `utcnow() -> datetime` | função | Agora em UTC, ciente de fuso. |
| `aware(dt: datetime \| None) -> datetime \| None` | função | Garante fuso UTC num datetime (None passa direto). |
| `parse_datetime(value: Any) -> datetime \| None` | função | Aceita ISO-8601 (com ``Z``), ``AAAA-MM-DD HH:MM:SS`` (+``UTC``), |
| `refang(value: str) -> str` | função | Desfaz defang comum de relatório (``hxxp://a[.]b`` -> URL real). |
| `normalize_ioc(ioc_type: str, value: Any) -> tuple[str, str]` | função | Valida e normaliza; devolve ``(tipo_canônico, valor_normalizado)``. |
| `parse_confidence(value: Any, default: float = 50.0) -> float` | função | 0-100. ``<= 1`` é fração (0.85 -> 85); ``"90%"`` aceito. |
| `clean_tags(raw: Any) -> list[str]` | função | Tags normalizadas (minúsculas, sem duplicata, com teto). |
| `NormalizedIOC` | classe | IOC canônico, já normalizado, com confiança por fonte e TTL. |
| `NormalizedIOC.key(self) -> tuple[str, str]` | método | Chave de dedupe: (tipo, valor já normalizado). |
| `NormalizedIOC.sources(self) -> list[str]` | método | Fontes que reportaram o IOC, ordenadas. |
| `NormalizedIOC.confidence(self) -> float` | método | Fusão OU-probabilístico das fontes (sem decaimento). |
| `NormalizedIOC.expires_at(self) -> datetime` | método | Expiração explícita ou last_seen + TTL padrão do tipo. |
| `NormalizedIOC.is_active(self, at: datetime \| None = None) -> bool` | método | True se válido no instante: não revogado nem expirado. |
| `NormalizedIOC.effective_confidence(self, at: datetime \| None = None) -> float` | método | Confiança com decaimento por meia-vida desde ``last_seen``. |
| `NormalizedIOC.merge(self, other: 'NormalizedIOC') -> None` | método | Funde duplicata (mesma chave): fonte nova soma, mesma fonte |
| `NormalizedIOC.to_record(self) -> dict[str, Any]` | método | Registro genérico compatível com ``IndicatorStore.add_record`` |
| `NormalizedIOC.to_dict(self) -> dict[str, Any]` | método | Serializa o IOC em dict pronto para JSON. |
| `make_ioc(ioc_type: str, value: Any, *, source: str, confidence: Any = 50, now: datetime \| None = None, first_seen: Any = None, last_seen: Any = None, valid_from: Any = None, valid_until: Any = None, ttl_days: float \| None = None, tags: Any = None, external_id: Any = None, revoked: bool = False, context: dict[str, Any] \| None = None) -> NormalizedIOC` | função | Constrói IOC validado. ``ttl_days`` encurta (nunca alonga além |
| `ConnectorResult` | classe | Saída de um conector (ou da agregação de vários). |
| `ConnectorResult.accepted(self) -> int` | método | Nº de IOCs aceitos no resultado. |
| `ConnectorResult.total(self) -> int` | método | Aceitos + rejeitados + ignorados (skipped). |
| `ConnectorResult.reject(self, where: Any, reason: str) -> None` | método | Conta item inválido em quarentena, guardando o motivo. |
| `ConnectorResult.skip(self, where: Any, reason: str) -> None` | método | Conta item válido fora de escopo, guardando o motivo. |
| `ConnectorResult.active(self, at: datetime \| None = None, min_confidence: float = 0.0) -> list[NormalizedIOC]` | método | IOCs ativos no instante, acima da confiança efetiva mínima. |
| `ConnectorResult.to_dict(self) -> dict[str, Any]` | método | Serializa o resultado (contadores, erros e IOCs). |
| `dedupe_iocs(iocs: Iterable[NormalizedIOC]) -> list[NormalizedIOC]` | função | Dedupe por ``(tipo, valor normalizado)`` com fusão de confiança. |
| `active_iocs(iocs: Iterable[NormalizedIOC], at: datetime \| None = None, min_confidence: float = 0.0) -> list[NormalizedIOC]` | função | Filtra expirados/revogados/ainda-não-válidos e abaixo do limiar |

### `src/ori_vuln_feeds/__init__.py`

ORI SIEM — feeds de vulnerabilidade (mock/fixture, sem rede/chave).

Sem símbolos públicos de topo.

### `src/ori_vuln_feeds/connectors.py`

Conectores mock/fixture de feeds de vulnerabilidade — zero rede.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `parse_nvd(payload: Any, *, strict: bool = False) -> ParseResult` | função | Payload NVD API 2.0 (dict/list/texto JSON) → registros normalizados. |
| `parse_cisa_kev(payload: Any, *, strict: bool = False) -> ParseResult` | função | Catálogo CISA KEV (dict com ``vulnerabilities`` ou lista). |
| `parse_epss(payload: Any, *, strict: bool = False) -> ParseResult` | função | EPSS JSON da API (``{"data": [...]}``), lista, ou CSV diário. |
| `parse_osv(payload: Any, *, strict: bool = False) -> ParseResult` | função | OSV: objeto único, lista ou resposta de query ``{"vulns": [...]}``. |
| `parse_github_advisory(payload: Any, *, strict: bool = False) -> ParseResult` | função | GitHub Advisory Database REST: lista ou objeto único. |
| `FixtureConnector` | classe | Base mock: alimenta um parser a partir de fixture/payload/arquivo. |
| `FixtureConnector.payload(self) -> Any` | método | Payload em cópia profunda, ou a fixture sintética embutida. |
| `FixtureConnector.fetch(self, *, strict: bool = False) -> ParseResult` | método | Faz o parse do payload e devolve registros + quarentena. |
| `FixtureConnector.fetch_records(self) -> list[VulnerabilityRecord]` | método | Atalho: só os registros aceitos do parse. |
| `FixtureConnector.from_file(cls, path: str \| Path) -> 'FixtureConnector'` | método | Cria o conector de arquivo local; URL é recusada (offline). |
| `MockNvdConnector` | classe | Conector mock do NVD (fixture/payload/arquivo, sem rede). |
| `MockCisaKevConnector` | classe | Conector mock do CISA KEV (fixture/payload/arquivo, sem rede). |
| `MockEpssConnector` | classe | Conector mock do EPSS (fixture/payload/arquivo, sem rede). |
| `MockOsvConnector` | classe | Conector mock do OSV (fixture/payload/arquivo, sem rede). |
| `MockGitHubAdvisoryConnector` | classe | Conector mock do GitHub Advisory (sem rede). |

### `src/ori_vuln_feeds/cvss.py`

Calculadora CVSS v3.0/v3.1 (fórmula pública do FIRST, implementação original).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `parse_cvss_vector(vector: str) -> dict[str, str]` | função | ``CVSS:3.1/AV:N/AC:L/...`` → dict de métricas. Erro se malformado. |
| `cvss_v3_base_score(vector: str \| None) -> float \| None` | função | Score base 0–10 de um vetor v3.0/v3.1; ``None`` p/ outra versão. |

### `src/ori_vuln_feeds/fixtures.py`

Fixtures sintéticas no formato real de cada fonte (sem rede/chave).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `get_fixture(name: str) -> Any` | função | Cópia profunda da fixture (quem chama pode mutar sem contaminar). |
| `load_demo_store() -> VulnerabilityStore` | função | Store com as 5 fixtures fundidas (2 CVEs fictícios). Sem rede. |

### `src/ori_vuln_feeds/models.py`

Modelo normalizado de vulnerabilidade — ORI SIEM (código original).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `VulnFeedError` | classe | Erro de validação/ingestão de feed de vulnerabilidades. |
| `is_cve_id(value: Any) -> bool` | função | True se o valor tem forma de ID CVE. |
| `is_ghsa_id(value: Any) -> bool` | função | True se o valor tem forma de ID GHSA. |
| `normalize_id(value: Any) -> str` | função | Valida e normaliza um ID de vulnerabilidade (CVE/GHSA/genérico). |
| `normalize_severity(value: Any) -> str \| None` | função | Rótulo de severidade canônico, ou None se desconhecido/ausente. |
| `severity_from_cvss(score: float \| None) -> str \| None` | função | Faixas oficiais CVSS v3: 0 none, <4 low, <7 medium, <9 high, ≥9 critical. |
| `clean_text(value: Any, limit: int = MAX_TEXT_LEN) -> str` | função | Texto aparado e truncado no limite; ausente vira vazio. |
| `parse_datetime(value: Any) -> datetime \| None` | função | Data ISO/comum/datetime para datetime UTC; inválida é erro. |
| `parse_score(value: Any, *, low: float, high: float, name: str) -> float \| None` | função | Número (ou string numérica) dentro de [low, high]; fora disso, erro. |
| `AffectedPackage` | classe | Produto/pacote afetado, com faixas vulneráveis e versões corrigidas. |
| `AffectedPackage.key(self) -> tuple[str, str]` | método | Chave de fusão do pacote: (ecossistema, nome minúsculo). |
| `AffectedPackage.merge(self, other: 'AffectedPackage') -> None` | método | Funde faixas/versões de outro pacote igual, sem duplicar. |
| `AffectedPackage.from_dict(cls, data: dict[str, Any]) -> 'AffectedPackage'` | método | Reconstrói pacote de ``to_dict()`` (export/import). |
| `AffectedPackage.to_dict(self) -> dict[str, Any]` | método | Serializa o pacote afetado em dict pronto para JSON. |
| `VulnerabilityRecord` | classe | Vulnerabilidade normalizada, fundível entre fontes. |
| `VulnerabilityRecord.canonical_id(self) -> str` | método | ID canônico do registro: CVE quando conhecido, senão o id. |
| `VulnerabilityRecord.all_ids(self) -> list[str]` | método | Todos os IDs conhecidos (id, CVE e aliases), sem duplicar. |
| `VulnerabilityRecord.merge(self, other: 'VulnerabilityRecord') -> None` | método | Funde o mesmo CVE vindo de outra fonte (conservador, sem inventar). |
| `VulnerabilityRecord.from_dict(cls, data: dict[str, Any]) -> 'VulnerabilityRecord'` | método | Reconstrói de ``to_dict()`` preservando fontes/aliases/KEV/ |
| `VulnerabilityRecord.to_dict(self) -> dict[str, Any]` | método | Serializa o registro em dict pronto para JSON. |
| `ParseResult` | classe | Resultado de um conector: registros bons + quarentena (rejeitados). |
| `ParseResult.accepted(self) -> int` | método | Nº de registros aceitos no parse. |
| `ParseResult.total(self) -> int` | método | Aceitos + rejeitados. |
| `ParseResult.to_dict(self) -> dict[str, Any]` | método | Serializa o resultado (contadores, erros e registros). |

### `src/ori_vuln_feeds/scoring.py`

Score de risco de vulnerabilidade 0–100 — explicável, sem caixa-preta.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ExposureContext` | classe | Onde o ativo vive: exposição de rede + criticidade para o negócio. |
| `ExposureContext.points(self) -> float` | método | Pontos de exposição + criticidade (0–10). |
| `RiskAssessment` | classe | Resultado do score: total, banda, prioridade, motivos e lacunas. |
| `RiskAssessment.to_dict(self) -> dict[str, Any]` | método | Serializa a avaliação em dict pronto para JSON. |
| `score_risk(record: VulnerabilityRecord, exposure: ExposureContext \| str \| None = None, *, asset_criticality: str \| None = None, now: datetime \| None = None) -> RiskAssessment` | função | Pontua um registro. ``now`` injetável p/ testes determinísticos. |
| `rank_records(records: Iterable[VulnerabilityRecord], exposure: ExposureContext \| str \| None = None, *, asset_criticality: str \| None = None, now: datetime \| None = None) -> list[tuple[VulnerabilityRecord, RiskAssessment]]` | função | Ordena por risco desc.; desempate KEV > EPSS > CVSS > id. |

### `src/ori_vuln_feeds/store.py`

Coleção em memória com deduplicação/fusão entre fontes.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `VulnerabilityStore` | classe | Coleção em memória que funde o mesmo CVE entre fontes. |
| `VulnerabilityStore.get(self, vuln_id: str) -> VulnerabilityRecord \| None` | método | Busca por CVE, GHSA ou qualquer alias conhecido. |
| `VulnerabilityStore.all(self) -> list[VulnerabilityRecord]` | método | Todos os registros, ordenados pelo ID canônico. |
| `VulnerabilityStore.add(self, record: VulnerabilityRecord) -> bool` | método | True se novo; False se fundido a registro(s) existente(s). |
| `VulnerabilityStore.add_many(self, records: Iterable[VulnerabilityRecord]) -> tuple[int, int]` | método | Devolve (novos, fundidos). |
| `VulnerabilityStore.ingest(self, result: ParseResult) -> tuple[int, int]` | método | Ingere os registros de um ParseResult; devolve (novos, fundidos). |
| `VulnerabilityStore.ranked(self, exposure: ExposureContext \| str \| None = None, *, asset_criticality: str \| None = None, now: datetime \| None = None) -> list[tuple[VulnerabilityRecord, RiskAssessment]]` | método | Registros ordenados por risco, com a avaliação de cada um. |
| `VulnerabilityStore.export_json(self) -> str` | método | Exporta todos os registros como texto JSON. |
| `VulnerabilityStore.import_json(self, data: Any, *, strict: bool = False) -> tuple[int, int, int]` | método | Reimporta ``export_json()`` (lista, ``{records: [...]}`` ou |
| `VulnerabilityStore.summary(self) -> dict[str, Any]` | método | Resumo: total, KEV, cobertura EPSS/CVSS e fontes. |

### `src/siem_soar/__init__.py`

SIEM+SOAR open source original — núcleo de detecção e resposta.

Sem símbolos públicos de topo.

### `src/siem_soar/__main__.py`

CLI: PYTHONPATH=src python3 -m siem_soar --regras regras --playbooks playbooks --eventos exemplos/eventos.jsonl

| Símbolo | Tipo | Descrição |
|---|---|---|
| `main(argv: list[str] \| None = None) -> int` | função | CLI do núcleo: lê eventos, processa no Engine e imprime o resumo JSON; retorna 0. |

### `src/siem_soar/cases.py`

Casos SOC, SLA e MTTA/MTTR (original, dados sintéticos no MVP).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `CaseError` | classe | Transição inválida, caso inexistente ou violação de tenant. |
| `Case` | classe | Caso SOC aberto a partir de um alerta, com SLA e linha do tempo. |
| `Case.ack_deadline(self) -> datetime` | método | Prazo de reconhecimento (criação + SLA de ack). |
| `Case.resolve_deadline(self) -> datetime` | método | Prazo de resolução (criação + SLA de resolução). |
| `Case.sla_state(self, now: datetime \| None = None) -> dict[str, Any]` | método | Estado do SLA no instante dado: prazos, estouros e tempos. |
| `Case.to_dict(self, now: datetime \| None = None) -> dict[str, Any]` | método | Serializa o caso com SLA calculado no instante dado. |
| `CaseManager` | classe | Fila de casos em memória, isolada por tenant, com métricas SOC. |
| `CaseManager.open_case(self, alert: Alert \| dict[str, Any], *, at: datetime \| None = None) -> tuple[Case, bool]` | método | Abre caso do alerta (dedupe por tenant+alerta). |
| `CaseManager.get(self, case_id: str, *, tenant_id: str \| None = None) -> Case` | método | Lê caso; com tenant informado, outro tenant não enxerga. |
| `CaseManager.list(self, *, tenant_id: str \| None = None, status: str \| None = None) -> list[Case]` | método | Fila priorizada: severidade desc., depois mais antigo primeiro. |
| `CaseManager.assign(self, case_id: str, assignee: str, *, actor: str = 'soc', at: datetime \| None = None, tenant_id: str \| None = None) -> Case` | método | Atribui responsável; primeira atribuição conta como ack. |
| `CaseManager.transition(self, case_id: str, status: str, *, actor: str = 'soc', at: datetime \| None = None, note: str = '', tenant_id: str \| None = None) -> Case` | método | Move o caso validando a máquina de estados e os marcos de SLA. |
| `CaseManager.add_note(self, case_id: str, note: str, *, actor: str = 'soc', at: datetime \| None = None, tenant_id: str \| None = None) -> Case` | método | Registra nota do analista na linha do tempo. |
| `CaseManager.record_execution(self, case_id: str, execution: dict[str, Any], *, actor: str = 'soar', at: datetime \| None = None, tenant_id: str \| None = None) -> Case` | método | Anexa execução SOAR (passos/aprovação) à linha do tempo. |
| `CaseManager.metrics(self, *, tenant_id: str \| None = None, now: datetime \| None = None) -> dict[str, Any]` | método | MTTA/MTTR, cumprimento de SLA, estouros e fila por severidade. |

### `src/siem_soar/connectors.py`

Conectores de entrada (ingestão) e de saída (ações SOAR).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `normalize(event: Event) -> Event` | função | Normaliza o evento no local (schema canônico via ingest, ou aliases/inferência de logon) e o devolve. |
| `JsonlConnector` | classe | Lê eventos JSONL (1 JSON por linha) de arquivo ou iterável. |
| `JsonlConnector.read(self, source: str \| Path \| Iterable[str]) -> Iterator[Event]` | método | Gera eventos normalizados de arquivo, texto ou iterável de linhas JSONL; linha inválida vira campo message. |
| `SyslogConnector` | classe | Parser syslog RFC3164/ISO + extração SSH e pares chave=valor. |
| `SyslogConnector.parse_line(self, line: str) -> Event` | método | Converte uma linha syslog em Event, extraindo host, processo, SSH e pares chave=valor. |
| `SyslogConnector.read(self, source: str \| Path \| Iterable[str]) -> Iterator[Event]` | método | Gera eventos de arquivo, texto ou iterável de linhas syslog, ignorando linhas vazias. |
| `ConnectorError` | classe | Erro de conector de saída (parâmetro inválido ou ação recusada). |
| `WebhookConnector` | classe | POST JSON p/ Slack/Teams/n8n/etc. Token via env, nunca no YAML. |
| `WebhookConnector.run(self, params: dict[str, Any]) -> dict[str, Any]` | método | Simula ou envia o POST JSON (HTTPS público; token_env fail-closed). |
| `FileConnector` | classe | Grava JSONL local: notificação, ticket ou nota de caso. |
| `FileConnector.run(self, params: dict[str, Any]) -> dict[str, Any]` | método | Simula (dry_run) ou acrescenta o registro sanitizado ao JSONL local. |
| `FileConnector.rollback(self, params: dict[str, Any], result: Any = None) -> dict[str, Any]` | método | Rollback de arquivo = registro de retratação (append-only). |
| `BlocklistConnector` | classe | Bloqueio de IP via arquivo de blocklist (firewall consome depois). |
| `BlocklistConnector.run(self, params: dict[str, Any]) -> dict[str, Any]` | método | Valida IP/TTL, sanitiza o motivo e simula ou grava o bloqueio. |
| `BlocklistConnector.prune_expired(self) -> dict[str, Any]` | método | Remove bloqueios vencidos (TTL é aplicado, não só anotado). |
| `BlocklistConnector.rollback(self, params: dict[str, Any], result: Any = None) -> dict[str, Any]` | método | Desbloqueia o IP (rollback do passo firewall.block_ip). |
| `EnrichConnector` | classe | Enriquecimento offline de IP (sem chamada externa). |
| `EnrichConnector.run(self, params: dict[str, Any]) -> dict[str, Any]` | método | Classifica o escopo do IP (loopback/privado/reservado/público) sem chamada externa. |
| `default_registry(dry_run: bool = True, base_dir: str \| Path = 'saida-soar') -> dict[str, Any]` | função | Monta o registro padrão de conectores SOAR por nome de ação. |

### `src/siem_soar/correlation.py`

Correlação temporal sobre acertos de regras de detecção.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `parse_timespan(value: Any) -> timedelta` | função | Converte duração (número = segundos, ou 30s/5m/1h/1d) em timedelta; inválida levanta RuleError. |
| `Correlator` | classe | Janela deslizante por (regra de correlação, chave de grupo). |
| `Correlator.feed(self, rule_id: str, event: Event) -> list[Alert]` | método | Registra o acerto nas janelas dos grupos afetados e devolve os alertas de correlação disparados. |

### `src/siem_soar/cti.py`

CTI (Cyber Threat Intelligence) original — IOCs offline, sem rede.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `CtiError` | classe | Erro de validação/ingestão CTI (item ou entrada inteira). |
| `refang(value: str) -> str` | função | Desfaz defang comum de relatório (``hxxp://a[.]b`` → URL real). |
| `normalize_value(ioc_type: str, value: Any) -> tuple[str, str]` | função | Valida e normaliza; devolve ``(tipo_canônico, valor_normalizado)``. |
| `parse_confidence(value: Any, default: float = 50.0) -> float` | função | 0–100. ``<=1`` = fração; string com ``%`` aceita. Fora disso, erro. |
| `Indicator` | classe | IOC normalizado com confiança por fonte, validade, tags e estado de revogação. |
| `Indicator.key(self) -> tuple[str, str]` | método | Chave de deduplicação (tipo, valor normalizado). |
| `Indicator.sources(self) -> list[str]` | método | Fontes que reportaram o IOC, ordenadas. |
| `Indicator.confidence(self) -> float` | método | Fusão OU-probabilístico das fontes (sem decaimento). |
| `Indicator.expires_at(self) -> datetime` | método | Expiração explícita ou last_seen + TTL padrão do tipo. |
| `Indicator.is_active(self, at: datetime \| None = None) -> bool` | método | True se não revogado e dentro da janela de validade no instante dado. |
| `Indicator.effective_confidence(self, at: datetime \| None = None) -> float` | método | Confiança com decaimento (meia-vida por tipo desde last_seen). |
| `Indicator.merge(self, other: 'Indicator') -> None` | método | Funde duplicata: fonte nova soma, mesma fonte fica o maior. |
| `Indicator.to_dict(self) -> dict[str, Any]` | método | Serializa o indicador (confiança fundida, fontes, datas ISO, tags) para JSON. |
| `IngestResult` | classe | Contadores de uma ingestão CTI: aceitos, fundidos, rejeitados e erros guardados. |
| `IngestResult.total(self) -> int` | método | Total de itens processados (aceitos + fundidos + rejeitados). |
| `IngestResult.to_dict(self) -> dict[str, Any]` | método | Serializa contadores e erros da ingestão para JSON. |
| `IndicatorStore` | classe | Coleção em memória indexada por (tipo, valor). Sem persistência |
| `IndicatorStore.get(self, ioc_type: str, value: Any) -> Indicator \| None` | método | Busca indicador por tipo/valor normalizados; inválido ou ausente devolve None. |
| `IndicatorStore.all(self) -> list[Indicator]` | método | Todos os indicadores, ordenados por (tipo, valor). |
| `IndicatorStore.add(self, indicator: Indicator) -> bool` | método | True se novo; False se duplicata fundida (dedupe). |
| `IndicatorStore.add_record(self, record: dict[str, Any], *, source: str = 'manual', now: datetime \| None = None) -> bool` | método | Valida um registro genérico e o adiciona/funde; True se era novo. |
| `IndicatorStore.remove(self, ioc_type: str, value: Any) -> bool` | método | Remove o indicador da chave; True se existia. |
| `IndicatorStore.revoke(self, ioc_type: str, value: Any) -> bool` | método | Marca o indicador como revogado (para de casar); True se existia. |
| `IndicatorStore.add_allowlist(self, ioc_type: str, value: Any) -> None` | método | Conhecido-bom: nunca casa, mesmo se um feed o listar. |
| `IndicatorStore.allowlist(self) -> list[dict[str, str]]` | método | Allowlist ordenada como registros {type, value} (exportável). |
| `IndicatorStore.purge_expired(self, at: datetime \| None = None) -> int` | método | Remove indicadores expirados no instante dado e devolve quantos saíram. |
| `IndicatorStore.active(self, at: datetime \| None = None) -> list[Indicator]` | método | Indicadores ativos, acima do limiar de confiança e fora da allowlist. |
| `IndicatorStore.ingest_json(self, data: Any, *, source: str = 'json', now: datetime \| None = None, strict: bool = False) -> IngestResult` | método | Dict/list já parseado, ou texto JSON / JSONL. |
| `IndicatorStore.ingest_csv(self, text: str, *, source: str = 'csv', now: datetime \| None = None, strict: bool = False) -> IngestResult` | método | CSV com cabeçalho; colunas type/value (ou indicator/ioc) etc. |
| `IndicatorStore.ingest_stix(self, data: Any, *, source: str = 'stix', now: datetime \| None = None, strict: bool = False) -> IngestResult` | método | Bundle STIX-like (dict ou texto JSON). Objetos que não são |
| `IndicatorStore.load_file(self, path: str \| Path, *, source: str \| None = None, now: datetime \| None = None, strict: bool = False) -> IngestResult` | método | Arquivo local .json/.jsonl/.csv (formato pelo sufixo/conteúdo). |
| `IndicatorStore.export_json(self) -> str` | método | Exporta todos os indicadores como texto JSON indentado. |
| `IndicatorStore.export_state(self) -> dict[str, Any]` | método | Estado completo exportável: indicadores + allowlist + limiar. |
| `IndicatorStore.import_state(self, data: Any, *, source: str = 'import', now: datetime \| None = None, strict: bool = False) -> IngestResult` | método | Reimporta :meth:`export_state` (dict ou texto JSON). |
| `IndicatorStore.lookup(self, ioc_type: str, value: Any, *, at: datetime \| None = None) -> Indicator \| None` | método | Match exato de um valor já tipado (respeita expiração/allowlist). |
| `IndicatorStore.match_event(self, event: Event \| dict[str, Any], *, at: datetime \| None = None, scan_text: bool = True) -> list['IndicatorMatch']` | método | Casa IOCs ativos contra campos do evento (dict aninhado ou plano, |
| `IndicatorStore.enrich_event(self, event: Event, *, at: datetime \| None = None) -> list['IndicatorMatch']` | método | Anota o evento com ``threat.*`` e devolve os matches. |
| `IndicatorMatch` | classe | Casamento de um IOC com um campo do evento, com confiança efetiva no instante do match. |
| `IndicatorMatch.severity(self) -> str` | método | Severidade derivada da confiança efetiva (critical/high/medium/low). |
| `IndicatorMatch.to_dict(self) -> dict[str, Any]` | método | Serializa o match (IOC, campo, tipo, severidade, confiança, fontes, expiração). |
| `IndicatorMatch.alert_for(self, event: Event) -> Alert` | método | Cria o Alert kind=cti do match para o evento, com contexto e descrição do casamento. |

### `src/siem_soar/engine.py`

Orquestração: evento -> regras -> correlação -> alerta -> SOAR.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `Engine` | classe | Orquestra regras de detecção, correlação, CTI opcional e playbooks SOAR por evento. |
| `Engine.from_paths(cls, rules_dir: str \| Path, playbooks_dir: str \| Path \| None = None, **kwargs) -> 'Engine'` | método | Carrega regras e playbooks dos diretórios dados e constrói o Engine. |
| `Engine.process(self, event: Event, approved_steps: Iterable[str] = (), approvals: Iterable[Approval] = (), approved_by: str = '') -> dict[str, Any]` | método | Retorna detecções, alertas (detecção+correlação) e execuções SOAR. |
| `Engine.process_many(self, events: Iterable[Event], **kwargs) -> list[dict[str, Any]]` | método | Processa vários eventos em sequência e devolve a lista de resultados. |

### `src/siem_soar/ingest.py`

Ingestão universal e normalização automática do ORI SIEM.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `Detection` | classe | Resultado da detecção de formato: nome, confiança 0..1 e motivo. |
| `QuarantineRecord` | classe | Registro rejeitado na ingestão, com formato, motivo e origem. |
| `QuarantineRecord.to_dict(self) -> dict[str, Any]` | método | Serializa a quarentena truncando o conteúdo bruto a 2000 caracteres. |
| `ParseResult` | classe | Resultado de parse_any: evento normalizado ou quarentena, formato, confiança e erros. |
| `ParseResult.ok(self) -> bool` | método | True quando há evento parseado (não foi para a quarentena). |
| `IngestBatch` | classe | Lote de ingestão: eventos, registros em quarentena e estatísticas. |
| `parse_timestamp_any(value: Any, default_timezone: str = 'UTC', reference_year: int \| None = None) -> tuple[datetime \| None, bool]` | função | Retorna (datetime UTC, timezone_foi_assumido). |
| `normalize_severity(value: Any, fmt: str = '') -> str \| None` | função | Mapeia severidade numérica ou textual para o vocabulário canônico. |
| `normalize_fields(raw_fields: dict[str, Any], raw: Any, fmt: str, confidence: float, source: str = 'auto', default_timezone: str = 'UTC', reference_year: int \| None = None) -> Event` | função | Mapeia campos de qualquer parser p/ o schema canônico ORI/ECS/OCSF. |
| `detect_format(raw: Any, filename: str \| None = None) -> Detection` | função | Detecta o formato de um registro (dict, lista ou texto) com confiança e motivo. |
| `parse_any(raw: Any, source: str = 'auto', default_timezone: str = 'UTC', reference_year: int \| None = None, filename: str \| None = None, max_bytes: int = MAX_RECORD_BYTES) -> ParseResult` | função | Detecta o formato de UM registro e normaliza. Nunca levanta. |
| `event_dedup_key(event: Event) -> str` | função | Chave de deduplicação exata: timestamp + fingerprint estável dos campos. |
| `deduplicate_events(events: Iterable[Event]) -> tuple[list[Event], int]` | função | Remove duplicatas exatas (mesmo instante e conteúdo), mantendo a 1ª ocorrência. |
| `parse_many(data: Any, source: str = 'auto', default_timezone: str = 'UTC', reference_year: int \| None = None, filename: str \| None = None, schema: 'SchemaRegistry \| None' = None, dedupe: bool = False, max_records: int = MAX_RECORDS) -> IngestBatch` | função | Arquivo/texto/bytes/iterável -> eventos + quarentena + stats. |
| `SchemaRegistry` | classe | Evolução de schema: campo novo é registrado, nunca quebra. |
| `SchemaRegistry.observe(self, event: Event) -> dict[str, Any]` | método | Registra campos/tipos do evento, anota novidades/conflitos nele e devolve o resumo da observação. |
| `SchemaRegistry.summary(self) -> dict[str, Any]` | método | Resumo do schema: versão, fingerprint, eventos vistos e campos com tipos/contagens. |
| `UniversalConnector` | classe | Aceita qualquer formato (misturado) de arquivo/texto/iterável. |
| `UniversalConnector.read_batch(self, source: Any) -> IngestBatch` | método | Lê a fonte (arquivo/texto/iterável) como lote e guarda em last_batch. |
| `UniversalConnector.read(self, source: Any) -> Iterator[Event]` | método | Gera os eventos normalizados da fonte, descartando a quarentena (ver last_batch). |
| `UniversalConnector.quarantined(self) -> list[QuarantineRecord]` | método | Registros em quarentena do último lote lido (vazio se nenhum). |

### `src/siem_soar/models.py`

Modelos centrais (código original, Apache-2.0 proposta).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `severity_rank(name: str) -> int` | função | Posição da severidade na escala (informational..critical); desconhecida vale low. |
| `parse_timestamp(value: Any) -> datetime` | função | Converte datetime, epoch (s/ms) ou texto ISO em datetime com fuso; inválido/ausente vira agora (UTC). |
| `Event` | classe | Evento normalizado: campos planos pontilhados, timestamp, origem, id e registro bruto. |
| `Event.from_dict(cls, data: dict[str, Any], source: str = 'json') -> 'Event'` | método | Cria Event achatando o dict e extraindo o timestamp dos campos conhecidos. |
| `Event.get(self, name: str, default: Any = None) -> Any` | método | Lê campo pelo nome canônico, tolerando aliases comuns; ausente devolve o padrão. |
| `Event.fingerprint(self) -> str` | método | Hash curto e estável dos campos (JSON ordenado), para deduplicação. |
| `Event.to_dict(self) -> dict[str, Any]` | método | Serializa id, @timestamp ISO, origem e campos planos. |
| `flatten(data: Any, prefix: str = '', _depth: int = 0) -> dict[str, Any]` | função | Achata dicts aninhados em chaves pontilhadas, preservando listas e escalares. |
| `Alert` | classe | Alerta de detecção/correlação/CTI: regra, severidade, eventos, grupo, tags e contexto. |
| `Alert.to_dict(self) -> dict[str, Any]` | método | Serializa o alerta com created_at em ISO. |

### `src/siem_soar/playbooks.py`

Playbooks SOAR em YAML: gatilho, passos, aprovação e trilha.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `PlaybookError` | classe | Erro de validação ou execução de playbook. |
| `sanitize_params(value: Any, _depth: int = 0) -> Any` | função | Cópia p/ auditoria/arquivo sem segredos e com tamanho limitado. |
| `render(value: Any, context: dict[str, Any]) -> Any` | função | Resolve templates {{ caminho }} em valores/dicts/listas sem eval, preservando o tipo se for só o template. |
| `eval_when(expression: str \| None, context: dict[str, Any]) -> bool` | função | Avalia expressão when (comparações ligadas por and, severidade por rank); vazia é True. |
| `Approval` | classe | Aprovação humana vinculada a playbook+passo+alerta, com validade. |
| `Approval.valid_for(self, playbook_id: str, step_id: str, alert_id: str, now: datetime \| None = None) -> bool` | método | True se vínculo confere e não venceu. |
| `Playbook` | classe | Playbook SOAR: gatilho (regras/tags/severidade mínima) e passos ordenados. |
| `Playbook.from_dict(cls, data: dict[str, Any]) -> 'Playbook'` | método | Valida e constrói Playbook de dict YAML (estrito, fail-closed). |
| `Playbook.triggered_by(self, alert: Alert) -> bool` | método | True se o alerta casa com o gatilho (regra, tag ou severidade mínima definidos). |
| `load_playbooks(paths: Iterable[str \| Path]) -> list[Playbook]` | função | Carrega playbooks YAML de arquivos/diretórios, ignorando documentos sem id/steps. |
| `Execution` | classe | Resultado da execução de um playbook: status geral e trilha dos passos. |
| `Execution.to_dict(self) -> dict[str, Any]` | método | Serializa execução completa (id, horários, tenant, passos). |
| `PlaybookExecutor` | classe | Executa playbooks passo a passo via registro de conectores, com aprovação e trilha. |
| `PlaybookExecutor.rollback_execution(self, execution: Execution, alert: Alert) -> Execution` | método | Reversão manual de execução concluída/parcial (ordem inversa). |
| `PlaybookExecutor.run(self, playbook: Playbook, alert: Alert, approved_steps: Iterable[str] = (), skip_steps: Iterable[str] = (), approvals: Iterable[Approval] = (), approved_by: str = '', allow_replay: bool = False) -> Execution` | método | Roda os passos (when, aprovação, retries, on_error, rollback). |

### `src/siem_soar/rules.py`

Motor de regras estilo Sigma (implementação original).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `RuleError` | classe | Erro de validação, matching ou condição de regra. |
| `match_value(actual: Any, expected: Any, modifier: str \| None, _depth: int = 0) -> bool` | função | Compara valor do evento com o esperado conforme o modificador (eq/contains/re/in/cidr etc.); lista é OR. |
| `match_selection(event: Event, selection: Any, _depth: int = 0) -> bool` | função | Avalia uma seleção contra o evento: campos em AND, lista de mapas em OR. |
| `eval_condition(condition: str, results: dict[str, bool]) -> bool` | função | Avalia a condição sem eval(): parser recursivo próprio, com limites. |
| `Rule` | classe | Regra de detecção estilo Sigma ou de correlação, com logsource, seleções e tags. |
| `Rule.from_dict(cls, data: dict[str, Any]) -> 'Rule'` | método | Valida e constrói Rule de dict YAML (exige id/title e condition, salvo correlação). |
| `Rule.is_correlation(self) -> bool` | método | True se a regra é de correlação temporal (tem bloco correlation). |
| `Rule.matches_logsource(self, event: Event) -> bool` | método | True se os campos de logsource presentes no evento casam com os da regra. |
| `Rule.match(self, event: Event) -> bool` | método | True se o evento casa com logsource e com a condição das seleções (correlação nunca casa direto). |
| `Rule.alert_for(self, event: Event) -> Alert` | método | Monta o Alert de detecção da regra para o evento, com contexto básico. |
| `load_rules(paths: Iterable[str \| Path]) -> list[Rule]` | função | Carrega regras YAML de arquivos/diretórios, recusando id duplicado e ignorando formatos legados. |

### `src/siem_soar/soc.py`

Pipeline SOC ponta a ponta: ingestão -> detecção/CTI -> caso -> SOAR.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `SocPipeline` | classe | Engine + CaseManager com retomada de aprovação SOAR por caso. |
| `SocPipeline.ingest(self, raw: Any, *, source: str = 'soc', approved_steps: Iterable[str] = ()) -> dict[str, Any]` | método | Registro bruto (dict/texto) -> normaliza, detecta, abre casos. |
| `SocPipeline.process(self, event: Event, *, approved_steps: Iterable[str] = ()) -> dict[str, Any]` | método | Evento normalizado -> alertas, casos (dedupe) e execuções SOAR. |
| `SocPipeline.process_many(self, raws: Iterable[Any], **kwargs) -> list[dict[str, Any]]` | método | Processa registros brutos em sequência (ordem preservada). |
| `SocPipeline.pending_approvals(self) -> list[dict[str, Any]]` | método | Passos destrutivos aguardando decisão humana, por caso. |
| `SocPipeline.approve(self, case_id: str, step_id: str, *, approver: str, at: datetime \| None = None) -> dict[str, Any]` | método | Aprova e executa só o passo pendente (sem duplicar os feitos). |
| `SocPipeline.reject(self, case_id: str, step_id: str, *, approver: str, at: datetime \| None = None, reason: str = '') -> Case` | método | Recusa o passo pendente; nada executa e a decisão é auditada. |
| `alert_from_vuln(record: Any, assessment: Any, *, tenant_id: str = '', environment: str = 'prod', asset: str = '', at: datetime \| None = None) -> Alert` | função | Converte registro+score de vulnerabilidade (KEV/EPSS/CVSS) em alerta. |

### `src/siem_soar/tenancy.py`

Multi-tenancy e IAM avançado do ORI SIEM (código original).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `TenancyError` | classe | Erro de configuração/uso de tenant, identidade ou escopo. |
| `AuthorizationError` | classe | Acesso negado pela política RBAC+ABAC (deny-by-default). |
| `normalize_tenant_id(value: str) -> str` | função | Normaliza e valida id de tenant/ambiente (slug seguro, sem wildcard). |
| `Tenant` | classe | Cliente isolado: identidade, estado, ambientes e política própria. |
| `TenantEnvironment` | classe | Escopo concreto de dados: um tenant + um ambiente. |
| `TenantEnvironment.key(self) -> str` | método | Chave de partição ``tenant/ambiente``. |
| `TenantUser` | classe | Especialista/usuário administrado centralmente (identidade global). |
| `RoleAssignment` | classe | Papel concedido a um usuário num escopo explícito e com validade. |
| `RoleAssignment.active_at(self, moment: datetime) -> bool` | método | Verdadeiro se a concessão não expirou no instante dado. |
| `RoleAssignment.covers(self, scope: TenantEnvironment \| None) -> bool` | método | Verdadeiro se o escopo está dentro desta concessão. |
| `Principal` | classe | Sujeito autenticado: usuário, atribuições e atributos de sessão. |
| `Principal.user_id(self) -> str` | método | Id do usuário autenticado. |
| `Decision` | classe | Resultado explicável de autorização. |
| `Decision.require(self) -> None` | método | Levanta AuthorizationError se negado; retorna None se permitido. |
| `BreakGlassGrant` | classe | Acesso emergencial temporário, justificado e aprovado por terceiro. |
| `BreakGlassGrant.active_at(self, moment: datetime) -> bool` | método | Verdadeiro enquanto não expirou. |
| `PolicyEngine` | classe | Motor RBAC+ABAC deny-by-default com separação de funções. |
| `PolicyEngine.register_tenant(self, tenant: Tenant) -> Tenant` | método | Registra/atualiza tenant conhecido pelo motor. |
| `PolicyEngine.create_break_glass(self, *, user_id: str, tenant_id: str, permissions: Iterable[str], reason: str, approved_by: str, minutes: int = 30, environments: Iterable[str] = ('prod',), now: datetime \| None = None) -> BreakGlassGrant` | método | Cria break-glass curto; autoaprovação e justificativa vazia negam. |
| `PolicyEngine.revoke_break_glass(self, grant_id: str) -> bool` | método | Revoga um grant de break-glass antes do TTL; True se existia. |
| `PolicyEngine.revoke_break_glass_for_user(self, user_id: str, tenant_id: str \| None = None) -> int` | método | Revoga grants de um usuário (offboarding), opcionalmente por tenant. |
| `PolicyEngine.revoke_break_glass_for_tenant(self, tenant_id: str) -> int` | método | Revoga todos os grants de um tenant (suspensão/offboarding). |
| `PolicyEngine.authorize(self, principal: Principal, permission: str, scope: TenantEnvironment \| None = None, *, resource: Mapping[str, Any] \| None = None, purpose: str = '', now: datetime \| None = None) -> Decision` | método | Decide RBAC+ABAC; qualquer dúvida resulta em negação explicada. |
| `Session` | classe | Sessão autenticada revogável, ligada a método e MFA. |
| `Session.active_at(self, moment: datetime) -> bool` | método | Verdadeiro se não revogada e não expirada. |
| `SessionManager` | classe | Emite/valida/revoga sessões opacas (token nunca é guardado em claro). |
| `SessionManager.issue(self, user_id: str, *, auth_method: str = 'oidc', mfa_verified: bool = False, network: str = '', now: datetime \| None = None) -> tuple[str, Session]` | método | Emite token opaco e sessão; devolve o token uma única vez. |
| `SessionManager.validate(self, token: str, *, now: datetime \| None = None, expected_network: str \| None = None) -> Session` | método | Valida token; expirado/revogado/desconhecido levanta erro. |
| `SessionManager.active_session(self, session_id: str, user_id: str, *, now: datetime \| None = None) -> Session \| None` | método | Sessão ativa por id+usuário (p/ validar principal de sessão). |
| `SessionManager.revoke(self, token: str, *, now: datetime \| None = None) -> bool` | método | Revoga pelo token; verdadeiro se havia sessão ativa. |
| `SessionManager.revoke_user(self, user_id: str, *, now: datetime \| None = None) -> int` | método | Revoga todas as sessões de um usuário (offboarding/incidente). |
| `FederatedClaims` | classe | Claims já verificadas pelo protocolo OIDC/SAML. |
| `IdentityProvider` | classe | Interface de provedor: protocolo verifica assinatura; aqui mapeia. |
| `IdentityProvider.to_claims(self, raw: Mapping[str, Any]) -> FederatedClaims` | método | Converte claims brutas verificadas em FederatedClaims. |
| `OidcClaimsAdapter` | classe | Mapeia claims OIDC (iss/aud/exp/amr/acr/groups) já verificadas. |
| `OidcClaimsAdapter.to_claims(self, raw: Mapping[str, Any], *, now: datetime \| None = None) -> FederatedClaims` | método | Valida iss/aud/exp e detecta MFA por amr/acr. |
| `SamlClaimsAdapter` | classe | Mapeia atributos SAML de asserção já validada (XML-DSig fora daqui). |
| `SamlClaimsAdapter.to_claims(self, raw: Mapping[str, Any], *, now: datetime \| None = None) -> FederatedClaims` | método | Valida emissor/audiência/validade e AuthnContext com MFA. |
| `assignments_from_claims(claims: FederatedClaims, tenant_id: str, group_role_map: Mapping[str, str], *, environments: Iterable[str] = (), expires_at: datetime \| None = None) -> tuple[RoleAssignment, ...]` | função | Grupos federados -> papéis, só via mapa explícito (allowlist). |
| `TenantKeyring` | classe | Chaves por tenant derivadas de chave-mestra (KMS/HSM em produção). |
| `TenantKeyring.key_version(self, tenant_id: str) -> int` | método | Versão corrente da chave do tenant (novas escritas). |
| `TenantKeyring.rotate(self, tenant_id: str) -> int` | método | Rotaciona a versão e devolve a nova; selos antigos continuam |
| `TenantKeyring.forget_tenant(self, tenant_id: str) -> None` | método | Crypto-shredding: apaga salt/versão; material antigo não abre. |
| `TenantKeyring.sign(self, tenant_id: str, payload: bytes) -> str` | método | Assinatura HMAC hex do payload com a chave do tenant. |
| `TenantKeyring.verify(self, tenant_id: str, payload: bytes, signature: str) -> bool` | método | Verifica assinatura (qualquer versão viva) em tempo constante. |
| `TenantKeyring.seal(self, tenant_id: str, plaintext: bytes) -> str` | método | Sela bytes para o tenant (nonce + fluxo HMAC + tag), base64. |
| `TenantKeyring.unseal(self, tenant_id: str, sealed: str) -> bytes` | método | Abre selo do mesmo tenant; outro tenant/adulteração levanta erro. |
| `AuditLog` | classe | Auditoria append-only encadeada por hash (evidência verificável). |
| `AuditLog.record(self, *, actor: str, action: str, tenant_id: str \| None, environment: str \| None = None, decision: str = 'allow', detail: str = '', now: datetime \| None = None) -> dict[str, Any]` | método | Acrescenta entrada com hash do conteúdo + hash anterior. |
| `AuditLog.verify_chain(self) -> bool` | método | Recalcula a cadeia; falso se algo foi alterado/removido. |
| `AuditLog.for_tenant(self, tenant_id: str) -> list[dict[str, Any]]` | método | Entradas de um tenant (auditor do cliente não vê outros). |
| `TenantStore` | classe | Store particionado por tenant/ambiente com autorização em toda operação. |
| `TenantStore.principal_from_session(self, token: str, *, now: datetime \| None = None, expected_network: str \| None = None) -> Principal` | método | Principal a partir de token de sessão válido (login real). |
| `TenantStore.create_tenant(self, tenant: Tenant, *, actor: Principal \| None = None, now: datetime \| None = None) -> Tenant` | método | Cria tenant e partições; com actor, exige platform_admin. |
| `TenantStore.add_user(self, user: TenantUser) -> TenantUser` | método | Cadastra especialista uma única vez na administração central. |
| `TenantStore.assign(self, assignment: RoleAssignment, *, actor: Principal \| None = None, now: datetime \| None = None) -> RoleAssignment` | método | Concede papel com escopo; tenant_admin só concede no seu tenant. |
| `TenantStore.principal(self, user_id: str, *, mfa_verified: bool = False, auth_method: str = 'oidc', session_id: str = '', network: str = '') -> Principal` | método | Monta principal com as atribuições centrais vigentes do usuário. |
| `TenantStore.disable_user(self, user_id: str, *, actor: Principal \| None = None, now: datetime \| None = None) -> int` | método | Desativa usuário, revoga sessões e break-glass (offboarding). |
| `TenantStore.enable_user(self, user_id: str, *, actor: Principal \| None = None, now: datetime \| None = None) -> TenantUser` | método | Reativa usuário (sessões revogadas não voltam; login novo). |
| `TenantStore.revoke_assignment(self, user_id: str, *, tenant_id: str \| None = None, role: str \| None = None, actor: Principal \| None = None, now: datetime \| None = None) -> int` | método | Retira atribuições (filtro tenant/papel); devolve quantas saíram. |
| `TenantStore.offboard_from_tenant(self, user_id: str, tenant_id: str, *, actor: Principal \| None = None, now: datetime \| None = None) -> dict[str, int]` | método | Tira o especialista de UM cliente sem afetar os demais. |
| `TenantStore.set_tenant_status(self, tenant_id: str, status: str, *, actor: Principal \| None = None, now: datetime \| None = None) -> Tenant` | método | Suspende/reativa/offboarding; suspender revoga break-glass. |
| `TenantStore.export_tenant_data(self, principal: Principal, tenant_id: str, *, now: datetime \| None = None) -> dict[str, Any]` | método | Exporta dados+auditoria do tenant (LGPD/offboarding). |
| `TenantStore.offboard_tenant(self, tenant_id: str, *, actor: Principal \| None = None, purge: bool = False, now: datetime \| None = None) -> dict[str, Any]` | método | Offboarding do cliente; ``purge`` apaga dados e a chave. |
| `TenantStore.rotate_tenant_key(self, principal: Principal, scope: TenantEnvironment, *, now: datetime \| None = None) -> int` | método | Rotaciona chave do tenant (``keys:rotate`` + MFA, auditado). |
| `TenantStore.stamp(record: Mapping[str, Any], scope: TenantEnvironment) -> dict[str, Any]` | método | Carimba tenant/ambiente; registro de outro tenant é recusado. |
| `TenantStore.put(self, principal: Principal, scope: TenantEnvironment, collection: str, record: Mapping[str, Any], *, record_id: str \| None = None, purpose: str = '', overwrite: bool = False, now: datetime \| None = None) -> dict[str, Any]` | método | Grava registro só na partição autorizada, carimbado e assinado. |
| `TenantStore.get(self, principal: Principal, scope: TenantEnvironment, collection: str, record_id: str, *, purpose: str = '', now: datetime \| None = None) -> dict[str, Any] \| None` | método | Lê por id apenas dentro do escopo; outro tenant enxerga nada. |
| `TenantStore.list(self, principal: Principal, scope: TenantEnvironment, collection: str, *, purpose: str = '', now: datetime \| None = None) -> list[dict[str, Any]]` | método | Lista somente a partição do escopo autorizado (cópias profundas). |
| `TenantStore.dashboard_summary(self, principal: Principal, scope: TenantEnvironment, *, purpose: str = '', now: datetime \| None = None) -> dict[str, Any]` | método | Contagens do dashboard apenas do tenant/ambiente autorizado. |
| `TenantStore.tenants_visible_to(self, principal: Principal, *, now: datetime \| None = None) -> list[str]` | método | Tenants que o principal pode ver (platform_admin vê cadastro). |

### `src/siem_soar_mvp.py`

SIEM + SOAR OSS — MVP executável (somente biblioteca padrão do Python 3.10+).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `now_utc() -> datetime` | função | Instante atual em UTC. |
| `parse_ts(value: Any) -> datetime` | função | Aceita ISO-8601, epoch (s/ms) ou ausência (-> agora). Sempre UTC. |
| `iso(dt: datetime) -> str` | função | Formata datetime em ISO-8601 UTC com sufixo Z. |
| `valid_ip(value: Any) -> Optional[str]` | função | Valida e normaliza um IP; inválido devolve None. |
| `valid_port(value: Any) -> Optional[int]` | função | Valida porta 0–65535 como int; inválida devolve None. |
| `dig(obj: dict, *paths) -> Any` | função | Busca a primeira chave presente entre aliases planos ou aninhados (a.b). |
| `stable_id(*parts) -> str` | função | ID curto e estável (SHA-256 truncado) das partes dadas. |
| `normalize(raw: dict, raw_text: str, seq: int) -> dict` | função | Converte um registro bruto (dict) para o evento canônico. |
| `public(event: dict) -> dict` | função | Cópia do evento sem as chaves internas (prefixo _), pronta para serializar. |
| `parse_line(line: str, seq: int, year: Optional[int] = None) -> Optional[dict]` | função | Uma linha -> evento normalizado, ou None se vazia/inválida (quarentena). |
| `Rule` | classe | Regra de correlação do MVP: janela, limiar, severidade, MITRE e playbook associado. |
| `CorrelationEngine` | classe | Janela deslizante em memória; dedup por (regra, entidade) com cooldown = janela. |
| `CorrelationEngine.add(self, event: dict) -> list[dict]` | método | Adiciona o evento e devolve alertas de força bruta, sucesso após falhas e varredura de portas. |
| `PlaybookRunner` | classe | Dry-run por padrão. 'Execução' é simulada (adaptador) e auditada; nunca bloqueia de fato. |
| `PlaybookRunner.run(self, alert: dict, execute: bool = False, approved: Iterable[str] = (), approved_by: str = '') -> list[dict]` | método | Roda o playbook em dry-run/execução simulada com aprovação. |
| `Store` | classe | Persistência opcional em SQLite de eventos, alertas e ações (JSON por linha). |
| `Store.event(self, e: dict) -> None` | método | Persiste o evento na forma pública (sem campos internos). |
| `Store.alert(self, a: dict) -> None` | método | Persiste o alerta pelo alert_id. |
| `Store.action(self, r: dict) -> None` | método | Persiste o registro de ação pelo action_id. |
| `Pipeline` | classe | Pipeline do MVP: ingestão, correlação, playbooks, estatísticas e persistência opcional. |
| `Pipeline.process_line(self, line: str) -> list[dict]` | método | Processa uma linha bruta (quarentena se inválida) e devolve os alertas novos. |
| `Pipeline.process_obj(self, obj: dict) -> list[dict]` | método | Normaliza e processa um objeto já parseado, devolvendo os alertas novos. |
| `Pipeline.summary(self) -> dict` | método | Resumo com estatísticas, alertas e ações acumulados. |
| `demo_lines() -> list[str]` | função | Linhas sintéticas de ataque (força bruta, sucesso, scan, syslog e linha quebrada). |
| `serve(pipeline: Pipeline, host: str, port: int) -> None` | função | Sobe o servidor HTTP (POST /events, GET /health e /alerts) com token opcional via SIEM_TOKEN. |
| `main(argv: Optional[list[str]] = None) -> int` | função | CLI do MVP (demo/ingest/serve); devolve o código de saída. |

## `backend/`

### `backend/mvp.py`

MVP original SIEM+SOAR: ingestao, normalizacao, correlacao, alerta, playbook.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `normalize(raw)` | função | Normaliza registro (JSON em texto ou dict) para o evento mínimo: usuário, ação, categoria e IP de origem. |
| `Correlator` | classe | Correlacionador mínimo: alerta após N falhas de autenticação do mesmo usuário/IP. |
| `Correlator.ingest(self, event)` | método | Ingere um evento; ao atingir o limiar, devolve alerta e playbook simulado e limpa o buffer. |
| `run_playbook(alert)` | função | Devolve o playbook simulado de resposta a força bruta para o alerta. |
| `demo()` | função | Imprime a demo: três falhas de login gerando alerta na terceira. |

## `scripts/`

### `scripts/bench_correlation_quality.py`

Benchmark sintético — correlação, CTI match e scoring de vulnerabilidades.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `pct(sorted_ns: list[int], q: float) -> float` | função | — |
| `record(section: str, scenario: str, ops: int, seconds: float, lat_ns: list[int] \| None = None, extra: str = '') -> dict` | função | — |
| `timed(section: str, scenario: str, ops: int, fn, repeats: int = 1, extra_fn = None) -> dict` | função | Roda fn() `repeats`x (fn reconstrói o estado), mediana do tempo. |
| `timed_lat(section: str, scenario: str, items, fn, extra_fn = None) -> dict` | função | Latência por chamada (perf_counter_ns em volta de cada fn(item)). |
| `table(rows: list[dict]) -> str` | função | — |
| `section(title: str) -> int` | função | — |
| `flush(start: int) -> None` | função | — |
| `corr_rule(rid = 'c1', typ = 'event_count', rules = ('r1',), thr = 5, span = '5m', group = ('user.name', 'source.ip'), field = None) -> Rule` | função | — |
| `ev(i: int, ts_offset_s: float = 0.0, **fields) -> Event` | função | — |
| `quality_checks() -> None` | função | — |
| `bench_correlation(quick: bool) -> None` | função | — |
| `build_store(n: int, cidr_share: float = 0.0) -> IndicatorStore` | função | Store misto sintético: ipv4/domain/sha256 (+ fração CIDR). |
| `bench_cti(quick: bool) -> None` | função | — |
| `bench_scoring(quick: bool) -> None` | função | — |
| `bench_engine(quick: bool) -> None` | função | — |
| `profile_top(label: str, fn, top: int = 8) -> None` | função | — |
| `main() -> int` | função | — |

### `scripts/bench_ingest_quality.py`

Benchmark sintético local de ingestão/parsing do ORI SIEM.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `gen_jsonl(i: int) -> str` | função | Registro i em JSON ECS-like plano (logon). |
| `gen_json_nested(i: int) -> str` | função | Registro i em JSON aninhado (event/user/source/...). |
| `gen_cloudtrail(i: int) -> str` | função | Registro i estilo AWS CloudTrail ConsoleLogin. |
| `gen_syslog3164(i: int) -> str` | função | Registro i em syslog RFC 3164 (sshd). |
| `gen_syslog5424(i: int) -> str` | função | Registro i em syslog RFC 5424 com structured data. |
| `gen_cef(i: int) -> str` | função | Registro i em CEF (firewall, conexão negada). |
| `gen_leef(i: int) -> str` | função | Registro i em LEEF (firewall, conexão negada). |
| `gen_apache(i: int) -> str` | função | Registro i em Apache combined log format. |
| `gen_kv(i: int) -> str` | função | Registro i em key=value de firewall. |
| `gen_windows_xml(i: int) -> str` | função | Registro i em Windows Event XML (4625, falha de logon). |
| `gen_text(i: int) -> str` | função | Registro i em texto livre (WARNING de autenticação). |
| `make_records(name: str, n: int) -> list[str]` | função | n registros do formato `name`; mixed_5fmt alterna os formatos de MIXED. |
| `make_csv_text(n: int) -> str` | função | CSV com cabeçalho de n linhas (só parseável via parse_many). |
| `bench(fn, repeats: int) -> dict` | função | fn() -> (n_ok, n_total). Retorna mediana de tempo entre repetições. |
| `parse_discard(records: list[str])` | função | Callable p/ bench(): parse_any em cada registro, descartando o evento. |
| `pct(sorted_vals: list[float], q: float) -> float` | função | Percentil aproximado (índice truncado) de lista já ordenada; 0.0 se vazia. |
| `run_interleaved(n: int, rounds: int = 5) -> int` | função | Round-robin: chunks de cada formato alternados (ordem rotacionada), |
| `main() -> int` | função | CLI: throughput por formato/componentes, latência, memória e perfil; --json-out grava o resumo. |

### `scripts/bench_performance.py`

Benchmark sintético de performance: ingestão, correlação e CTI (CIDR).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `record(section: str, scenario: str, ops: int, seconds: float, lat_ns: list[int] \| None = None, peak_kib: float = 0.0, extra: str = '') -> dict` | função | — |
| `timed_lat(section: str, scenario: str, items, fn, extra_fn = None) -> dict` | função | Latência por chamada + memória do trecho (estado pré-construído). |
| `bench_ingest(n: int) -> None` | função | — |
| `bench_cti(quick: bool) -> None` | função | — |
| `bench_correlation(n: int) -> None` | função | — |
| `bench_eviction(n_groups: int) -> None` | função | — |
| `main() -> int` | função | — |

### `scripts/check_gates.py`

Gates locais de DevOps/CI/release do ORI SIEM (sem rede).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `check(cond: bool, ok: str, fail: str) -> None` | função | — |
| `load_yaml(path: Path)` | função | — |
| `core_version() -> str` | função | — |
| `main() -> int` | função | — |

### `scripts/generate_docs_index.py`

Gera índice da documentação e referência pública do código ORI SIEM.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `build_index() -> str` | função | Monta ``docs/indice.md`` a partir dos Markdown existentes. |
| `build_reference() -> str` | função | Monta ``docs/referencia-codigo.md`` a partir das docstrings. |
| `main() -> int` | função | Gera ou confere os arquivos de índice/referência. |

### `scripts/generate_n8n_workflows.py`

Gera os 26 workflows n8n importáveis do ORI SIEM (originais, sem credenciais).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `node(slug, name, typ, x, params = None, tv = 1, y = 300, **extra)` | função | — |
| `webhook(slug, name, path, x = 0)` | função | — |
| `schedule(slug, name, cron, x = 0)` | função | — |
| `http(slug, name, method, url, x, body = None, auth = True, idem = None, tenant = None, y = 300, tries = 3)` | função | — |
| `code(slug, name, js, x, y = 300)` | função | — |
| `ifnode(slug, name, cond, x, y = 300)` | função | — |
| `respond(slug, name, x, body_expr, status = 200, y = 300)` | função | — |
| `stop_error(slug, name, message, x, y = 520)` | função | — |
| `sticky(slug, text)` | função | — |
| `wf(slug, name, nodes, edges, note, timeout = 300)` | função | — |
| `validate_js(slug, require_idempotency = False, allow_array = False, require_action = False)` | função | — |
| `webhook_head(slug, path, **validate_kw)` | função | Webhook -> segredo (401) -> envelope (400). Devolve nós/arestas e x livre. |
| `simple_webhook(slug, title, endpoint, note, **validate_kw)` | função | — |
| `simple_schedule(slug, title, cron, endpoint, note, method = 'POST', slot = 'yyyy-MM-dd')` | função | — |
| `soar()` | função | — |
| `build()` | função | — |
| `main(argv = None)` | função | — |

### `scripts/generate_sbom.py`

Gera SBOM CycloneDX 1.5 (JSON) do ORI SIEM, só com biblioteca padrão.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `core_version() -> str` | função | — |
| `components() -> list[dict]` | função | — |
| `build_sbom() -> dict` | função | — |
| `main() -> int` | função | — |

### `scripts/make_checksums.py`

Gera SHA256SUMS determinístico (ordenado) para artefatos de release.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `sha256(path: Path) -> str` | função | — |
| `main() -> int` | função | — |

## `tests/`

### `tests/test_api_cli.py`

Testes ORI API/CLI — importar IOC JSON/CSV, enriquecer, score, feeds.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `api_com_fixtures(**kw)` | função | OriApi já populada com as fixtures IOC JSON+CSV no relógio fixo. |
| `TestFixtures` | classe | Fixtures sintéticas: faixas seguras e cópias independentes. |
| `TestFixtures.test_sinteticas_e_copias_independentes(self)` | método | — |
| `TestImportar` | classe | Importação JSON/CSV: dedupe entre feeds, inválidos em quarentena, erros de uso. |
| `TestImportar.test_json_dedupe_entre_feeds(self)` | método | — |
| `TestImportar.test_csv_e_auto_deteccao(self)` | método | — |
| `TestImportar.test_arquivos_json_e_csv_juntos(self)` | método | — |
| `TestImportar.test_invalido_conta_sem_derrubar(self)` | método | — |
| `TestImportar.test_url_ausente_e_vazio_recusados(self)` | método | — |
| `TestEnriquecer` | classe | Enriquecimento de alerta com matches de IOC, expiração e avisos. |
| `TestEnriquecer.test_match_ip_e_dominio_no_contexto(self)` | método | — |
| `TestEnriquecer.test_sem_match_e_sem_ioc_avisam(self)` | método | — |
| `TestEnriquecer.test_carimbo_do_alerta_e_expiracao(self)` | método | — |
| `TestEnriquecer.test_alerta_invalido_e_atalho_funcional(self)` | método | — |
| `TestScore` | classe | Score de risco: componentes, teto 100, monotonicidade e entradas inválidas. |
| `TestScore.test_componentes_e_faixa_do_alerta_sintetico(self)` | método | — |
| `TestScore.test_sem_ioc_so_severidade_e_contexto(self)` | método | — |
| `TestScore.test_teto_100_e_monotonico(self)` | método | — |
| `TestScore.test_reaproveita_ori_matches_e_fracao(self)` | método | — |
| `TestScore.test_severidade_desconhecida_e_alerta_invalido(self)` | método | — |
| `TestFeeds` | classe | Listagem/agregação de feeds e IOCs expirados. |
| `TestFeeds.test_agregacao_por_feed(self)` | método | — |
| `TestFeeds.test_vazio_expirado_e_atalho(self)` | método | — |
| `TestCli` | classe | CLI ponta a ponta (arquivos temporários/stdin), códigos de saída e erros. |
| `TestCli.run_cli(self, argv, stdin_text = '')` | método | Roda a CLI em processo; retorna (código, stdout, stderr). |
| `TestCli.arquivos_tmp(self, tmp)` | método | Cria arquivos IOC JSON/CSV temporários e retorna seus caminhos. |
| `TestCli.test_importar_json_csv_e_detalhar(self)` | método | — |
| `TestCli.test_importar_stdin_estrito_e_erros(self)` | método | — |
| `TestCli.test_enriquecer_e_score(self)` | método | — |
| `TestCli.test_listar_feeds_texto_e_sem_ioc(self)` | método | — |
| `TestCli.test_saida_em_arquivo_e_alerta_invalido(self)` | método | — |
| `TestCli.test_modulo_executavel(self)` | método | — |

### `tests/test_cenarios_soc_e2e.py`

Cenários operacionais SOC ponta a ponta (100% sintéticos).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ts(seconds = 0)` | função | Timestamp ISO sintético em BASE + seconds. |
| `SocE2E` | classe | Base: pipeline por tenant com CTI sintético e saída SOAR isolada. |
| `SocE2E.setUp(self)` | método | — |
| `SocE2E.make_soc(self, tenant, cases = None)` | método | SocPipeline novo (correlação limpa) p/ o tenant dado. |
| `SocE2E.ticket_lines(self, tenant = 'cliente-a')` | método | Linhas gravadas pelo conector ticket.create do tenant. |
| `SocE2E.rule_ids(result)` | método | rule_ids dos alertas de um resultado do pipeline. |
| `TestBruteForce` | classe | 5 falhas -> correlação -> caso -> aprovação -> bloqueio -> MTTR. |
| `TestBruteForce.test_ponta_a_ponta_com_aprovacao_e_sla(self)` | método | — |
| `TestBruteForce.test_recusa_nao_executa_e_audita(self)` | método | — |
| `TestRansomware` | classe | Shadow copy imediato + criptografia em massa por correlação. |
| `TestRansomware.test_shadow_copy_critico_isola_com_aprovacao(self)` | método | — |
| `TestRansomware.test_criptografia_em_massa_so_no_limiar(self)` | método | — |
| `TestPhishingCti` | classe | E-mail -> match CTI -> clique -> correlação crítica -> quarentena. |
| `TestPhishingCti.test_email_clique_cti_e_quarentena(self)` | método | — |
| `TestPhishingCti.test_ioc_expirado_e_allowlist_nao_alertam(self)` | método | — |
| `TestExfiltracao` | classe | Egresso volumoso externo alerta; interno e pequeno não. |
| `TestExfiltracao.test_egresso_externo_bloqueia_com_aprovacao(self)` | método | — |
| `TestExfiltracao.test_controles_negativos(self)` | método | — |
| `TestCloudKey` | classe | CloudTrail CreateAccessKey -> AttachUserPolicy -> desativar chave. |
| `TestCloudKey.test_chave_e_escalada_iam(self)` | método | — |
| `TestOt` | classe | Escrita Modbus em texto livre e estruturada; leitura não alerta. |
| `TestOt.test_texto_livre_extrai_host_e_isola(self)` | método | — |
| `TestOt.test_leitura_ot_nao_alerta(self)` | método | — |
| `TestVulnKev` | classe | KEV+EPSS+CVSS -> ranking -> alerta/caso -> remediação SOAR. |
| `TestVulnKev.test_kev_vira_caso_priorizado_com_sla_curto(self)` | método | — |
| `TestSlaMttr` | classe | Fila mista: estouro de SLA, falso positivo fora do MTTR, reabertura. |
| `TestSlaMttr.test_metricas_e_estouro(self)` | método | — |
| `TestSlaMttr.test_transicao_invalida_e_reabertura(self)` | método | — |
| `TestMultiTenant` | classe | Mesmo ataque em 2 clientes: correlação, casos e métricas isolados. |
| `TestMultiTenant.test_isolamento_ponta_a_ponta(self)` | método | — |
| `TestQuarentena` | classe | Registro inválido não derruba o lote nem abre caso. |
| `TestQuarentena.test_lote_misto(self)` | método | — |

### `tests/test_cti.py`

Testes CTI — IOC STIX-like/CSV/JSON, dedupe, confiança, expiração, match.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `store(**kw)` | função | IndicatorStore nova (kwargs repassados ao construtor). |
| `add(s, type_, value, conf = 90, source = 'feed-a', **extra)` | função | Adiciona um IOC ao store `s` no relógio fixo BASE. |
| `TestNormalizacao` | classe | Normalização/inferência de tipo, defang, URL e confiança. |
| `TestNormalizacao.test_tipos_e_inferencia(self)` | método | — |
| `TestNormalizacao.test_defang(self)` | método | — |
| `TestNormalizacao.test_url_normaliza_e_recusa_credencial(self)` | método | — |
| `TestNormalizacao.test_invalidos_rejeitados(self)` | método | — |
| `TestNormalizacao.test_confianca_fracao_percentual_e_fora_da_faixa(self)` | método | — |
| `TestIngestao` | classe | Ingestão JSON/JSONL/CSV/STIX, quarentena e recusa de URL (sem rede). |
| `TestIngestao.test_json_lista_e_quarentena(self)` | método | — |
| `TestIngestao.test_jsonl_texto_com_linha_quebrada(self)` | método | — |
| `TestIngestao.test_csv_virgula_e_ponto_e_virgula(self)` | método | — |
| `TestIngestao.test_stix_bundle_pattern_in_sco_e_contexto(self)` | método | — |
| `TestIngestao.test_stix_pattern_hostil_nao_executa_nem_quebra(self)` | método | — |
| `TestIngestao.test_exemplos_do_repo(self)` | método | — |
| `TestIngestao.test_load_file_recusa_url_sem_rede(self)` | método | — |
| `TestIngestao.test_strict_levanta(self)` | método | — |
| `TestDedupeConfiancaExpiracao` | classe | Dedupe por fonte, expiração/TTL, decaimento, allowlist e export round-trip. |
| `TestDedupeConfiancaExpiracao.test_dedupe_mesma_fonte_idempotente_fontes_somam(self)` | método | — |
| `TestDedupeConfiancaExpiracao.test_dedupe_normaliza_antes(self)` | método | — |
| `TestDedupeConfiancaExpiracao.test_expiracao_valid_until_e_ttl_padrao(self)` | método | — |
| `TestDedupeConfiancaExpiracao.test_ainda_nao_valido_revogado_e_limiar(self)` | método | — |
| `TestDedupeConfiancaExpiracao.test_decaimento_confianca(self)` | método | — |
| `TestDedupeConfiancaExpiracao.test_allowlist_vence_ioc_e_pai_protege_subdominio(self)` | método | — |
| `TestDedupeConfiancaExpiracao.test_export_roundtrip(self)` | método | — |
| `TestMatchEventos` | classe | Match de IOCs em eventos/alerta, enrich, Engine opt-in e CLI de IOCs. |
| `TestMatchEventos.setUp(self)` | método | Prepara store sintética com IOCs de match. |
| `TestMatchEventos.test_match_ip_dominio_subdominio_curinga_cidr(self)` | método | — |
| `TestMatchEventos.test_match_url_hash_email_sem_duplicar(self)` | método | — |
| `TestMatchEventos.test_match_texto_livre_command_line(self)` | método | — |
| `TestMatchEventos.test_evento_limpo_e_expirado_nao_casa(self)` | método | — |
| `TestMatchEventos.test_enrich_e_alerta(self)` | método | — |
| `TestMatchEventos.test_engine_opt_in_sem_quebrar_padrao(self)` | método | — |
| `TestMatchEventos.test_cli_iocs_ponta_a_ponta(self)` | método | — |

### `tests/test_cti_connectors.py`

Testes dos conectores CTI (ori_cti_connectors) — mock, sem chave/rede.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `by_key(result)` | função | Indexa os IOCs de um resultado de fetch pela chave de dedupe. |
| `TestNormalizacao` | classe | Normalização de IOCs dos provedores (tipos, defang, URL, confiança/datas). |
| `TestNormalizacao.test_tipos_inferencia_e_defang(self)` | método | — |
| `TestNormalizacao.test_url_remove_fragmento_e_porta_padrao_recusa_credencial(self)` | método | — |
| `TestNormalizacao.test_generico_declarado_restringe_inferencia(self)` | método | — |
| `TestNormalizacao.test_confianca_e_datas_dos_provedores(self)` | método | — |
| `TestDedupeConfiancaTTL` | classe | Dedupe entre fontes, TTL por tipo/conector, expiração e decaimento. |
| `TestDedupeConfiancaTTL.test_mesma_fonte_idempotente_fontes_distintas_fundem(self)` | método | — |
| `TestDedupeConfiancaTTL.test_dedupe_normaliza_antes_e_saida_ordenada(self)` | método | — |
| `TestDedupeConfiancaTTL.test_ttl_padrao_por_tipo_e_ttl_curto_do_conector(self)` | método | — |
| `TestDedupeConfiancaTTL.test_expiracao_revogacao_e_decaimento(self)` | método | — |
| `TestDedupeConfiancaTTL.test_merge_expiracao_explicita_x_ttl_implicito(self)` | método | — |
| `TestConectoresMock` | classe | Parsers mock dos oito provedores e quarentena de itens ruins. |
| `TestConectoresMock.test_registro_tem_os_oito_provedores(self)` | método | — |
| `TestConectoresMock.test_misp(self)` | método | — |
| `TestConectoresMock.test_misp_evento_e_tipo_composto(self)` | método | — |
| `TestConectoresMock.test_opencti_graphql_e_revogado(self)` | método | — |
| `TestConectoresMock.test_opencti_bundle_stix_e_pattern_hostil(self)` | método | — |
| `TestConectoresMock.test_otx(self)` | método | — |
| `TestConectoresMock.test_abuseipdb_score_allowlist_e_ttl_curto(self)` | método | — |
| `TestConectoresMock.test_urlhaus_online_offline_e_no_results(self)` | método | — |
| `TestConectoresMock.test_malwarebazaar_um_ioc_por_hash(self)` | método | — |
| `TestConectoresMock.test_threatfox_ip_port_e_confianca(self)` | método | — |
| `TestConectoresMock.test_payload_irreconhecivel_levanta_item_ruim_quarentena(self)` | método | — |
| `TestTransporteSemChave` | classe | Sem chave/rede: mock por padrão, transporte real falha fechado, config segura. |
| `TestTransporteSemChave.test_fetch_sem_transporte_usa_mock_e_registra_pedido(self)` | método | — |
| `TestTransporteSemChave.test_transporte_real_nao_configurado_falha_fechado(self)` | método | — |
| `TestTransporteSemChave.test_config_recusa_valor_de_chave_e_http(self)` | método | — |
| `TestTransporteSemChave.test_mock_payload_e_copia_e_provedor_desconhecido(self)` | método | — |
| `TestAgregacaoEIntegracao` | classe | fetch_all_mock, ingestão no IndicatorStore e serialização. |
| `TestAgregacaoEIntegracao.test_fetch_all_mock_dedupe_entre_provedores(self)` | método | — |
| `TestAgregacaoEIntegracao.test_ingest_into_store_preserva_confianca_por_fonte(self)` | método | — |
| `TestAgregacaoEIntegracao.test_to_record_e_to_dict_serializaveis(self)` | método | — |

### `tests/test_dashboard_render.py`

Render tests do dashboard ORI SIEM (frontend/dashboard/dashboard.test.js).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `TestDashboardRender` | classe | — |
| `TestDashboardRender.test_render_tests_node(self)` | método | — |

### `tests/test_devops_release.py`

DevOps/CI/release: gates, versão única, Docker/compose, SBOM.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `load_yaml(rel: str)` | função | — |
| `TestVersaoEDependencias` | classe | — |
| `TestVersaoEDependencias.test_versao_unica_semver(self) -> None` | método | — |
| `TestVersaoEDependencias.test_dependencias_declaradas_em_sincronia(self) -> None` | método | — |
| `TestGatesESbom` | classe | — |
| `TestGatesESbom.test_check_gates_passa(self) -> None` | método | — |
| `TestGatesESbom.test_check_gates_rejeita_tag_divergente(self) -> None` | método | — |
| `TestGatesESbom.test_sbom_cyclonedx_deterministico(self) -> None` | método | — |
| `TestGatesESbom.test_checksums_verificaveis(self) -> None` | método | — |
| `TestDockerECompose` | classe | — |
| `TestDockerECompose.test_dockerfile_nao_root_e_fixado(self) -> None` | método | — |
| `TestDockerECompose.test_composes_endurecidos(self) -> None` | método | — |
| `TestPipelines` | classe | — |
| `TestPipelines.test_workflows_github(self) -> None` | método | — |
| `TestPipelines.test_gitlab_espelha_gates(self) -> None` | método | — |
| `TestPipelines.test_dependabot_cobre_pip_docker_actions(self) -> None` | método | — |
| `TestPipelines.test_scripts_locais_executaveis(self) -> None` | método | — |

### `tests/test_frontend_a11y_static.py`

Acessibilidade/responsivo/pt-BR do dashboard (WCAG 2.2 AA viável, estático).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `contrast(a: str, b: str) -> float` | função | — |
| `token(name: str) -> str` | função | — |
| `TestContraste` | classe | — |
| `TestContraste.test_texto_pequeno_aa(self)` | método | — |
| `TestContraste.test_branco_sobre_acao_primaria(self)` | método | — |
| `TestContraste.test_bordas_de_controle_e_foco_nao_texto(self)` | método | — |
| `TestEstrutura` | classe | — |
| `TestEstrutura.test_pt_br_e_skip_link(self)` | método | — |
| `TestEstrutura.test_combobox_apg(self)` | método | — |
| `TestEstrutura.test_live_regions_sem_spam(self)` | método | — |
| `TestEstrutura.test_tabelas_semanticas(self)` | método | — |
| `TestEstrutura.test_nomes_acessiveis(self)` | método | — |
| `TestEstrutura.test_dialogos_e_sidebar(self)` | método | — |
| `TestEstrutura.test_formulario_aprovacao(self)` | método | — |
| `TestEstrutura.test_foco_movimento_e_alvos(self)` | método | — |

### `tests/test_infra_cloud.py`

Invariantes sintéticas da IaC cloud (Oracle/Hetzner) do lab ORI SIEM.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `read(rel: str) -> str` | função | — |
| `load_yaml(rel: str)` | função | — |
| `CloudInitTest` | classe | — |
| `CloudInitTest.setUp(self) -> None` | método | — |
| `CloudInitTest.test_template_placeholders_present_and_no_hardcoded_example(self) -> None` | método | — |
| `CloudInitTest.test_rendered_template_is_valid_cloud_config(self) -> None` | método | — |
| `CloudInitTest.test_sshd_hardening(self) -> None` | método | — |
| `TerraformTest` | classe | — |
| `TerraformTest.setUp(self) -> None` | método | — |
| `TerraformTest.test_cloud_init_rendered_via_templatefile_both_providers(self) -> None` | método | — |
| `TerraformTest.test_no_open_ssh_ingress(self) -> None` | método | — |
| `TerraformTest.test_ssh_cidr_validation_rejects_open_and_wide(self) -> None` | método | — |
| `TerraformTest.test_oracle_finops_caps(self) -> None` | método | — |
| `TerraformTest.test_oracle_network_and_imds_hardening(self) -> None` | método | — |
| `TerraformTest.test_hetzner_finops_allowlist_and_no_paid_backups(self) -> None` | método | — |
| `TerraformTest.test_provider_major_pinned(self) -> None` | método | — |
| `TerraformTest.test_no_secrets_or_real_ids_committed(self) -> None` | método | — |
| `AnsibleTest` | classe | — |
| `AnsibleTest.setUp(self) -> None` | método | — |
| `AnsibleTest.test_pre_tasks_assert_against_lockout_and_false_green(self) -> None` | método | — |
| `AnsibleTest.test_collection_declared(self) -> None` | método | — |
| `AnsibleTest.test_sshd_config_validated_before_write(self) -> None` | método | — |
| `AnsibleTest.test_ufw_rule_before_enable(self) -> None` | método | — |
| `AnsibleTest.test_fail2ban_actually_enabled(self) -> None` | método | — |
| `ObservabilityTest` | classe | — |
| `ObservabilityTest.setUp(self) -> None` | método | — |
| `ObservabilityTest.test_all_ports_loopback_only(self) -> None` | método | — |
| `ObservabilityTest.test_no_broken_dashboard_scrape(self) -> None` | método | — |
| `ObservabilityTest.test_alert_rules_present(self) -> None` | método | — |
| `ObservabilityTest.test_grafana_hardening_and_datasource(self) -> None` | método | — |
| `ObservabilityTest.test_prometheus_disk_cap(self) -> None` | método | — |
| `ScriptsTest` | classe | — |
| `ScriptsTest.test_scripts_syntax_and_executable(self) -> None` | método | — |
| `ScriptsTest.test_smoke_fails_on_public_listeners(self) -> None` | método | — |
| `ScriptsTest.test_backup_dry_run_and_verify_synthetic(self) -> None` | método | — |
| `GitignoreTest` | classe | — |
| `GitignoreTest.test_iac_secrets_ignored_lockfile_not(self) -> None` | método | — |

### `tests/test_ingest_universal.py`

Ingestão universal/normalização automática — fixtures sintéticas.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `TestFormatos` | classe | parse_any por formato (JSON, syslog, CEF/LEEF, KV, XML, cloud, domínios). |
| `TestFormatos.assertEvent(self, raw, fmt = None, **fields)` | método | Parseia `raw`, exige ok/formato/campos e presença de OCSF + qualidade. |
| `TestFormatos.test_json_aliases_e_timezone(self)` | método | — |
| `TestFormatos.test_syslog_3164_e_5424(self)` | método | — |
| `TestFormatos.test_cef_e_leef(self)` | método | — |
| `TestFormatos.test_kv_apache_texto(self)` | método | — |
| `TestFormatos.test_windows_xml_e_json(self)` | método | — |
| `TestFormatos.test_cloud_aws_azure_gcp(self)` | método | — |
| `TestFormatos.test_dominios_email_dns_edr_ot_firewall_proxy(self)` | método | — |
| `TestFluxos` | classe | parse_many: arquivo misto, CSV/TSV, wrappers JSON, XXE e quarentena sem crash. |
| `TestFluxos.test_arquivo_misto_e_quarentena(self)` | método | — |
| `TestFluxos.test_csv_tsv_com_cabecalho(self)` | método | — |
| `TestFluxos.test_wrappers_json_e_jsonl(self)` | método | — |
| `TestFluxos.test_xml_generico_e_xxe_quarentena(self)` | método | — |
| `TestFluxos.test_quarentena_sem_crash(self)` | método | — |
| `TestFluxos.test_ip_invalido_preservado(self)` | método | — |
| `TestSchemaETimestamps` | classe | SchemaRegistry/evolução, timestamps variados, detect_format e conector universal. |
| `TestSchemaETimestamps.test_schema_evolution(self)` | método | — |
| `TestSchemaETimestamps.test_timestamps_varios_formatos(self)` | método | — |
| `TestSchemaETimestamps.test_detect_e_connector(self)` | método | — |
| `TestMatrizFormatosExtra` | classe | Matriz passo a passo: cada formato suportado com fixture sintética. |
| `TestMatrizFormatosExtra.test_matriz_todos_formatos(self)` | método | — |
| `TestMatrizFormatosExtra.test_csv_tsv_jsonl_em_lote(self)` | método | — |
| `TestMatrizFormatosExtra.test_fixtures_extras(self)` | método | — |
| `TestMatrizFormatosExtra.test_syslog_nao_e_edr_e_prosa_nao_e_csv(self)` | método | — |
| `TestTimestampsExtra` | classe | Timestamps/timezones: compacto, IANA, RFC2822, epoch, DST, inválido. |
| `TestTimestampsExtra.test_formatos_e_fusos(self)` | método | — |
| `TestTimestampsExtra.test_data_hora_separadas_e_invalido_marcado(self)` | método | — |
| `TestNormalizacaoExtra` | classe | ECS/OCSF, severidade por escala, MITRE, validação de faixas. |
| `TestNormalizacaoExtra.test_severidade_por_escala(self)` | método | — |
| `TestNormalizacaoExtra.test_faixas_e_mitre_invalido(self)` | método | — |
| `TestNormalizacaoExtra.test_ecs_categoria_lista_e_acao_camel(self)` | método | — |
| `TestNormalizacaoExtra.test_zeek_okta_bind(self)` | método | — |
| `TestDedupQualidadeSchemaQuarentena` | classe | Deduplicação, qualidade, schema registry e quarentena. |
| `TestDedupQualidadeSchemaQuarentena.test_dedup_exata_e_fingerprint_estavel(self)` | método | — |
| `TestDedupQualidadeSchemaQuarentena.test_qualidade_ordena_rico_pobre_invalido(self)` | método | — |
| `TestDedupQualidadeSchemaQuarentena.test_schema_conflito_tipo_versiona(self)` | método | — |
| `TestDedupQualidadeSchemaQuarentena.test_quarentena_bom_vazio_wrapper_csv(self)` | método | — |

### `tests/test_installer.py`

Testes seguros do instalador Ubuntu Server.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `run_installer(*args, timeout: int = 60, env: dict[str, str] \| None = None) -> subprocess.CompletedProcess[str]` | função | Executa o instalador capturando saída (dry-run/help/staging). |
| `InstallerTest` | classe | Valida o contrato operacional sem tocar em systemd, APT ou diretórios do host. |
| `InstallerTest.test_bash_syntax_and_executable(self) -> None` | método | O script deve ser executável e passar em `bash -n`. |
| `InstallerTest.test_help_documents_all_operations(self) -> None` | método | A ajuda deve expor instalação, backup, upgrade, uninstall e healthcheck. |
| `InstallerTest.test_native_lab_dry_run_is_local_and_idempotent_plan(self) -> None` | método | Lab nativo deve planejar usuário, systemd, venv e bind local. |
| `InstallerTest.test_docker_production_dry_run_with_restricted_ufw(self) -> None` | método | Docker/UFW devem aparecer no plano sem abrir a porta para qualquer origem. |
| `InstallerTest.test_podman_dry_run(self) -> None` | método | Podman deve instalar runtime e Compose compatível no plano. |
| `InstallerTest.test_backup_uninstall_healthcheck_dry_runs(self) -> None` | método | Operações de manutenção devem ser simuláveis sem root nem efeitos. |
| `InstallerTest.test_production_public_bind_requires_tls_acknowledgement(self) -> None` | método | Produção fora de localhost sem proxy/TLS deve falhar fechado. |
| `InstallerTest.test_ufw_requires_source_cidr(self) -> None` | método | UFW sem origem restrita deve ser recusado. |
| `InstallerValidationTest` | classe | Entradas inválidas devem falhar fechado antes de qualquer ação. |
| `InstallerValidationTest.test_help_documents_restore_checksum_encryption_and_staging(self) -> None` | método | — |
| `InstallerValidationTest.test_identity_created_before_venv_in_plan(self) -> None` | método | Regressão: chown do venv exige grupo de serviço já existente. |
| `InstallerValidationTest.test_invalid_cidr_port_and_bind_rejected(self) -> None` | método | — |
| `InstallerValidationTest.test_equals_form_and_leading_zero_port_normalized(self) -> None` | método | — |
| `InstallerValidationTest.test_uninstall_not_blocked_by_tls_acknowledgement(self) -> None` | método | Regressão: desinstalar instalação pública não exige --acknowledge-no-tls. |
| `InstallerValidationTest.test_restore_and_verify_dry_runs(self) -> None` | método | — |
| `InstallerStagingTest` | classe | Ciclo de vida real em --root-prefix temporário, sem tocar no host. |
| `InstallerStagingTest.test_docker_lifecycle_backup_encrypt_restore_upgrade_uninstall(self) -> None` | método | — |
| `InstallerStagingTest.test_malicious_backup_entries_rejected(self) -> None` | método | — |
| `InstallerStagingTest.test_passphrase_file_permissions_and_strength(self) -> None` | método | — |
| `InstallerNativeStagingTest` | classe | Instalação nativa real em staging (venv), sem systemd/APT do host. |
| `InstallerNativeStagingTest.test_native_lab_staging_and_healthcheck(self) -> None` | método | — |

### `tests/test_motor_agente2.py`

Testes do Agente Programação 2/3: regras, correlação, SOAR, conectores.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ev(minutes = 0, **fields)` | função | Event sintético em T0 + `minutes`, com os campos dados. |
| `falha(minutes = 0, user = 'alice', ip = '203.0.113.10')` | função | Evento de falha de logon (base p/ brute force/spraying). |
| `TestRegras` | classe | Modificadores, condições (1/all of, not) e regra YAML com filtro. |
| `TestRegras.test_modificadores(self)` | método | — |
| `TestRegras.test_condicao(self)` | método | — |
| `TestRegras.test_regra_yaml_e_filtro(self)` | método | — |
| `TestCorrelacaoESoar` | classe | Correlação (janela, distintos, temporal) e pausa p/ aprovação do SOAR. |
| `TestCorrelacaoESoar.setUp(self)` | método | Cria engine isolada em diretório temporário. |
| `TestCorrelacaoESoar.tearDown(self)` | método | Remove o diretório temporário do teste. |
| `TestCorrelacaoESoar.test_bruteforce_dispara_e_pausa_aprovacao(self)` | método | — |
| `TestCorrelacaoESoar.test_janela_expira_sem_disparar(self)` | método | — |
| `TestCorrelacaoESoar.test_password_spraying_valores_distintos(self)` | método | — |
| `TestCorrelacaoESoar.test_temporal_falha_depois_sucesso(self)` | método | — |
| `TestCorrelacaoESoar.test_aprovacao_libera_bloqueio_dry_run(self)` | método | — |
| `TestConectoresEPlaybook` | classe | Conectores syslog/JSONL/blocklist/webhook e template/when sem eval. |
| `TestConectoresEPlaybook.test_syslog_ssh(self)` | método | — |
| `TestConectoresEPlaybook.test_jsonl_exemplo_completo(self)` | método | — |
| `TestConectoresEPlaybook.test_blocklist_recusa_ip_privado(self)` | método | — |
| `TestConectoresEPlaybook.test_webhook_exige_https_fora_do_dry_run(self)` | método | — |
| `TestConectoresEPlaybook.test_template_e_when_sem_eval(self)` | método | — |
| `TestConectoresEPlaybook.test_acao_desconhecida_falha_com_trilha(self)` | método | — |

### `tests/test_mvp.py`

Smoke tests do backend MVP (normalize + correlação/playbook simulado).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `T` | classe | Normalização de login falho e alerta/playbook após 3 falhas do mesmo usuário/IP. |
| `T.test_normalize(self)` | método | — |
| `T.test_correlation_alert_playbook(self)` | método | — |

### `tests/test_n8n_workflows.py`

Valida workflows n8n: grafo, segurança, idempotência/retry/erro e o JS.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `load(name)` | função | — |
| `nodes_by_name(data)` | função | — |
| `edges(data)` | função | — |
| `reachable(data, start, banned = ())` | função | — |
| `run_js(code, payload, validated = None)` | função | Executa jsCode de Code node com $input/$ sintéticos; devolve o retorno. |
| `run_expr(expr, json_obj, env = None)` | função | Avalia expressão n8n ={{ ... }} com $json/$env sintéticos. |
| `TestCatalogoEGrafo` | classe | — |
| `TestCatalogoEGrafo.files(self)` | método | — |
| `TestCatalogoEGrafo.test_catalogo_exato_26(self)` | método | — |
| `TestCatalogoEGrafo.test_json_grafo_e_metadados(self)` | método | — |
| `TestCatalogoEGrafo.test_crons_validos(self)` | método | — |
| `TestSegurancaEHttp` | classe | — |
| `TestSegurancaEHttp.files(self)` | método | — |
| `TestSegurancaEHttp.test_sem_credenciais_embutidas(self)` | método | — |
| `TestSegurancaEHttp.test_todo_webhook_exige_segredo_antes_de_validar(self)` | método | — |
| `TestSegurancaEHttp.test_http_retry_idempotencia_erro_e_token_so_na_api(self)` | método | — |
| `TestSegurancaEHttp.test_agendamento_idempotente_por_slot_e_alerta_sem_token(self)` | método | — |
| `TestSoarAprovacao` | classe | — |
| `TestSoarAprovacao.setUp(self)` | método | — |
| `TestSoarAprovacao.test_executar_so_apos_wait_verificacao_e_aprovacao(self)` | método | — |
| `TestSoarAprovacao.test_dry_run_wait_com_limite_e_execucao_por_request_id(self)` | método | — |
| `TestSoarAprovacao.test_expressao_aprovacao(self)` | método | — |
| `TestValidacaoJs` | classe | — |
| `TestValidacaoJs.validate_code(self, name)` | método | — |
| `TestValidacaoJs.test_segredo_webhook_expressao(self)` | método | — |
| `TestValidacaoJs.test_envelope_valido_e_limpeza(self)` | método | — |
| `TestValidacaoJs.test_envelope_rejeicoes(self)` | método | — |
| `TestValidacaoJs.test_idempotencia_fontes_e_hash_deterministico(self)` | método | — |
| `TestValidacaoJs.test_idempotencia_obrigatoria_e_array_so_na_ingestao(self)` | método | — |
| `TestValidacaoJs.test_soar_exige_action_e_preparar_aprovacao(self)` | método | — |
| `TestGeradorComposeDocs` | classe | — |
| `TestGeradorComposeDocs.test_gerador_deterministico_e_check(self)` | método | — |
| `TestGeradorComposeDocs.test_compose_e_env_example(self)` | método | — |
| `TestGeradorComposeDocs.test_docs_cobrem_contrato(self)` | método | — |

### `tests/test_performance_regression.py`

Regressão de performance: ingestão, correlação e CTI (CIDR).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ev(seconds: float, **fields) -> Event` | função | — |
| `corr_rule(**corr) -> Rule` | função | — |
| `cti_store(n_cidr: int) -> IndicatorStore` | função | — |
| `TestCtiCidrIndex` | classe | Índice de prefixos: correção (precedência/allowlist/remove/purge). |
| `TestCtiCidrIndex.test_precedencia_primeiro_inserido_utilizavel(self)` | método | — |
| `TestCtiCidrIndex.test_remove_e_purge_saem_do_indice(self)` | método | — |
| `TestCtiCidrIndex.test_allowlist_cidr_e_ipv6(self)` | método | — |
| `TestCtiCidrIndex.test_match_miss_com_muitos_cidrs_nao_varre(self)` | método | — |
| `TestCorrelationIncremental` | classe | Estado incremental: limiares, atrasados, dedupe, cooldown, eviction. |
| `TestCorrelationIncremental.test_value_count_expira_distintos_da_janela(self)` | método | — |
| `TestCorrelationIncremental.test_temporal_ordered_com_repeticao_e_atrasado(self)` | método | — |
| `TestCorrelationIncremental.test_dedupe_cooldown_e_evento_muito_atrasado(self)` | método | — |
| `TestCorrelationIncremental.test_eviction_de_grupos_e_cooldowns(self)` | método | — |
| `TestCorrelationIncremental.test_feed_mesmo_grupo_nao_e_quadratico(self)` | método | — |
| `TestIngestPerformance` | classe | Ingestão mista: correção dos caminhos rápidos + teto generoso. |
| `TestIngestPerformance.test_timestamps_syslog_apache_e_unicode(self)` | método | — |
| `TestIngestPerformance.test_parse_misto_teto_generoso(self)` | método | — |

### `tests/test_qa_api_integration_quality.py`

QA2 — integração/erro/CLI faltantes: ori_api_cli x CTI x vuln.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `run_cli(argv, stdin_text = '')` | função | Roda a CLI em processo; retorna (código, stdout, stderr). |
| `TestIntegracaoCtiApi` | classe | Ponte CTI -> API: ingest_into_store e roundtrip JSON multi-fonte. |
| `TestIntegracaoCtiApi.test_fetch_all_mock_ingere_e_enriquece(self)` | método | — |
| `TestIntegracaoCtiApi.test_parse_payload_um_provedor_e_rejeitados_nao_derrubam(self)` | método | — |
| `TestIntegracaoCtiApi.test_to_record_roundtrip_preserva_fontes(self)` | método | — |
| `TestIntegracaoCtiApi.test_exportar_e_reimportar_preserva_fontes(self)` | método | — |
| `TestIntegracaoVulnApi` | classe | Ponte vuln -> score da API (cvss_severity/cvss_score/KEV/EPSS). |
| `TestIntegracaoVulnApi.test_registro_vuln_convertido_manualmente_pontua(self)` | método | — |
| `TestIntegracaoVulnApi.test_registro_vuln_cru_nao_e_informational(self)` | método | — |
| `TestIntegracaoVulnApi.test_cli_sem_subcomando_vuln(self)` | método | — |
| `TestErrosApi` | classe | Erros de API/uso viram ApiError (momento, tipos, importação). |
| `TestErrosApi.test_parse_momento_variantes(self)` | método | — |
| `TestErrosApi.test_parse_momento_epoch_absurdo_e_apierror(self)` | método | — |
| `TestErrosApi.test_importar_texto_tipo_errado_e_apierror(self)` | método | — |
| `TestErrosApi.test_importar_erros_de_uso(self)` | método | — |
| `TestErrosApi.test_reimportar_mesmo_lote_e_idempotente(self)` | método | — |
| `TestScoreLimitesEEntradasHostis` | classe | Fronteiras de faixa do score e matches/fontes hostis sem quebrar. |
| `TestScoreLimitesEEntradasHostis.test_fronteiras_exatas_de_faixa(self)` | método | — |
| `TestScoreLimitesEEntradasHostis.test_matches_hostis_sem_quebrar(self)` | método | — |
| `TestScoreLimitesEEntradasHostis.test_sources_como_string_nao_vira_feeds_por_caractere(self)` | método | — |
| `TestScoreLimitesEEntradasHostis.test_confianca_nan_nao_vira_maxima(self)` | método | — |
| `TestEnriquecerLimites` | classe | Limites do enriquecimento: confiança mínima, revogados, precedência. |
| `TestEnriquecerLimites.test_min_confianca_fronteira_inclusiva(self)` | método | — |
| `TestEnriquecerLimites.test_revogado_nao_casa_mas_aparece_nos_feeds(self)` | método | — |
| `TestEnriquecerLimites.test_precedencia_contexto_e_conteineres(self)` | método | — |
| `TestEnriquecerLimites.test_reenriquecer_sem_ioc_descarta_matches_antigos(self)` | método | — |
| `TestEnriquecerLimites.test_carimbo_quebrado_cai_para_relogio_sem_quebrar(self)` | método | — |
| `TestCliErrosEIntegracao` | classe | CLI: erros com código 2, aliases/versão, BOM, saída em arquivo. |
| `TestCliErrosEIntegracao.test_agora_e_min_confianca_invalidos_codigo_2(self)` | método | — |
| `TestCliErrosEIntegracao.test_stdin_duplo_alerta_e_ioc_codigo_2(self)` | método | — |
| `TestCliErrosEIntegracao.test_aliases_e_versao(self)` | método | — |
| `TestCliErrosEIntegracao.test_fonte_padrao_jsonl_e_diretorio(self)` | método | — |
| `TestCliErrosEIntegracao.test_extensao_jsonl_rotula_formato_jsonl(self)` | método | — |
| `TestCliErrosEIntegracao.test_arquivo_json_com_bom_utf8_importa(self)` | método | — |
| `TestCliErrosEIntegracao.test_saida_para_diretorio_codigo_2_sem_meio_arquivo(self)` | método | — |
| `TestCliErrosEIntegracao.test_enriquecer_e_score_avisam_ioc_rejeitado(self)` | método | — |
| `TestCliErrosEIntegracao.test_importar_stdin_mais_arquivo_num_resumo(self)` | método | — |
| `TestCiDependenciasDeclaradas` | classe | Regressão do CI GitHub: Python limpo sem PyYAML quebrava a suíte. |
| `TestCiDependenciasDeclaradas.test_pyyaml_declarado_e_instalado_no_ci(self)` | método | — |

### `tests/test_qa_core_quality.py`

QA 1 — testes unitários faltantes do core (src/siem_soar) e backend/mvp.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `ev_at(minutes = 0, **fields)` | função | Event sintético no relógio fixo + `minutes`. |
| `TestModelsQA` | classe | Models: timestamp, severidade, flatten, Event/Alert e fingerprint. |
| `TestModelsQA.test_parse_timestamp_epoch_segundos_e_ms_equivalentes(self)` | método | — |
| `TestModelsQA.test_parse_timestamp_iso_naive_assume_utc_e_invalido_usa_agora(self)` | método | — |
| `TestModelsQA.test_parse_timestamp_bool_nao_e_epoch(self)` | método | — |
| `TestModelsQA.test_severity_rank_ordem_e_desconhecida(self)` | método | — |
| `TestModelsQA.test_flatten_aninhado_lista_e_escalar(self)` | método | — |
| `TestModelsQA.test_event_aliases_default_e_fingerprint(self)` | método | — |
| `TestModelsQA.test_event_from_dict_precedencia_timestamp(self)` | método | — |
| `TestModelsQA.test_event_from_dict_nao_vaza_timestamp_secundario(self)` | método | — |
| `TestModelsQA.test_alert_to_dict_serializavel(self)` | método | — |
| `TestRulesQA` | classe | Rules: match_value, condições, erros e load_rules. |
| `TestRulesQA.test_match_value_exists_in_e_numericos(self)` | método | — |
| `TestRulesQA.test_match_value_cidr_invalido_e_modificador_desconhecido(self)` | método | — |
| `TestRulesQA.test_match_value_bool_nao_casa_com_int(self)` | método | — |
| `TestRulesQA.test_match_value_regex_invalida_vira_rule_error(self)` | método | — |
| `TestRulesQA.test_match_selection_or_de_mapas_e_erros(self)` | método | — |
| `TestRulesQA.test_eval_condition_precedencia_e_quantificadores(self)` | método | — |
| `TestRulesQA.test_eval_condition_erros(self)` | método | — |
| `TestRulesQA.test_rule_from_dict_erros_e_correlacao_sem_condition(self)` | método | — |
| `TestRulesQA.test_rule_logsource_divergente_nao_casa(self)` | método | — |
| `TestRulesQA.test_load_rules_duplicado_yaml_invalido_e_legado(self)` | método | — |
| `corr_rule(**corr)` | função | Rule mínima com o bloco de correlação dado. |
| `TestCorrelationQA` | classe | Correlator: janela/fronteira, cooldown, distintos e ordem temporal. |
| `TestCorrelationQA.test_parse_timespan_unidades_e_invalido(self)` | método | — |
| `TestCorrelationQA.test_correlator_validacao(self)` | método | — |
| `TestCorrelationQA.test_event_count_gt_e_fronteira_da_janela(self)` | método | — |
| `TestCorrelationQA.test_cooldown_evita_tempestade_de_alertas(self)` | método | — |
| `TestCorrelationQA.test_value_count_ignora_none_e_conta_distintos(self)` | método | — |
| `TestCorrelationQA.test_temporal_ordered_fora_de_ordem_nao_dispara(self)` | método | — |
| `TestCorrelationQA.test_evento_fora_de_ordem_nao_quebra_janela(self)` | método | — |
| `make_alert(severity = 'high')` | função | Alert sintético p/ testes de playbook. |
| `TestPlaybooksQA` | classe | Playbooks: render/when, gatilhos, retries, aprovação e erros. |
| `TestPlaybooksQA.test_render_preserva_tipo_e_ausente_vira_vazio(self)` | método | — |
| `TestPlaybooksQA.test_eval_when_operadores_e_invalido(self)` | método | — |
| `TestPlaybooksQA.test_triggered_by_vazio_tags_e_severidade(self)` | método | — |
| `TestPlaybooksQA.test_playbook_from_dict_erros_e_load_ignora_legado(self)` | método | — |
| `TestPlaybooksQA.test_executor_retries_partial_e_skipped(self)` | método | — |
| `TestPlaybooksQA.test_executor_aprovacao_pausa_e_nao_executa_resto(self)` | método | — |
| `TestConnectorsQA` | classe | Conectores: JSONL/syslog, webhook, arquivo, blocklist, enrich, registry. |
| `TestConnectorsQA.test_jsonl_invalido_vira_mensagem_e_nao_dict_e_ignorado(self)` | método | — |
| `TestConnectorsQA.test_conectores_preservam_timestamp_do_evento(self)` | método | — |
| `TestConnectorsQA.test_syslog_aceito_e_pares_kv(self)` | método | — |
| `TestConnectorsQA.test_normalize_idempotente(self)` | método | — |
| `TestConnectorsQA.test_webhook_dry_run_e_http_recusado_sem_rede(self)` | método | — |
| `TestConnectorsQA.test_file_connector_grava_jsonl_em_tmp(self)` | método | — |
| `TestConnectorsQA.test_blocklist_recusas_e_gravacao_deduplicada(self)` | método | — |
| `TestConnectorsQA.test_blocklist_minutes_invalido_vira_connector_error(self)` | método | — |
| `TestConnectorsQA.test_enrich_escopos_e_ip_invalido(self)` | método | — |
| `TestConnectorsQA.test_default_registry_dry_run_e_isolate(self)` | método | — |
| `TestEngineQA` | classe | Engine: detecção x alerta, playbook em tmp e from_paths. |
| `TestEngineQA.test_deteccao_low_sem_alerta_alert_true_e_high_com_alerta(self)` | método | — |
| `TestEngineQA.test_engine_playbook_executa_em_tmp_e_from_paths(self)` | método | — |
| `TestIngestQA` | classe | ingest.py era o maior módulo do core sem nenhum teste direto. |
| `TestIngestQA.test_timestamp_any_fusos_epoch_e_invalido(self)` | método | — |
| `TestIngestQA.test_normalize_severity_escalas(self)` | método | — |
| `TestIngestQA.test_detect_format_principais(self)` | método | — |
| `TestIngestQA.test_parse_any_quarentena_sem_crash(self)` | método | — |
| `TestIngestQA.test_parse_cef_e_leef_extensao(self)` | método | — |
| `TestIngestQA.test_parse_apache_syslog5424_e_kv(self)` | método | — |
| `TestIngestQA.test_parse_windows_xml_e_cloudtrail(self)` | método | — |
| `TestIngestQA.test_parse_email_e_campo_desconhecido_preservado(self)` | método | — |
| `TestIngestQA.test_ip_invalido_vai_para_campo_de_quarentena(self)` | método | — |
| `TestIngestQA.test_parse_many_misturado_csv_e_stats(self)` | método | — |
| `TestIngestQA.test_universal_connector_schema_e_quarentena(self)` | método | — |
| `TestCtiGapsQA` | classe | Lacunas CTI: min_confidence inválida, contains/get/remove/revoke/purge. |
| `TestCtiGapsQA.test_min_confidence_invalida(self)` | método | — |
| `TestCtiGapsQA.test_contains_get_remove_revoke_e_purge(self)` | método | — |
| `TestBackendMvpQA` | classe | backend/mvp: normalize e Correlator isolado por usuário. |
| `TestBackendMvpQA.test_normalize_string_json_e_texto_livre(self)` | método | — |
| `TestBackendMvpQA.test_correlator_isola_usuario_e_reseta_apos_alerta(self)` | método | — |
| `TestBackendMvpQA.test_normalize_json_nao_dict_nao_quebra(self)` | método | — |
| `TestRegressaoCoreQA` | classe | Regressões dos fixes QA core e bordas vizinhas (sem rede/dados reais). |
| `TestRegressaoCoreQA.test_parse_timestamp_nao_finito_e_fora_de_faixa(self)` | método | — |
| `TestRegressaoCoreQA.test_from_dict_epoch_zero_e_chaves_secundarias(self)` | método | — |
| `TestRegressaoCoreQA.test_flatten_e_match_value_aninhamento_profundo(self)` | método | — |
| `TestRegressaoCoreQA.test_eval_condition_profunda_sem_recursion_error(self)` | método | — |
| `TestRegressaoCoreQA.test_parse_timespan_invalido(self)` | método | — |
| `TestRegressaoCoreQA.test_correlator_validacao_threshold_e_group_by(self)` | método | — |
| `TestRegressaoCoreQA.test_correlacao_atrasada_completa_janela_e_preserva_futuro(self)` | método | — |
| `TestRegressaoCoreQA.test_normalize_timestamp_explicito_manual_e_da_mensagem(self)` | método | — |
| `TestRegressaoCoreQA.test_blocklist_minutes_bordas(self)` | método | — |
| `TestRegressaoCoreQA.test_ingest_cloud_variacao_de_tipo_nao_quarentena(self)` | método | — |
| `TestRegressaoCoreQA.test_ingest_gcp_azure_completos_e_dedupe(self)` | método | — |
| `TestRegressaoCoreQA.test_backend_normalize_nao_dict_e_tipos(self)` | método | — |
| `TestCliQA` | classe | CLI do core: modo auto, mostrar eventos e dry-run padrão. |
| `TestCliQA.test_cli_auto_mostrar_eventos_e_dry_run_padrao(self)` | método | — |

### `tests/test_qa_cti_feeds_vuln_quality.py`

QA CTI/feeds/vulnerabilidades — mocks offline, sem rede/chave/dado real.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `store_com(*records, min_confidence = 50)` | função | IndicatorStore com registros no relógio fixo. |
| `TestExportImportProveniencia` | classe | Round-trip preserva fontes, confiança por fonte e IDs externos. |
| `TestExportImportProveniencia.test_export_import_core_preserva_tudo(self)` | método | — |
| `TestExportImportProveniencia.test_export_state_import_state_allowlist_e_limiar(self)` | método | — |
| `TestExportImportProveniencia.test_sources_string_e_lista_nao_infla(self)` | método | — |
| `TestExportImportProveniencia.test_to_record_roundtrip_sem_feed_ficticio(self)` | método | — |
| `TestExportImportProveniencia.test_vuln_export_import_preserva_fontes_e_kev(self)` | método | — |
| `TestNaNEEntradasHostis` | classe | NaN/inf/bool nunca viram confiança/score máximo nem derrubam lote. |
| `TestNaNEEntradasHostis.test_confianca_nan_quarentena_em_todos_os_caminhos(self)` | método | — |
| `TestNaNEEntradasHostis.test_provedores_nan_quarentena(self)` | método | — |
| `TestNaNEEntradasHostis.test_vuln_nan_quarentena_e_score_saneado(self)` | método | — |
| `TestAllowlistTTLConfianca` | classe | Allowlist vence por contenção; TTL/decaimento/proveniência coerentes. |
| `TestAllowlistTTLConfianca.test_allowlist_dominio_protege_url_email_subdominio(self)` | método | — |
| `TestAllowlistTTLConfianca.test_allowlist_cidr_protege_ip_e_cidr_menor(self)` | método | — |
| `TestAllowlistTTLConfianca.test_last_seen_velho_sem_first_seen_nao_renasce(self)` | método | — |
| `TestAllowlistTTLConfianca.test_merge_explicito_vencido_nao_mata_ttl_implicito(self)` | método | — |
| `TestAllowlistTTLConfianca.test_ttl_por_tipo_e_decaimento(self)` | método | — |
| `TestTaxiiStixMispOpenCti` | classe | Envelope TAXII 2.1, bundle STIX, MISP e OpenCTI (mock). |
| `TestTaxiiStixMispOpenCti.test_taxii_mock_envelope_e_contexto(self)` | método | — |
| `TestTaxiiStixMispOpenCti.test_taxii_paginacao_revogado_e_envelope_ruim(self)` | método | — |
| `TestTaxiiStixMispOpenCti.test_taxii_ingere_no_store_com_proveniencia(self)` | método | — |
| `TestTaxiiStixMispOpenCti.test_misp_opencti_formas_alternativas(self)` | método | — |
| `TestAbuseCh` | classe | URLhaus/MalwareBazaar/ThreatFox: status, TTL e quarentena. |
| `TestAbuseCh.test_query_status_e_formas(self)` | método | — |
| `TestAbuseCh.test_threatfox_ipv6_porta_e_tipo_fora_de_escopo(self)` | método | — |
| `TestAbuseCh.test_malwarebazaar_hash_ruim_e_sem_hash(self)` | método | — |
| `TestVulnFeeds` | classe | KEV/EPSS/CVSS/OSV/GitHub Advisory: parse, fusão e score. |
| `TestVulnFeeds.test_cvss_vetores_e_erros(self)` | método | — |
| `TestVulnFeeds.test_kev_epss_detalhes(self)` | método | — |
| `TestVulnFeeds.test_osv_ghsa_identifiers_e_subcampos_ruins(self)` | método | — |
| `TestVulnFeeds.test_nvd_subcampos_ruins_nao_derrubam(self)` | método | — |
| `TestVulnFeeds.test_record_string_nao_vira_caracteres(self)` | método | — |
| `TestVulnFeeds.test_score_exposicao_e_lacunas(self)` | método | — |
| `TestBordasAdicionais` | classe | Normalização inválida, match variado e conectores mock de arquivo. |
| `TestBordasAdicionais.test_normalizacao_invalidos(self)` | método | — |
| `TestBordasAdicionais.test_match_ipv6_hash_email_texto_e_curinga(self)` | método | — |
| `TestBordasAdicionais.test_csv_jsonl_e_arquivo_local(self)` | método | — |
| `TestBordasAdicionais.test_vuln_conectores_arquivo_e_strict(self)` | método | — |

### `tests/test_qa_edge_fuzz.py`

QA edge/fuzz: epoch/coerce/tz, tipos/mutação, limites, unicode, PRI,

| Símbolo | Tipo | Descrição |
|---|---|---|
| `TestEpochCoerceTz` | classe | Epoch inf/nan/gigante não trava; coerce e tz inválidos não levantam. |
| `TestEpochCoerceTz.test_epoch_inf_nan_gigante(self)` | método | — |
| `TestEpochCoerceTz.test_epoch_escalas_validas(self)` | método | — |
| `TestEpochCoerceTz.test_parse_any_timestamp_inf_nao_trava(self)` | método | — |
| `TestEpochCoerceTz.test_models_parse_timestamp_invalido_vira_agora(self)` | método | — |
| `TestEpochCoerceTz.test_coerce_int_inf_nan_bool_gigante(self)` | método | — |
| `TestEpochCoerceTz.test_porta_inf_vira_campo_invalido_sem_quarentena(self)` | método | — |
| `TestEpochCoerceTz.test_severity_inf_nan_fora_da_escala(self)` | método | — |
| `TestEpochCoerceTz.test_tz_offset_invalido_cai_para_utc(self)` | método | — |
| `TestEpochCoerceTz.test_reference_year_invalido_nao_levanta(self)` | método | — |
| `TestParseAnyTiposMutacao` | classe | parse_any nunca levanta, não muta nem aliasa a entrada. |
| `TestParseAnyTiposMutacao.test_tipos_nao_suportados_quarentena(self)` | método | — |
| `TestParseAnyTiposMutacao.test_bytearray_e_memoryview(self)` | método | — |
| `TestParseAnyTiposMutacao.test_dict_nao_mutado_nem_aliasado(self)` | método | — |
| `TestParseAnyTiposMutacao.test_dict_ciclico_e_chave_tupla_nao_levantam(self)` | método | — |
| `TestParseAnyTiposMutacao.test_max_bytes_invalido_usa_padrao(self)` | método | — |
| `TestParseAnyTiposMutacao.test_bytes_oversized_quarentena(self)` | método | — |
| `TestLimitesRecursao` | classe | parse_many tem teto; recursão profunda não estoura a pilha. |
| `TestLimitesRecursao.test_parse_many_max_records_e_truncated(self)` | método | — |
| `TestLimitesRecursao.test_parse_many_iteravel_infinito_para_no_teto(self)` | método | — |
| `TestLimitesRecursao.test_parse_many_max_records_invalido(self)` | método | — |
| `TestLimitesRecursao.test_parse_many_vazios_e_tipos(self)` | método | — |
| `TestLimitesRecursao.test_dict_profundo_e_flatten(self)` | método | — |
| `TestLimitesRecursao.test_json_texto_profundo_nao_levanta(self)` | método | — |
| `TestUnicode` | classe | Unicode hostil é limpo; BOM UTF-16 decodifica; acentos casam alias. |
| `TestUnicode.test_ansi_controle_bidi_removidos(self)` | método | — |
| `TestUnicode.test_surrogate_nao_quebra_encode(self)` | método | — |
| `TestUnicode.test_utf16_bom_decodifica(self)` | método | — |
| `TestUnicode.test_chave_acentuada_casa_alias_pt(self)` | método | — |
| `TestUnicode.test_nfc_normaliza_valor(self)` | método | — |
| `TestUnicode.test_bytes_utf8_invalido_substitui(self)` | método | — |
| `TestPRI` | classe | PRI syslog válido é 0-191 (facility 0-23, severity 0-7). |
| `TestPRI.test_pri_limites_validos(self)` | método | — |
| `TestPRI.test_pri_invalido_quarentena_clara(self)` | método | — |
| `TestPRI.test_xml_legitimo_nao_e_pri(self)` | método | — |
| `TestEventDict` | classe | Event valida tipos, não aliasa e to_dict não é spoofável. |
| `TestEventDict.test_from_dict_exige_dict(self)` | método | — |
| `TestEventDict.test_from_dict_nao_aliasa(self)` | método | — |
| `TestEventDict.test_fields_e_timestamp_tipos(self)` | método | — |
| `TestEventDict.test_fields_copiado(self)` | método | — |
| `TestEventDict.test_to_dict_nao_spoofavel(self)` | método | — |
| `TestEventDict.test_fingerprint_ciclico_e_nao_json(self)` | método | — |
| `TestCorrelacaoEdge` | classe | Fora de ordem, duplicados, unhashable e validação da correlação. |
| `TestCorrelacaoEdge.test_fora_de_ordem_first_last_corretos(self)` | método | — |
| `TestCorrelacaoEdge.test_temporal_fora_de_ordem_por_timestamp(self)` | método | — |
| `TestCorrelacaoEdge.test_mesmo_evento_reentregue_nao_conta(self)` | método | — |
| `TestCorrelacaoEdge.test_group_by_unhashable(self)` | método | — |
| `TestCorrelacaoEdge.test_value_count_unhashable(self)` | método | — |
| `TestCorrelacaoEdge.test_timestamp_naive_nao_quebra(self)` | método | — |
| `TestCorrelacaoEdge.test_feed_tipos_invalidos(self)` | método | — |
| `TestCorrelacaoEdge.test_validacao_threshold(self)` | método | — |
| `TestCorrelacaoEdge.test_validacao_geral(self)` | método | — |
| `TestCorrelacaoEdge.test_parse_timespan_limites(self)` | método | — |
| `TestCorrelacaoEdge.test_atrasado_alem_da_janela_nao_dispara_com_futuro(self)` | método | — |
| `TestCorrelacaoEdge.test_buffer_tem_teto(self)` | método | — |
| `TestFuzzDeterministico` | classe | Fuzz com seed fixa: parse_any/parse_many nunca levantam. |
| `TestFuzzDeterministico.test_fuzz_parse_any_nunca_levanta(self)` | método | — |

### `tests/test_qa_security_static_quality.py`

Auditoria estática de segurança (Agente Segurança de Código 1 — ORI SIEM).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `TestVarreduraEstatica` | classe | AST: nada de eval/exec/pickle/subprocess/yaml.load inseguro em produção. |
| `TestVarreduraEstatica.test_sem_chamadas_perigosas(self)` | método | — |
| `TestVarreduraEstatica.test_dashboard_sem_sinks_classicos(self)` | método | — |
| `TestPropriedadesBoas` | classe | Propriedades seguras atuais (regressão): webhook, blocklist, XML, template. |
| `TestPropriedadesBoas.test_webhook_http_recusado_fora_do_dry_run(self)` | método | — |
| `TestPropriedadesBoas.test_blocklist_recusa_ip_interno(self)` | método | — |
| `TestPropriedadesBoas.test_xml_com_doctype_vai_para_quarentena(self)` | método | — |
| `TestPropriedadesBoas.test_template_nao_acessa_atributos_python(self)` | método | — |
| `TestVulnerabilidadesCorrigidas` | classe | Regressão dos achados SEC1 do relatório sec1-static.md (corrigidos). |
| `TestVulnerabilidadesCorrigidas.test_webhook_recusa_destino_privado(self)` | método | — |
| `TestVulnerabilidadesCorrigidas.test_blocklist_sanitiza_motivo(self)` | método | — |
| `TestVulnerabilidadesCorrigidas.test_file_connector_contem_no_base_dir(self)` | método | — |
| `TestVulnerabilidadesCorrigidas.test_jsonl_aceita_linha_longa_como_texto(self)` | método | — |
| `TestVulnerabilidadesCorrigidas.test_regex_invalida_vira_erro_de_regra(self)` | método | — |
| `TestVulnerabilidadesCorrigidas.test_condicao_profunda_nao_estoura_pilha(self)` | método | — |
| `TestRegressaoSegurancaCodigo` | classe | SSRF/injeção/traversal/segredo/auth fail-closed (sem rede real). |
| `TestRegressaoSegurancaCodigo.test_webhook_variantes_ssrf_recusadas_sem_conectar(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_webhook_hostname_resolvendo_p_privado_recusado(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_webhook_token_env_fail_closed(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_blocklist_injecao_e_redes_internas(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_blocklist_dedup_exato_nao_substring(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_file_connector_traversal_e_symlink(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_syslog_linha_longa_como_texto(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_condicao_parenteses_e_selecao_profunda(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_auth_fail_closed_rede_ausente_e_saml_invalido(self)` | método | — |
| `TestRegressaoSegurancaCodigo.test_dashboard_tem_csp(self)` | método | — |

### `tests/test_siem_soar.py`

Testes do MVP — somente unittest (stdlib). Rode: python3 -m unittest discover -s tests -v

| Símbolo | Tipo | Descrição |
|---|---|---|
| `auth(offset_s, outcome = 'login_failed', ip = '203.0.113.10', user = 'admin')` | função | Linha JSON de autenticação sintética em BASE + offset_s. |
| `deny(offset_s, port, ip = '198.51.100.7')` | função | Linha key=value de deny de firewall sintética em BASE + offset_s. |
| `TestNormalizacao` | classe | parse_line: aliases ECS, syslog sshd, KV e quarentena de malformado. |
| `TestNormalizacao.test_json_aliases_ecs(self)` | método | — |
| `TestNormalizacao.test_syslog_sshd(self)` | método | — |
| `TestNormalizacao.test_kv_firewall_e_ip_invalido(self)` | método | — |
| `TestNormalizacao.test_malformado_quarentena_sem_crash(self)` | método | — |
| `TestCorrelacao` | classe | Regras de correlação: brute force, janela, sucesso após falhas, port scan. |
| `TestCorrelacao.test_brute_force_limiar_e_dedup(self)` | método | — |
| `TestCorrelacao.test_fora_da_janela_nao_dispara(self)` | método | — |
| `TestCorrelacao.test_sucesso_apos_falhas_critico(self)` | método | — |
| `TestCorrelacao.test_sucesso_sem_falhas_nao_alerta(self)` | método | — |
| `TestCorrelacao.test_port_scan_portas_distintas(self)` | método | — |
| `TestCorrelacao.test_entidades_diferentes_nao_misturam(self)` | método | — |
| `TestPlaybook` | classe | Playbook: dry-run padrão, aprovação obrigatória e idempotência. |
| `TestPlaybook.test_dry_run_padrao_nada_executa(self)` | método | — |
| `TestPlaybook.test_aprovacao_obrigatoria_para_bloqueio(self)` | método | — |
| `TestPlaybook.test_com_aprovacao_e_idempotencia(self)` | método | — |
| `TestPontaAPonta` | classe | Demo das três regras e persistência SQLite. |
| `TestPontaAPonta.test_demo_tres_regras(self)` | método | — |
| `TestPontaAPonta.test_sqlite_persiste(self)` | método | — |

### `tests/test_soar_seguranca_aprovacao.py`

Segurança SOAR/aprovação: cenários passo a passo (bypass, dry-run,

| Símbolo | Tipo | Descrição |
|---|---|---|
| `make_alert(alert_id = 'al-1', ip = DOC_IP, severity = 'high')` | função | — |
| `pb(steps, playbook_id = 'pb-teste')` | função | — |
| `TestAprovacaoDestrutiva` | classe | Ação destrutiva nunca executa sem aprovação, mesmo sem a flag. |
| `TestAprovacaoDestrutiva.test_destrutivo_sem_flag_pausa_e_nao_grava(self)` | método | — |
| `TestAprovacaoDestrutiva.test_destrutivo_com_flag_false_explicita_tambem_pausa(self)` | método | — |
| `TestAprovacaoDestrutiva.test_conector_customizado_destrutivo_exige_aprovacao(self)` | método | — |
| `TestAprovacaoDestrutiva.test_aprovacao_vinculada_executa_e_audita_aprovador(self)` | método | — |
| `TestAprovacaoDestrutiva.test_aprovacao_de_outro_alerta_playbook_ou_vencida_nao_libera(self)` | método | — |
| `TestAprovacaoDestrutiva.test_aprovacao_sem_aprovador_recusada_na_construcao(self)` | método | — |
| `TestAprovacaoDestrutiva.test_aprovacao_uso_unico_nao_libera_segundo_alerta(self)` | método | --aprovar bloquear não pode bloquear todos os IPs do lote. |
| `TestAprovacaoDestrutiva.test_aprovacao_qualificada_por_playbook_e_alerta(self)` | método | — |
| `TestAprovacaoDestrutiva.test_pausa_nao_executa_passos_seguintes(self)` | método | — |
| `TestValidacaoFailClosed` | classe | YAML ambíguo/errado recusa o playbook; nunca interpreta a favor. |
| `TestValidacaoFailClosed.test_requires_approval_texto_recusado(self)` | método | — |
| `TestValidacaoFailClosed.test_on_error_typo_recusado(self)` | método | — |
| `TestValidacaoFailClosed.test_retries_absurdo_recusado(self)` | método | — |
| `TestValidacaoFailClosed.test_id_passo_duplicado_recusado(self)` | método | — |
| `TestValidacaoFailClosed.test_trigger_e_steps_invalidos_recusados(self)` | método | — |
| `TestValidacaoFailClosed.test_playbook_sem_id_nao_e_ignorado_em_silencio(self)` | método | — |
| `TestValidacaoFailClosed.test_playbooks_entregues_carregam_e_destrutivos_sinalizados(self)` | método | — |
| `TestDryRunTotal` | classe | Dry-run não grava arquivo, não bloqueia, não isola, não envia. |
| `TestDryRunTotal.test_dry_run_nao_grava_ticket_nem_blocklist(self)` | método | — |
| `TestDryRunTotal.test_file_connector_direto_nasce_em_dry_run(self)` | método | — |
| `TestDryRunTotal.test_webhook_dry_run_valida_configuracao_sem_rede(self)` | método | — |
| `TestDryRunTotal.test_simulado_fora_do_dry_run_falha_fechado_sem_fingir_fila(self)` | método | — |
| `TestDryRunTotal.test_simulado_valida_alvo(self)` | método | — |
| `TestRollbackEIdempotencia` | classe | Retomada não duplica; falha desfaz; rollback manual reversível. |
| `TestRollbackEIdempotencia.test_retomada_apos_aprovacao_nao_duplica_ticket(self)` | método | — |
| `TestRollbackEIdempotencia.test_falha_posterior_desfaz_bloqueio(self)` | método | — |
| `TestRollbackEIdempotencia.test_rollback_manual_e_reexecucao(self)` | método | — |
| `TestRollbackEIdempotencia.test_blocklist_ttl_expira_e_prune_remove(self)` | método | — |
| `TestRollbackEIdempotencia.test_blocklist_rebloqueio_atualiza_ttl_sem_duplicar(self)` | método | — |
| `TestConectoresDestrutivos` | classe | Blocklist/webhook/arquivo: injeção, SSRF, segredo, alvo interno. |
| `TestConectoresDestrutivos.test_blocklist_recusa_internos_especiais_e_mapped(self)` | método | — |
| `TestConectoresDestrutivos.test_blocklist_minutes_invalido_e_connector_error(self)` | método | — |
| `TestConectoresDestrutivos.test_blocklist_motivo_nao_injeta_segunda_linha(self)` | método | — |
| `TestConectoresDestrutivos.test_blocklist_dedup_exato_nao_substring(self)` | método | — |
| `TestConectoresDestrutivos.test_arquivo_redige_segredo_e_contem_no_base(self)` | método | — |
| `TestAuditoria` | classe | Trilha completa e sem segredo/contexto bruto vazando p/ fora. |
| `TestAuditoria.test_execucao_tem_id_horarios_params_sanitizados(self)` | método | — |
| `TestAuditoria.test_conector_recebe_so_resumo_do_alerta(self)` | método | — |
| `TestAuditoria.test_webhook_payload_sem_contexto_bruto(self)` | método | — |
| `TestMvpSimulado` | classe | MVP stdlib: aprovação uso único, playbook desconhecido audita. |
| `TestMvpSimulado.test_aprovacao_mvp_uso_unico_entre_alertas(self)` | método | — |
| `TestMvpSimulado.test_playbook_desconhecido_mvp_vira_erro_auditado(self)` | método | — |
| `TestSocPipelineAprovacao` | classe | Aprovação por caso: só passo pendente, vinculada ao alerta. |
| `TestSocPipelineAprovacao.test_aprovar_passo_que_nao_esta_pendente_recusa(self)` | método | — |

### `tests/test_supply_chain.py`

Supply chain/licenças: trava as correções da auditoria 2026-12-25.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `read(rel)` | função | — |
| `TestSupplyChain` | classe | — |
| `TestSupplyChain.test_dependabot_cobre_ecossistemas(self)` | método | — |
| `TestSupplyChain.test_codeql_python_e_javascript(self)` | método | — |
| `TestSupplyChain.test_sem_imagem_latest(self)` | método | — |
| `TestSupplyChain.test_notice_atribuicoes(self)` | método | — |
| `TestSupplyChain.test_matriz_e_feeds_restritos(self)` | método | — |
| `TestSupplyChain.test_sbom_cyclonedx_com_licenca(self)` | método | — |

### `tests/test_tenancy_iam.py`

Testes multi-tenant/IAM: isolamento, RBAC+ABAC, sessões, chaves, auditoria.

| Símbolo | Tipo | Descrição |
|---|---|---|
| `make_store()` | função | Loja sintética: 2 clientes, especialistas centrais e papéis por escopo. |
| `IsolationTest` | classe | Dados de um cliente nunca aparecem para outro. |
| `IsolationTest.setUp(self)` | método | — |
| `IsolationTest.test_same_id_different_tenants_do_not_collide(self)` | método | — |
| `IsolationTest.test_cross_tenant_read_denied_and_audited(self)` | método | — |
| `IsolationTest.test_record_marked_other_tenant_refused(self)` | método | — |
| `IsolationTest.test_platform_admin_cannot_read_client_data(self)` | método | — |
| `IsolationTest.test_environment_scope(self)` | método | — |
| `IsolationTest.test_dashboard_summary_only_own_tenant(self)` | método | — |
| `IsolationTest.test_returned_records_are_copies(self)` | método | — |
| `AuthorizationTest` | classe | RBAC, ABAC, MFA, expiração, break-glass e papéis. |
| `AuthorizationTest.setUp(self)` | método | — |
| `AuthorizationTest.test_mfa_required_by_tenant(self)` | método | — |
| `AuthorizationTest.test_n1_cannot_write_or_approve(self)` | método | — |
| `AuthorizationTest.test_auditor_readonly_and_audit_scoped(self)` | método | — |
| `AuthorizationTest.test_expired_assignment_denied(self)` | método | — |
| `AuthorizationTest.test_data_permission_without_scope_denied(self)` | método | — |
| `AuthorizationTest.test_break_glass_temporary_justified_approved(self)` | método | — |
| `AuthorizationTest.test_role_assignment_requires_tenant(self)` | método | — |
| `AuthorizationTest.test_suspended_tenant_blocks_data(self)` | método | — |
| `IdentitySessionKeyTest` | classe | OIDC/SAML claims, sessões revogáveis e chaves por tenant. |
| `IdentitySessionKeyTest.test_oidc_claims_mfa_and_audience(self)` | método | — |
| `IdentitySessionKeyTest.test_saml_claims(self)` | método | — |
| `IdentitySessionKeyTest.test_session_issue_validate_revoke(self)` | método | — |
| `IdentitySessionKeyTest.test_disable_user_revokes_sessions(self)` | método | — |
| `IdentitySessionKeyTest.test_tenant_keys_isolate_seal_and_signature(self)` | método | — |
| `IdentitySessionKeyTest.test_audit_chain_detects_tampering(self)` | método | — |
| `EngineTenantTest` | classe | Engine por tenant carimba e recusa evento de outro cliente. |
| `EngineTenantTest.test_event_and_alert_stamped(self)` | método | — |
| `EngineTenantTest.test_foreign_event_refused(self)` | método | — |

### `tests/test_tenancy_iam_adversarial.py`

Testes adversariais IAM/multi-tenant (frente IAM, meta 98%).

| Símbolo | Tipo | Descrição |
|---|---|---|
| `make_store()` | função | 2 clientes (A prod+ot c/ allowlist; B prod sem MFA obrigatório). |
| `principal(store, uid, **kw)` | função | Principal MFA + rede permitida por padrão (allowlist do tenant A). |
| `CrossTenantMatrixTest` | classe | Toda coleção: quem é de A não lê/lista/grava em B e vice-versa. |
| `CrossTenantMatrixTest.setUp(self)` | método | — |
| `CrossTenantMatrixTest.test_matrix_read_list_write_cross_tenant_denied(self)` | método | — |
| `CrossTenantMatrixTest.test_environment_isolation(self)` | método | — |
| `CrossTenantMatrixTest.test_multi_tenant_specialist_scoped_per_tenant(self)` | método | — |
| `CrossTenantMatrixTest.test_conflicting_scope_marks_refused(self)` | método | — |
| `CrossTenantMatrixTest.test_unknown_collection_and_permission_denied(self)` | método | — |
| `CrossTenantMatrixTest.test_silent_overwrite_refused_explicit_ok(self)` | método | — |
| `RbacAbacTest` | classe | Papéis, rede, MFA, sensibilidade e escalação via assign. |
| `RbacAbacTest.setUp(self)` | método | — |
| `RbacAbacTest.test_platform_admin_no_data_any_collection(self)` | método | — |
| `RbacAbacTest.test_ingest_service_only_ingests(self)` | método | — |
| `RbacAbacTest.test_network_allowlist_empty_network_denied(self)` | método | — |
| `RbacAbacTest.test_restricted_record_hidden_without_mfa(self)` | método | — |
| `RbacAbacTest.test_sensitive_actions_require_mfa(self)` | método | — |
| `RbacAbacTest.test_tenant_admin_cannot_escalate_via_assign(self)` | método | — |
| `RbacAbacTest.test_assign_unknown_env_and_duplicate_refused(self)` | método | — |
| `RbacAbacTest.test_forged_assignments_do_not_grant(self)` | método | — |
| `RbacAbacTest.test_dashboard_counts_only_readable_collections(self)` | método | — |
| `BreakGlassTest` | classe | Break-glass: MFA, aprovador, escopo, revogação, suspensão. |
| `BreakGlassTest.setUp(self)` | método | — |
| `BreakGlassTest.test_invalid_grants_refused(self)` | método | — |
| `BreakGlassTest.test_break_glass_requires_mfa_and_purpose(self)` | método | — |
| `BreakGlassTest.test_revoke_and_disable_kill_break_glass(self)` | método | — |
| `BreakGlassTest.test_suspend_tenant_blocks_and_revokes(self)` | método | — |
| `SessionOffboardingTest` | classe | Sessões vinculadas, revogação e offboarding por tenant/usuário. |
| `SessionOffboardingTest.setUp(self)` | método | — |
| `SessionOffboardingTest.test_session_bound_principal_uses_session_facts(self)` | método | — |
| `SessionOffboardingTest.test_revoked_or_forged_session_denied(self)` | método | — |
| `SessionOffboardingTest.test_session_network_binding_and_ttl(self)` | método | — |
| `SessionOffboardingTest.test_offboard_from_one_tenant_keeps_other(self)` | método | — |
| `SessionOffboardingTest.test_revoke_assignment_actor_scope(self)` | método | — |
| `SessionOffboardingTest.test_disable_enable_user(self)` | método | — |
| `FederationTest` | classe | OIDC/SAML negativos e mapa grupo->papel com allowlist. |
| `FederationTest.test_oidc_negatives(self)` | método | — |
| `FederationTest.test_saml_negatives(self)` | método | — |
| `FederationTest.test_group_role_map_allowlist(self)` | método | — |
| `KeyringTest` | classe | Chaves por tenant: rotação, shredding, adulteração. |
| `KeyringTest.test_rotation_keeps_old_seal_and_signature(self)` | método | — |
| `KeyringTest.test_forget_tenant_crypto_shredding(self)` | método | — |
| `KeyringTest.test_tamper_and_bad_inputs(self)` | método | — |
| `KeyringTest.test_rotate_tenant_key_requires_permission_mfa(self)` | método | — |
| `TenantLifecycleTest` | classe | Export LGPD, offboarding com/sem purge, auditoria escopada. |
| `TenantLifecycleTest.setUp(self)` | método | — |
| `TenantLifecycleTest.test_export_only_tenant_auditor_with_mfa(self)` | método | — |
| `TenantLifecycleTest.test_offboard_without_purge_keeps_export(self)` | método | — |
| `TenantLifecycleTest.test_offboard_purge_shreds_data_and_key(self)` | método | — |
| `TenantLifecycleTest.test_audit_normalizes_scope_and_chain(self)` | método | — |
| `EngineCasesApiTest` | classe | Superfícies: Engine, casos/SOC, API/CLI CTI, dashboard seletor. |
| `EngineCasesApiTest.test_engine_rejects_bad_tenant_and_foreign_marks(self)` | método | — |
| `EngineCasesApiTest.test_cases_require_tenant_fail_closed(self)` | método | — |
| `EngineCasesApiTest.test_soc_pipeline_tenant_bound(self)` | método | — |
| `EngineCasesApiTest.test_ori_api_tenant_binding(self)` | método | — |
| `EngineCasesApiTest.test_cli_tenant_flag_refuses_foreign_alert(self)` | método | — |
| `EngineCasesApiTest.test_dashboard_selector_fail_closed_static(self)` | método | — |
| `EngineCasesApiTest.test_role_matrix_sanity(self)` | método | — |
| `ValidationBranchesTest` | classe | Construções inválidas e ramos de negação restantes (cobertura). |
| `ValidationBranchesTest.test_invalid_constructions(self)` | método | — |
| `ValidationBranchesTest.test_authorize_unknown_tenant_env_and_sensitive_mfa(self)` | método | — |
| `ValidationBranchesTest.test_break_glass_mfa_in_tenant_without_mfa_requirement(self)` | método | — |
| `ValidationBranchesTest.test_session_and_federation_invalid_inputs(self)` | método | — |
| `ValidationBranchesTest.test_keyring_and_audit_invalid_inputs(self)` | método | — |
| `ValidationBranchesTest.test_store_unknown_entities_and_actor_paths(self)` | método | — |
| `ValidationBranchesTest.test_session_of_unknown_or_disabled_user(self)` | método | — |

### `tests/test_vuln_feeds.py`

Testes ori_vuln_feeds — conectores mock NVD/KEV/EPSS/OSV/GitHub,

| Símbolo | Tipo | Descrição |
|---|---|---|
| `record(**kw)` | função | VulnerabilityRecord sintético (id crítico por padrão). |
| `TestCvss` | classe | Score base CVSS v3 por vetor; v4/ausente não chutam. |
| `TestCvss.test_vetores_conhecidos(self)` | método | — |
| `TestCvss.test_v4_e_ausente_nao_chutam_e_invalido_erro(self)` | método | — |
| `TestParsers` | classe | Parsers NVD/KEV/EPSS/OSV/GitHub, quarentena e referências inseguras. |
| `TestParsers.test_nvd_cvss_cwe_cpe_e_referencias(self)` | método | — |
| `TestParsers.test_nvd_prefere_v31_primary(self)` | método | — |
| `TestParsers.test_kev_datas_ransomware_e_desconhecido(self)` | método | — |
| `TestParsers.test_epss_json_e_csv_com_comentario(self)` | método | — |
| `TestParsers.test_osv_score_do_vetor_faixas_e_correcao(self)` | método | — |
| `TestParsers.test_github_advisory(self)` | método | — |
| `TestParsers.test_quarentena_e_strict(self)` | método | — |
| `TestParsers.test_referencia_com_credencial_descartada(self)` | método | — |
| `TestConectoresMock` | classe | Conectores mock sem rede/chave e isolamento das fixtures. |
| `TestConectoresMock.test_fixture_embutida_sem_rede_nem_chave(self)` | método | — |
| `TestConectoresMock.test_payload_proprio_e_arquivo_local_recusa_url(self)` | método | — |
| `TestConectoresMock.test_fixture_nao_contamina_entre_chamadas(self)` | método | — |
| `TestFusao` | classe | Fusão multi-fonte do mesmo CVE/GHSA e merge conservador. |
| `TestFusao.test_cinco_fontes_um_registro(self)` | método | — |
| `TestFusao.test_ghsa_primeiro_depois_cve_reindexa(self)` | método | — |
| `TestFusao.test_caso_ponte_funde_dois_existentes(self)` | método | — |
| `TestFusao.test_merge_conservador_cvss_e_epss_recente(self)` | método | — |
| `TestScore` | classe | Score de risco KEV+EPSS+CVSS+exposição: teto, ranking e urgência. |
| `TestScore.test_demo_critico_no_topo_e_brando_embaixo(self)` | método | — |
| `TestScore.test_teto_100_e_monotonicidade(self)` | método | — |
| `TestScore.test_exposicao_e_criticidade_ordenam(self)` | método | — |
| `TestScore.test_dado_ausente_nao_inventa_e_sinaliza(self)` | método | — |
| `TestScore.test_urgencia_kev_por_prazo_e_sla(self)` | método | — |
| `TestScore.test_rank_desempate_e_bandas(self)` | método | — |
