"""Conectores CTI originais: MISP, OpenCTI, STIX/TAXII, OTX, AbuseIPDB,
URLhaus, MalwareBazaar e ThreatFox — parser + mock, **sem rede/chave**.

Estágio atual (deliberado): cada conector sabe *interpretar* a forma
pública de resposta do provedor e normalizar para
:class:`~ori_cti_connectors.models.NormalizedIOC`. Buscar de verdade
exige um **transporte injetado** pelo chamador; sem transporte,
:meth:`BaseConnector.fetch` usa o :class:`MockTransport` com fixtures
inventadas (IPs de documentação, domínios ``.invalid``). Nenhum código
aqui abre socket, lê variável de ambiente ou guarda credencial — a
configuração guarda só o *nome* da variável de ambiente onde a chave
viverá no cofre, nunca o valor. Isso mantém teste/demo 100% offline e
impede gasto/chamada acidental a API externa.

Mapeamento de confiança/TTL por provedor (resumo; detalhe em cada
classe e no README do pacote):

===========  ====================================  ==================
provedor     confiança                             TTL
===========  ====================================  ==================
MISP         ``to_ids``: 85; senão 60              padrão do tipo
OpenCTI      ``confidence`` do indicador (0-100)   ``valid_until`` ou padrão
OTX          70 (pulse não traz score por IOC)     padrão do tipo
AbuseIPDB    ``abuseConfidenceScore`` direto       7 dias (reputação)
URLhaus      online 90 / offline 55                14 / 7 dias
MalwareBazaar 95 com assinatura, 85 sem            padrão (hash: 365d)
ThreatFox    ``confidence_level`` direto           padrão do tipo
===========  ====================================  ==================

Item inválido vai para quarentena (``rejected`` + erro), item válido
fora de escopo (CVE no OTX, comentário no MISP, IP em allowlist no
AbuseIPDB) conta como ``skipped``. Só payload com forma
irreconhecível levanta :class:`ConnectorError`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Protocol

from .fixtures import PROVIDERS, mock_payload
from .models import (MAX_ITEMS_PER_PAYLOAD, ConnectorError, ConnectorResult,
                     NormalizedIOC, aware, clean_tags, dedupe_iocs, make_ioc,
                     utcnow)

__all__ = [
    "AbuseIPDBConnector", "BaseConnector", "CONNECTORS", "ConnectorConfig",
    "ConnectorRequest", "MISPConnector", "MalwareBazaarConnector",
    "MockTransport", "OTXConnector", "OpenCTIConnector", "ThreatFoxConnector",
    "Transport", "URLhausConnector", "UnconfiguredTransport",
    "aggregate_results", "fetch_all_mock", "get_connector",
    "ingest_into_store", "parse_payload",
]


# ---------------------------------------------------------------- transporte
@dataclass(frozen=True)
class ConnectorRequest:
    """Pedido que um transporte real executaria. Sem segredo dentro:
    ``auth_env_var`` é só o nome da variável onde a chave mora."""

    provider: str
    method: str
    path: str
    auth_env_var: str | None = None
    auth_header: str | None = None
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ConnectorConfig:
    """Configuração sem segredo. ``api_key_env`` é o *nome* da
    variável de ambiente/cofre — o valor nunca passa por aqui."""

    base_url: str | None = None
    api_key_env: str | None = None
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        """Valida nome da variável da chave, https e timeout."""
        if self.api_key_env is not None and not re.fullmatch(
                r"[A-Z][A-Z0-9_]*", self.api_key_env):
            raise ConnectorError(
                "api_key_env deve ser o NOME da variável (ex.: MISP_API_KEY), "
                "nunca o valor da chave")
        if self.base_url is not None and not self.base_url.startswith("https://"):
            raise ConnectorError("base_url de feed CTI exige https://")
        if not (0 < self.timeout_seconds <= 300):
            raise ConnectorError("timeout_seconds fora de 0-300")


class Transport(Protocol):
    """Contrato do transporte injetável (mock hoje; HTTP no futuro,
    fora deste pacote, com chave vinda do cofre)."""

    def fetch(self, request: ConnectorRequest) -> Any:
        """Executa o pedido e devolve o payload bruto do provedor."""
        ...


class MockTransport:
    """Transporte offline: devolve fixture inventada e registra pedidos.

    ``payloads`` permite injetar payload próprio por provedor (teste).
    Provedor desconhecido é erro — mock não inventa resposta.
    """

    def __init__(self, now: datetime | None = None,
                 payloads: dict[str, Any] | None = None) -> None:
        """Guarda relógio, payloads injetados e o registro de pedidos."""
        self.now = aware(now)
        self.payloads = dict(payloads or {})
        self.calls: list[ConnectorRequest] = []

    def fetch(self, request: ConnectorRequest) -> Any:
        """Registra o pedido e devolve payload injetado ou fixture."""
        self.calls.append(request)
        if request.provider in self.payloads:
            return self.payloads[request.provider]
        if request.provider not in PROVIDERS:
            raise ConnectorError(f"mock sem fixture para {request.provider!r}")
        return mock_payload(request.provider, self.now)


class UnconfiguredTransport:
    """Transporte 'real' ainda não configurado: falha fechado, sem rede."""

    def fetch(self, request: ConnectorRequest) -> Any:
        """Falha fechado: transporte real não configurado, sem rede."""
        raise ConnectorError(
            f"{request.provider}: transporte real não configurado neste "
            "estágio (sem rede/sem chave). Use MockTransport ou injete um "
            f"transporte próprio; a chave viveria em {request.auth_env_var}.")


# --------------------------------------------------------------------- base
def _as_list(value: Any) -> list[Any]:
    """Normaliza valor único/None para lista."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _dig(payload: Any, *keys: str) -> Any:
    """Desce chaves aninhadas de dicts; None se o caminho não existe."""
    current = payload
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _safe_context(raw: dict[str, Any], keys: Iterable[str]) -> dict[str, Any]:
    """Só escalares curtos de contexto — nunca o payload cru inteiro."""
    out: dict[str, Any] = {}
    for key in keys:
        value = raw.get(key)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (int, float)):
            out[key] = value
        elif isinstance(value, str) and value.strip():
            out[key] = value.strip()[:128]
    return out


class BaseConnector:
    """Base comum: parse com quarentena + fetch via transporte injetado."""

    name = "base"
    display_name = "Base"
    endpoint_path = "/"
    method = "GET"
    auth_env_var: str | None = None
    auth_header: str | None = None
    default_confidence = 50.0

    def __init__(self, config: ConnectorConfig | None = None) -> None:
        """Usa a config dada ou a padrão com a variável de chave da classe."""
        self.config = config or ConnectorConfig(
            api_key_env=self.auth_env_var)

    # -- transporte ----------------------------------------------------
    def build_request(self, **params: Any) -> ConnectorRequest:
        """Monta o pedido (sem segredo) para o transporte executar."""
        return ConnectorRequest(
            provider=self.name, method=self.method, path=self.endpoint_path,
            auth_env_var=self.config.api_key_env or self.auth_env_var,
            auth_header=self.auth_header, params=params)

    def fetch(self, transport: Transport | None = None,
              now: datetime | None = None, **params: Any) -> ConnectorResult:
        """Sem transporte -> mock offline. Nunca abre rede por conta própria."""
        now = aware(now) or utcnow()
        transport = transport or MockTransport(now)
        payload = transport.fetch(self.build_request(**params))
        return self.parse(payload, now=now)

    def fetch_mock(self, now: datetime | None = None) -> ConnectorResult:
        """Busca via MockTransport offline e já faz o parse."""
        return self.fetch(MockTransport(now), now=now)

    # -- parse ---------------------------------------------------------
    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Parse do payload do provedor; cada subclasse implementa."""
        raise NotImplementedError

    def _result(self) -> ConnectorResult:
        """Resultado vazio identificado com o nome do provedor."""
        return ConnectorResult(provider=self.name)

    def _add(self, result: ConnectorResult, where: Any, **kwargs: Any) -> None:
        """Cria IOC ou manda para quarentena, sem derrubar o lote."""
        kwargs.setdefault("source", self.name)
        try:
            result.iocs.append(make_ioc(**kwargs))
        except ConnectorError as exc:
            result.reject(where, str(exc))

    def _finish(self, result: ConnectorResult) -> ConnectorResult:
        """Deduplica/funde os IOCs do resultado e o devolve."""
        result.iocs = dedupe_iocs(result.iocs)
        return result

    @staticmethod
    def _capped(items: list[Any], result: ConnectorResult) -> list[Any]:
        """Corta a lista no teto anti-DoS, registrando a rejeição."""
        if len(items) > MAX_ITEMS_PER_PAYLOAD:
            result.reject("payload",
                          f"itens acima do teto {MAX_ITEMS_PER_PAYLOAD}; excedente ignorado")
            return items[:MAX_ITEMS_PER_PAYLOAD]
        return items


def _check_query_status(payload: dict[str, Any], provider: str) -> bool:
    """abuse.ch: ``ok`` segue, ``no_results`` é vazio válido, resto é erro."""
    status = str(payload.get("query_status") or "ok").strip().lower()
    if status == "ok":
        return True
    if status in ("no_results", "no result", "not_found"):
        return False
    raise ConnectorError(f"{provider}: query_status inesperado: {status[:64]!r}")


# ---------------------------------------------------------------------- MISP
# Tipos MISP sem equivalente IOC aqui: contexto/metadado, não erro.
# (Tipo desconhecido também cai em skipped no parse — feed novo não
# deve poluir a quarentena; só valor inválido de tipo IOC rejeita.)
_MISP_SKIP_TYPES = {"comment", "text", "other", "filename", "attachment",
                    "malware-sample", "link", "vulnerability", "cve",
                    "yara", "sigma", "snort", "stix2-pattern",
                    "email-subject", "email-header", "port", "mac-address",
                    "autonomous-system", "target-user", "target-email",
                    "target-machine", "target-org", "campaign-name",
                    "threat-actor", "intrusion-set", "attack-pattern"}


class MISPConnector(BaseConnector):
    """MISP ``/attributes/restSearch`` (e ``Event.Attribute``).

    Confiança: atributo ``to_ids=true`` (marcado para detecção) vale
    85; sem a marca, 60 — atributo de contexto não deve alertar igual
    a IOC acionável. Tipo composto ``ip-dst|port``/``filename|md5``
    extrai a parte IOC; tipo sem equivalente (comentário, CVE, YARA)
    é ``skipped``, não erro.
    """

    name = "misp"
    display_name = "MISP"
    endpoint_path = "/attributes/restSearch"
    method = "POST"
    auth_env_var = "MISP_API_KEY"
    auth_header = "Authorization"

    def _attributes(self, payload: Any) -> list[dict[str, Any]]:
        """Extrai atributos das formas de payload MISP aceitas."""
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            items = (_dig(payload, "response", "Attribute")
                     or _dig(payload, "Attribute") or [])
            if not items:
                events = (_dig(payload, "response", "Event")
                          or _dig(payload, "Event") or [])
                items = []
                for event in _as_list(events):
                    if isinstance(event, dict):
                        event_tags = clean_tags(event.get("Tag"))
                        for attr in _as_list(event.get("Attribute")):
                            if isinstance(attr, dict):
                                merged = dict(attr)
                                merged.setdefault("_event_tags", event_tags)
                                merged.setdefault("_event_id", event.get("uuid"))
                                items.append(merged)
            if not items and payload.get("type") and payload.get("value"):
                items = [payload]
        else:
            raise ConnectorError("MISP: payload deve ser objeto ou lista")
        if not isinstance(items, list):
            raise ConnectorError("MISP: Attribute deve ser lista")
        return items

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Converte atributos MISP em IOCs, com quarentena/skipped."""
        now = aware(now) or utcnow()
        result = self._result()
        for idx, attr in enumerate(self._capped(self._attributes(payload), result)):
            where = f"attribute[{idx}]"
            if not isinstance(attr, dict):
                result.reject(where, "atributo não é objeto")
                continue
            raw_type = str(attr.get("type") or "").strip().lower()
            value = attr.get("value")
            if "|" in raw_type:  # composto: fica a parte que é IOC
                type_parts = raw_type.split("|")
                value_parts = str(value or "").split("|")
                picked = None
                for pos, part in enumerate(type_parts):
                    if part in ("md5", "sha1", "sha256", "sha512", "ip-src",
                                "ip-dst", "domain", "hostname", "url",
                                "email-src", "email-dst"):
                        picked = (part, value_parts[pos] if pos < len(value_parts) else "")
                        break
                if picked is None:
                    result.skip(where, f"tipo composto sem IOC: {raw_type}")
                    continue
                raw_type, value = picked
            if raw_type in _MISP_SKIP_TYPES or raw_type not in (
                    "ip-src", "ip-dst", "domain", "hostname", "url",
                    "email-src", "email-dst", "md5", "sha1", "sha256",
                    "sha512", "ip", "cidr", "email"):
                result.skip(where, f"tipo MISP fora de escopo: {raw_type or '?'}")
                continue
            to_ids = attr.get("to_ids") is True or str(attr.get("to_ids")) == "1"
            tags = clean_tags(attr.get("Tag")) + [
                t for t in attr.get("_event_tags", []) if t not in clean_tags(attr.get("Tag"))]
            self._add(
                result, where, ioc_type=raw_type, value=value,
                confidence=85 if to_ids else 60, now=now,
                first_seen=attr.get("timestamp"), last_seen=attr.get("timestamp"),
                tags=tags, external_id=attr.get("uuid"),
                context=_safe_context(attr, ("category", "comment")))
        return self._finish(result)


# ------------------------------------------------------------------- OpenCTI
_STIX_PATTERN = re.compile(
    r"(ipv4-addr|ipv6-addr|domain-name|url|email-addr|file)"
    r":(value|hashes\.(?:'[^']+'|[A-Za-z0-9-]+))\s*(=|IN)\s*"
    r"(\([^)]*\)|'[^']*')", re.IGNORECASE)
_STIX_QUOTED = re.compile(r"'([^']*)'")
_STIX_HASH_PROP = {"md5": "md5", "sha-1": "sha1", "sha1": "sha1",
                   "sha-256": "sha256", "sha256": "sha256",
                   "sha-512": "sha512", "sha512": "sha512"}
_SCO_TYPES = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6",
              "domain-name": "domain", "url": "url", "email-addr": "email"}


class OpenCTIConnector(BaseConnector):
    """OpenCTI GraphQL (``data.indicators.edges[].node``) e bundle STIX.

    Padrão STIX é extraído só com regex fechada (sem eval): pattern
    hostil não executa nada, no máximo vira item rejeitado. Confiança
    e ``valid_from``/``valid_until``/``revoked`` vêm do indicador;
    objeto de contexto (malware, threat-actor) é ``skipped``.
    """

    name = "opencti"
    display_name = "OpenCTI"
    endpoint_path = "/graphql"
    method = "POST"
    auth_env_var = "OPENCTI_API_KEY"
    auth_header = "Authorization"
    default_confidence = 70.0

    def _nodes(self, payload: Any) -> list[dict[str, Any]]:
        """Extrai nós de GraphQL, bundle STIX ou lista direta."""
        if isinstance(payload, list):
            return payload
        if not isinstance(payload, dict):
            raise ConnectorError("OpenCTI: payload deve ser objeto ou lista")
        edges = _dig(payload, "data", "indicators", "edges")
        if isinstance(edges, list):
            return [e.get("node") if isinstance(e, dict) else e for e in edges]
        for candidate in (_dig(payload, "data", "indicators"),
                          payload.get("objects"), payload.get("indicators"),
                          payload.get("data")):
            if isinstance(candidate, list):
                return candidate
        if payload.get("type") or payload.get("pattern"):
            return [payload]
        raise ConnectorError("OpenCTI: forma de payload não reconhecida")

    def _pattern_iocs(self, pattern: str) -> list[tuple[str, str]]:
        """Extrai (tipo, valor) de pattern STIX via regex fechada."""
        out: list[tuple[str, str]] = []
        for match in _STIX_PATTERN.finditer(pattern[:8192]):
            obj_type, prop, _op, raw_values = match.groups()
            values = _STIX_QUOTED.findall(raw_values)[:100]
            if obj_type.lower() == "file":
                hash_name = prop.split(".", 1)[-1].strip("'").lower()
                kind = _STIX_HASH_PROP.get(hash_name)
                if kind:
                    out.extend((kind, v) for v in values)
            else:
                kind = _SCO_TYPES[obj_type.lower()]
                out.extend((kind, v) for v in values)
        return out

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Converte indicadores/objetos OpenCTI em IOCs normalizados."""
        now = aware(now) or utcnow()
        result = self._result()
        for idx, node in enumerate(self._capped(self._nodes(payload), result)):
            where = f"node[{idx}]"
            if not isinstance(node, dict):
                result.reject(where, "nó não é objeto")
                continue
            node_type = str(node.get("type") or node.get("entity_type") or "").lower()
            labels = clean_tags(node.get("objectLabel") or node.get("labels")
                                or node.get("x_opencti_labels"))
            common = dict(
                now=now, confidence=node.get("confidence", self.default_confidence),
                first_seen=node.get("created_at") or node.get("created"),
                last_seen=node.get("updated_at") or node.get("modified")
                or node.get("created_at") or node.get("created"),
                valid_from=node.get("valid_from"),
                valid_until=node.get("valid_until"), tags=labels,
                external_id=node.get("id") or node.get("standard_id"),
                revoked=node.get("revoked") is True,
                context=_safe_context(node, ("name", "indicator_types")))
            if node.get("pattern"):
                iocs = self._pattern_iocs(str(node["pattern"]))
                if not iocs:
                    result.reject(where, "pattern STIX sem IOC extraível")
                    continue
                for kind, value in iocs:
                    self._add(result, where, ioc_type=kind, value=value, **common)
            elif node_type in _SCO_TYPES and node.get("value"):
                self._add(result, where, ioc_type=_SCO_TYPES[node_type],
                          value=node["value"], **common)
            elif node_type == "file" and isinstance(node.get("hashes"), dict):
                emitted = False
                for hash_name, hash_value in node["hashes"].items():
                    kind = _STIX_HASH_PROP.get(str(hash_name).lower())
                    if kind:
                        emitted = True
                        self._add(result, where, ioc_type=kind,
                                  value=hash_value, **common)
                if not emitted:
                    result.skip(where, "file sem hash suportado")
            elif node_type in ("indicator", "") and node.get("value"):
                self._add(result, where, ioc_type="", value=node["value"], **common)
            else:
                result.skip(where, f"objeto de contexto/fora de escopo: {node_type or '?'}")
        return self._finish(result)


# -------------------------------------------------------------------- TAXII
class TaxiiConnector(OpenCTIConnector):
    """STIX/TAXII 2.1: envelope ``{id, more, next, objects[]}`` de uma
    coleção, ou bundle STIX solto. Só parse offline do payload já
    obtido — paginação (``more``/``next``) e coleta são do transporte
    injetado, nunca deste código. Sem ``confidence`` no indicador
    STIX, vale 50 (neutro), não o padrão do OpenCTI. Objetos de
    contexto (malware, relationship…) são ``skipped``.
    """

    name = "taxii"
    display_name = "STIX/TAXII"
    endpoint_path = "/taxii2/collections/objects/"
    method = "GET"
    auth_env_var = "TAXII_API_KEY"
    auth_header = "Authorization"
    default_confidence = 50.0

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Valida o envelope TAXII e delega o parse STIX à base."""
        if isinstance(payload, dict) and "objects" in payload and \
                not isinstance(payload["objects"], list):
            raise ConnectorError("TAXII: envelope sem lista 'objects'")
        if isinstance(payload, dict) and not (
                isinstance(payload.get("objects"), list)
                or payload.get("type") or payload.get("pattern")):
            raise ConnectorError(
                "TAXII: esperado envelope {objects: [...]} ou bundle STIX")
        return super().parse(payload, now=now)


# ----------------------------------------------------------------------- OTX
_OTX_TYPES = {"ipv4": "ipv4", "ipv6": "ipv6", "domain": "domain",
              "hostname": "domain", "url": "url", "email": "email",
              "cidr": "cidr", "filehash-md5": "md5",
              "filehash-sha1": "sha1", "filehash-sha256": "sha256",
              "filehash-sha512": "sha512"}


class OTXConnector(BaseConnector):
    """AlienVault OTX: pulses (``results[].indicators[]``).

    Pulse não traz score por IOC, então confiança fixa 70 (feed
    comunitário curado, sem reputação medida) e TTL padrão do tipo.
    Tipo fora de escopo (CVE, YARA, mutex...) é ``skipped``.
    """

    name = "otx"
    display_name = "AlienVault OTX"
    endpoint_path = "/api/v1/pulses/subscribed"
    auth_env_var = "OTX_API_KEY"
    auth_header = "X-OTX-API-KEY"
    default_confidence = 70.0

    def _pulses(self, payload: Any) -> list[dict[str, Any]]:
        """Extrai a lista de pulses das formas de payload OTX."""
        if isinstance(payload, list):
            return payload
        if not isinstance(payload, dict):
            raise ConnectorError("OTX: payload deve ser objeto ou lista")
        if isinstance(payload.get("results"), list):
            return payload["results"]
        if isinstance(payload.get("indicators"), list):
            return [payload]
        raise ConnectorError("OTX: forma de payload não reconhecida")

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Converte indicadores dos pulses OTX em IOCs normalizados."""
        now = aware(now) or utcnow()
        result = self._result()
        pulses = self._capped(self._pulses(payload), result)
        seen = 0
        for p_idx, pulse in enumerate(pulses):
            if not isinstance(pulse, dict):
                result.reject(f"pulse[{p_idx}]", "pulse não é objeto")
                continue
            pulse_tags = clean_tags(pulse.get("tags"))
            for i_idx, ind in enumerate(_as_list(pulse.get("indicators"))):
                seen += 1
                if seen > MAX_ITEMS_PER_PAYLOAD:
                    result.reject("payload", "itens acima do teto; excedente ignorado")
                    return self._finish(result)
                where = f"pulse[{p_idx}].indicator[{i_idx}]"
                if not isinstance(ind, dict):
                    result.reject(where, "indicador não é objeto")
                    continue
                raw_type = str(ind.get("type") or "").strip().lower()
                if raw_type not in _OTX_TYPES:
                    result.skip(where, f"tipo OTX fora de escopo: {raw_type or '?'}")
                    continue
                if ind.get("is_active") in (0, False):
                    result.skip(where, "indicador inativo no pulse")
                    continue
                self._add(
                    result, where, ioc_type=_OTX_TYPES[raw_type],
                    value=ind.get("indicator"), confidence=self.default_confidence,
                    now=now, first_seen=ind.get("created") or pulse.get("created"),
                    last_seen=pulse.get("modified") or ind.get("created"),
                    tags=pulse_tags, external_id=pulse.get("id"),
                    context=_safe_context(pulse, ("name", "TLP")))
        return self._finish(result)


# ----------------------------------------------------------------- AbuseIPDB
class AbuseIPDBConnector(BaseConnector):
    """AbuseIPDB ``check`` (objeto) e ``blacklist`` (lista) em ``data``.

    Confiança = ``abuseConfidenceScore`` direto (é reputação medida,
    não opinião de feed). TTL curto de 7 dias: reputação de IP muda
    rápido e IOC velho aqui gera falso positivo. IP em allowlist
    (``isWhitelisted``) e score abaixo de ``min_score`` são
    ``skipped`` — nunca viram IOC. O campo ``domain`` é só contexto
    (pode ser hospedagem legítima), não vira IOC de domínio.
    """

    name = "abuseipdb"
    display_name = "AbuseIPDB"
    endpoint_path = "/api/v2/blacklist"
    auth_env_var = "ABUSEIPDB_API_KEY"
    auth_header = "Key"
    ttl_days = 7.0

    def __init__(self, config: ConnectorConfig | None = None,
                 min_score: float = 25.0) -> None:
        """Define o score mínimo aceito (0–100) além da config base."""
        super().__init__(config)
        if not (0 <= min_score <= 100):
            raise ConnectorError("min_score fora de 0-100")
        self.min_score = float(min_score)

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Converte reputação AbuseIPDB em IOCs de IP (TTL curto)."""
        now = aware(now) or utcnow()
        if not isinstance(payload, dict) or "data" not in payload:
            raise ConnectorError("AbuseIPDB: payload sem campo 'data'")
        result = self._result()
        for idx, item in enumerate(self._capped(_as_list(payload["data"]), result)):
            where = f"data[{idx}]"
            if not isinstance(item, dict):
                result.reject(where, "item não é objeto")
                continue
            if item.get("isWhitelisted") is True:
                result.skip(where, "IP em allowlist do AbuseIPDB")
                continue
            score = item.get("abuseConfidenceScore")
            try:
                score_value = float(score) if score is not None else None
            except (TypeError, ValueError):
                score_value = None
            if score_value is not None and score_value < self.min_score:
                result.skip(where, f"score {score_value:g} abaixo do mínimo {self.min_score:g}")
                continue
            self._add(
                result, where, ioc_type="ip", value=item.get("ipAddress"),
                confidence=score, now=now,
                first_seen=item.get("lastReportedAt") or now,
                last_seen=item.get("lastReportedAt") or now,
                ttl_days=self.ttl_days, tags=["abuseipdb", "reputation"],
                context=_safe_context(item, ("countryCode", "usageType",
                                             "domain", "totalReports",
                                             "numDistinctUsers")))
        return self._finish(result)


# ------------------------------------------------------------------- URLhaus
class URLhausConnector(BaseConnector):
    """URLhaus (abuse.ch): ``urls[]`` recentes / consulta de URL.

    URL ``online`` vale 90 com TTL de 14 dias; ``offline`` cai para
    55/7 dias (ainda útil para caça retroativa, fraco para bloqueio);
    status desconhecido fica no meio (70/14). ``query_status`` de
    ``no_results`` é vazio válido, não erro.
    """

    name = "urlhaus"
    display_name = "URLhaus"
    endpoint_path = "/v1/urls/recent/"
    method = "POST"
    auth_env_var = "ABUSE_CH_AUTH_KEY"
    auth_header = "Auth-Key"

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Converte URLs do URLhaus em IOCs, conforme o status."""
        now = aware(now) or utcnow()
        if not isinstance(payload, dict):
            raise ConnectorError("URLhaus: payload deve ser objeto")
        result = self._result()
        if not _check_query_status(payload, self.name):
            return result
        items = payload.get("urls")
        if items is None and payload.get("url"):
            items = [payload]
        if not isinstance(items, list):
            raise ConnectorError("URLhaus: payload sem lista 'urls'")
        for idx, item in enumerate(self._capped(items, result)):
            where = f"urls[{idx}]"
            if not isinstance(item, dict):
                result.reject(where, "item não é objeto")
                continue
            status = str(item.get("url_status") or "").strip().lower()
            confidence, ttl = {"online": (90.0, 14.0),
                               "offline": (55.0, 7.0)}.get(status, (70.0, 14.0))
            tags = clean_tags(item.get("tags"))
            if item.get("threat"):
                tags = clean_tags(tags + [str(item["threat"])])
            self._add(
                result, where, ioc_type="url", value=item.get("url"),
                confidence=confidence, now=now,
                first_seen=item.get("date_added") or now,
                last_seen=item.get("date_added") or now, ttl_days=ttl,
                tags=tags, external_id=item.get("id"),
                context=_safe_context(item, ("threat", "url_status", "reporter")))
        return self._finish(result)


# -------------------------------------------------------------- MalwareBazaar
class MalwareBazaarConnector(BaseConnector):
    """MalwareBazaar (abuse.ch): amostras recentes em ``data[]``.

    Emite um IOC por hash presente (sha256/sha1/md5) — o mesmo
    arquivo é achável por qualquer hash que o sensor tiver. Amostra
    com assinatura de família vale 95; sem assinatura, 85. TTL é o
    padrão de hash (365 dias): hash não "muda de dono" como IP.
    """

    name = "malwarebazaar"
    display_name = "MalwareBazaar"
    endpoint_path = "/api/v1/"
    method = "POST"
    auth_env_var = "ABUSE_CH_AUTH_KEY"
    auth_header = "Auth-Key"

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Emite um IOC por hash de cada amostra do MalwareBazaar."""
        now = aware(now) or utcnow()
        if not isinstance(payload, dict):
            raise ConnectorError("MalwareBazaar: payload deve ser objeto")
        result = self._result()
        if not _check_query_status(payload, self.name):
            return result
        items = payload.get("data")
        if not isinstance(items, list):
            raise ConnectorError("MalwareBazaar: payload sem lista 'data'")
        for idx, item in enumerate(self._capped(items, result)):
            where = f"data[{idx}]"
            if not isinstance(item, dict):
                result.reject(where, "item não é objeto")
                continue
            signature = item.get("signature")
            confidence = 95.0 if signature else 85.0
            tags = clean_tags(item.get("tags"))
            if signature:
                tags = clean_tags(tags + [f"family:{signature}"])
            emitted = False
            for kind, field_name in (("sha256", "sha256_hash"),
                                     ("sha1", "sha1_hash"),
                                     ("md5", "md5_hash")):
                if item.get(field_name):
                    emitted = True
                    self._add(
                        result, f"{where}.{field_name}", ioc_type=kind,
                        value=item[field_name], confidence=confidence, now=now,
                        first_seen=item.get("first_seen") or now,
                        last_seen=item.get("last_seen") or item.get("first_seen") or now,
                        tags=tags, external_id=item.get("sha256_hash"),
                        context=_safe_context(item, ("file_type", "signature",
                                                     "file_name")))
            if not emitted:
                result.reject(where, "amostra sem nenhum hash")
        return self._finish(result)


# ------------------------------------------------------------------ ThreatFox
class ThreatFoxConnector(BaseConnector):
    """ThreatFox (abuse.ch): IOCs recentes em ``data[]``.

    Confiança = ``confidence_level`` direto. ``ip:port`` perde a
    porta (IOC é o IP; porta vai para contexto) com validação de
    faixa — porta inválida manda o item para quarentena em vez de
    aceitar IP truncado em silêncio.
    """

    name = "threatfox"
    display_name = "ThreatFox"
    endpoint_path = "/api/v1/"
    method = "POST"
    auth_env_var = "ABUSE_CH_AUTH_KEY"
    auth_header = "Auth-Key"
    default_confidence = 70.0

    @staticmethod
    def _split_ip_port(value: str) -> tuple[str, int | None]:
        """Separa host e porta validada de um IOC ip:port."""
        text = value.strip()
        if text.startswith("["):  # [IPv6]:porta
            host, sep, port = text[1:].partition("]:")
            if not sep:
                raise ConnectorError(f"ip:port inválido: {value!r}")
        else:
            host, sep, port = text.rpartition(":")
            if not sep or not host:
                raise ConnectorError(f"ip:port inválido: {value!r}")
        try:
            port_num = int(port)
        except ValueError:
            raise ConnectorError(f"porta inválida em ip:port: {value!r}") from None
        if not (1 <= port_num <= 65535):
            raise ConnectorError(f"porta fora de 1-65535: {value!r}")
        return host, port_num

    def parse(self, payload: Any, now: datetime | None = None) -> ConnectorResult:
        """Converte IOCs do ThreatFox, tratando ip:port à parte."""
        now = aware(now) or utcnow()
        if not isinstance(payload, dict):
            raise ConnectorError("ThreatFox: payload deve ser objeto")
        result = self._result()
        if not _check_query_status(payload, self.name):
            return result
        items = payload.get("data")
        if not isinstance(items, list):
            raise ConnectorError("ThreatFox: payload sem lista 'data'")
        type_map = {"domain": "domain", "url": "url", "md5_hash": "md5",
                    "sha1_hash": "sha1", "sha256_hash": "sha256",
                    "email": "email"}
        for idx, item in enumerate(self._capped(items, result)):
            where = f"data[{idx}]"
            if not isinstance(item, dict):
                result.reject(where, "item não é objeto")
                continue
            raw_type = str(item.get("ioc_type") or "").strip().lower()
            value = item.get("ioc")
            context = _safe_context(item, ("threat_type", "malware_printable",
                                           "malware", "reporter"))
            if raw_type == "ip:port":
                try:
                    value, port = self._split_ip_port(str(value or ""))
                except ConnectorError as exc:
                    result.reject(where, str(exc))
                    continue
                context["port"] = port
                kind = "ip"
            elif raw_type in type_map:
                kind = type_map[raw_type]
            else:
                result.skip(where, f"tipo ThreatFox fora de escopo: {raw_type or '?'}")
                continue
            tags = clean_tags(item.get("tags"))
            extra = [str(item[k]) for k in ("threat_type", "malware_printable")
                     if item.get(k)]
            tags = clean_tags(tags + extra)
            self._add(
                result, where, ioc_type=kind, value=value,
                confidence=item.get("confidence_level", self.default_confidence),
                now=now, first_seen=item.get("first_seen") or now,
                last_seen=item.get("last_seen") or item.get("first_seen") or now,
                tags=tags, external_id=item.get("id"), context=context)
        return self._finish(result)


# ------------------------------------------------------------------ registro
CONNECTORS: dict[str, type[BaseConnector]] = {
    cls.name: cls for cls in (MISPConnector, OpenCTIConnector, TaxiiConnector,
                              OTXConnector,
                              AbuseIPDBConnector, URLhausConnector,
                              MalwareBazaarConnector, ThreatFoxConnector)
}


def get_connector(name: str, config: ConnectorConfig | None = None) -> BaseConnector:
    """Instancia o conector pelo nome; desconhecido é erro."""
    try:
        cls = CONNECTORS[name.strip().lower()]
    except (KeyError, AttributeError):
        raise ConnectorError(
            f"conector CTI desconhecido: {name!r} "
            f"(conhecidos: {', '.join(sorted(CONNECTORS))})") from None
    return cls(config)


def parse_payload(provider: str, payload: Any,
                  now: datetime | None = None) -> ConnectorResult:
    """Atalho: parse do payload pelo conector do provedor."""
    return get_connector(provider).parse(payload, now=now)


def aggregate_results(results: Iterable[ConnectorResult],
                      provider: str = "all") -> ConnectorResult:
    """Agrega resultados com dedupe entre provedores (confiança funde)."""
    merged = ConnectorResult(provider=provider)
    all_iocs: list[NormalizedIOC] = []
    for result in results:
        all_iocs.extend(result.iocs)
        merged.rejected += result.rejected
        merged.skipped += result.skipped
        for error in result.errors:
            if len(merged.errors) < 100:
                merged.errors.append({"provider": result.provider, **error})
    merged.iocs = dedupe_iocs(all_iocs)
    return merged


def fetch_all_mock(now: datetime | None = None,
                   providers: Iterable[str] | None = None) -> ConnectorResult:
    """Roda todos os conectores contra as fixtures e agrega com dedupe.

    É o caminho de demo/teste: zero rede, zero chave, dado inventado.
    """
    now = aware(now) or utcnow()
    names = list(providers) if providers is not None else sorted(CONNECTORS)
    transport = MockTransport(now)
    return aggregate_results(
        [get_connector(name).fetch(transport, now=now) for name in names],
        provider="all-mock")


def ingest_into_store(result: ConnectorResult, store: Any,
                      now: datetime | None = None) -> int:
    """Ingere no ``IndicatorStore`` do núcleo preservando a confiança
    por fonte (um registro por fonte, para a fusão do store bater com
    a daqui). Devolve quantos IOCs foram entregues. Duck-typing: o
    store só precisa de ``add_record(record, source=..., now=...)``.
    """
    now = aware(now) or utcnow()
    delivered = 0
    for ioc in result.iocs:
        base = {k: v for k, v in ioc.to_record().items()
                if k not in ("confidence_by_source", "sources")}
        if not ioc.confidence_by_source:
            store.add_record(base, source="cti", now=now)
        for source, confidence in sorted(ioc.confidence_by_source.items()):
            record = dict(base, confidence=confidence, source=source)
            store.add_record(record, source=source, now=now)
        delivered += 1
    return delivered
