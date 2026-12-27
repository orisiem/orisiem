"""API programática do ORI SIEM (camada original sobre o núcleo CTI).

Quatro operações, todas offline e somente com a biblioteca padrão:

- importar IOCs de arquivos/texto JSON, JSONL ou CSV;
- enriquecer um alerta JSON com os IOCs que casam com ele;
- calcular um score de risco explicável (0–100) para o alerta;
- listar os feeds (fontes) presentes nos IOCs carregados.

A validação/normalização de IOC (tipos, defang, expiração, dedupe,
allowlist) é reaproveitada de :mod:`siem_soar.cti`; esta camada não
duplica essas regras, só organiza entrada/saída em dicts JSON-prontos.
Nenhuma rede: caminho ``http(s)://`` é recusado, como no núcleo.
Sem dados reais: fixtures sintéticas vivem em :mod:`.fixtures`.
Licença proposta Apache-2.0.
"""
from __future__ import annotations

import copy
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from siem_soar.cti import CtiError, IndicatorStore
from siem_soar.tenancy import TenancyError, normalize_tenant_id

__all__ = [
    "ApiError", "OriApi", "Score", "calcular_score", "enriquecer_alerta",
    "listar_feeds", "parse_momento", "VERSAO_API",
]

VERSAO_API = "0.1.0"
_URL_RE = re.compile(r"(?i)^https?://")
_FORMATOS_ENTRADA = ("auto", "json", "jsonl", "csv")


class ApiError(ValueError):
    """Erro de entrada/uso da API (arquivo, formato, alerta inválido)."""


# --------------------------------------------------------------------- tempo
def parse_momento(value: Any) -> datetime | None:
    """ISO-8601 (com ``Z``) ou epoch → datetime ciente de fuso (UTC).

    ``None``/vazio → ``None``; valor inválido levanta :class:`ApiError`
    (nunca substitui silenciosamente por "agora", para o chamador
    perceber relógio errado em vez de match/expiração errados).
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if isinstance(value, float) and not math.isfinite(value):
            raise ApiError(f"momento epoch inválido: {value!r}")
        ts = value / 1000.0 if value > 10_000_000_000 else float(value)
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ApiError(f"momento epoch fora do intervalo: "
                           f"{value!r}") from exc
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise ApiError(f"momento ISO-8601 inválido: {value!r}") from exc
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    raise ApiError(f"momento inválido: {type(value).__name__}")


def _agora_ou(value: Any) -> datetime:
    """Momento informado normalizado, ou o relógio atual em UTC."""
    return parse_momento(value) or datetime.now(timezone.utc)


# --------------------------------------------------------------------- score
# Base por severidade declarada do alerta (EN do núcleo + aliases PT).
_SEVERIDADE_BASE = {
    "informational": 5.0, "informativo": 5.0, "info": 5.0,
    "low": 10.0, "baixa": 10.0, "baixo": 10.0,
    "medium": 25.0, "media": 25.0, "média": 25.0, "medio": 25.0,
    "high": 45.0, "alta": 45.0, "alto": 45.0,
    "critical": 65.0, "critica": 65.0, "crítica": 65.0, "critico": 65.0,
}
_SEVERIDADE_DESCONHECIDA = 15.0   # base neutra, declarada na explicação
_PESO_IOC = 0.25                  # confiança efetiva do match mais forte
_TETO_CORROBORACAO = 10.0
_TETO_CONTEXTO = 8.0
_CRITICIDADE_ATIVO = {"critical": 5.0, "critica": 5.0, "crítica": 5.0,
                      "high": 4.0, "alta": 4.0, "medium": 2.0,
                      "media": 2.0, "média": 2.0}


def _faixa(score: float) -> str:
    """Faixa de severidade correspondente ao score 0–100."""
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "informational"


@dataclass
class Score:
    """Score 0–100 com os componentes que o formaram (auditável)."""

    score: float
    faixa: str
    componentes: dict[str, float]
    explicacao: list[str] = field(default_factory=list)
    matches_considerados: int = 0
    feeds: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o score em dict pronto para JSON (cópias das listas)."""
        return {
            "score": self.score,
            "faixa": self.faixa,
            "componentes": dict(self.componentes),
            "explicacao": list(self.explicacao),
            "matches_considerados": self.matches_considerados,
            "feeds": list(self.feeds),
        }


def _match_dict(match: Any) -> dict[str, Any]:
    """Normaliza um match (objeto com to_dict ou dict) para dict."""
    if hasattr(match, "to_dict"):
        return dict(match.to_dict())
    if isinstance(match, dict):
        return dict(match)
    raise ApiError(f"match inválido: {type(match).__name__}")


def _confianca_match(match: dict[str, Any]) -> float:
    """Confiança efetiva do match em 0–100 (fração ≤1 vira %)."""
    raw = match.get("effective_confidence", match.get("confidence", 0))
    if isinstance(raw, bool):
        return 0.0
    try:
        conf = float(raw)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(conf):   # NaN/inf não viram confiança máxima
        return 0.0
    if 0 < conf <= 1:            # mesma convenção do CTI: fração → %
        conf *= 100.0
    return max(0.0, min(100.0, conf))


def _feeds_do_match(match: dict[str, Any]) -> list[str]:
    """Feeds de um match: lista, ou string única (nunca por caractere)."""
    raw = match.get("sources") or match.get("feeds") or []
    if isinstance(raw, str):
        raw = [raw]
    elif not isinstance(raw, (list, tuple, set)):
        return []
    return [str(f).strip() for f in raw if str(f).strip()]


def _matches_embutidos(alerta: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Matches já gravados num alerta enriquecido (``ori.matches``)."""
    ori = alerta.get("ori")
    if isinstance(ori, dict) and isinstance(ori.get("matches"), list):
        return [_match_dict(m) for m in ori["matches"]]
    if isinstance(alerta.get("matches"), list):
        return [_match_dict(m) for m in alerta["matches"]]
    return None


def _campos_alerta(alerta: dict[str, Any]) -> dict[str, Any]:
    """Campos planos p/ match/contexto: topo + event/context/fields.

    Um ``Alert.to_dict()`` do núcleo guarda ``source.ip`` dentro de
    ``context``; sem achatar isso, o enriquecimento não casaria nada.
    O contêiner aninhado vence o topo (é o contexto do evento).
    """
    campos = {k: v for k, v in alerta.items()
              if k not in ("ori", "event", "context", "fields",
                           "group_key", "evento", "contexto")}
    for chave in ("evento", "event", "contexto", "context",
                  "fields", "group_key"):
        nested = alerta.get(chave)
        if isinstance(nested, dict):
            campos.update(nested)
    return campos


def _verdadeiro(value: Any) -> bool:
    """Interpreta valores booleanos comuns (True/1/true/yes/sim)."""
    return value is True or value == 1 or (
        isinstance(value, str)
        and value.strip().lower() in ("true", "1", "yes", "sim"))


def _componente_contexto(campos: dict[str, Any]) -> tuple[float, list[str]]:
    """Pontos de contexto do alerta (ativo, privilégio, desfecho), com teto."""
    pontos, notas = 0.0, []
    criticidade = next((campos[k] for k in (
        "asset.criticality", "asset_criticality", "ativo.criticidade",
        "criticidade_ativo") if campos.get(k) not in (None, "")), None)
    ganho = _CRITICIDADE_ATIVO.get(str(criticidade).strip().lower(), 0.0)
    if ganho:
        pontos += ganho
        notas.append(f"ativo com criticidade {criticidade}: +{ganho:g}")
    if any(_verdadeiro(campos.get(k)) for k in (
            "user.privileged", "usuario_privilegiado", "privileged")):
        pontos += 3.0
        notas.append("usuário privilegiado: +3")
    outcome = str(campos.get("event.outcome")
                  or campos.get("resultado") or "").strip().lower()
    if outcome in ("success", "sucesso"):
        pontos += 2.0
        notas.append("desfecho de sucesso do evento: +2")
    # Ponte vuln -> alerta: exploração conhecida/provável é contexto,
    # nunca substitui a severidade declarada/CVSS (ver calcular_score).
    if _verdadeiro(campos.get("kev")):
        pontos += 5.0
        notas.append("vulnerabilidade no CISA KEV (explorada): +5")
    try:
        epss = float(campos.get("epss_score"))
    except (TypeError, ValueError):
        epss = 0.0
    if math.isfinite(epss) and epss >= 0.5:
        pontos += 3.0
        notas.append(f"EPSS alto ({epss:g}): +3")
    return min(_TETO_CONTEXTO, pontos), notas


def _severidade_declarada(alerta: dict[str, Any]) -> tuple[Any, str]:
    """Severidade do alerta ou, na falta, a do registro de vuln.

    Aceita ``severity``/``severidade``/``nivel`` e, como ponte de
    integração, ``cvss_severity`` ou ``cvss_score`` numérico (faixas
    CVSS: 0 none, <4 low, <7 medium, <9 high, ≥9 critical) de um
    ``VulnerabilityRecord.to_dict()`` cru — sem isso um CVSS 9.8/KEV
    caía na base neutra/informational. Devolve (valor, origem).
    """
    for chave in ("severity", "severidade", "nivel"):
        if alerta.get(chave) not in (None, ""):
            return alerta[chave], chave
    if alerta.get("cvss_severity") not in (None, ""):
        return alerta["cvss_severity"], "cvss_severity"
    raw = alerta.get("cvss_score")
    if isinstance(raw, bool):
        return None, ""
    try:
        cvss = float(raw)
    except (TypeError, ValueError):
        return None, ""
    if not math.isfinite(cvss) or not 0 <= cvss <= 10:
        return None, ""
    faixa = ("informational" if cvss == 0 else "low" if cvss < 4 else
             "medium" if cvss < 7 else "high" if cvss < 9 else "critical")
    return faixa, f"cvss_score {cvss:g}"


def calcular_score(alerta: dict[str, Any],
                   matches: Iterable[Any] | None = None) -> dict[str, Any]:
    """Score explicável 0–100 de um alerta (função pura, sem IOC store).

    Componentes (soma com teto 100, nunca negativos):

    - ``severidade_base``: informational 5, low 10, medium 25,
      high 45, critical 65 (aliases PT aceitos; ausente/desconhecida
      usa base neutra 15, declarada na explicação);
    - ``ioc``: 25% da confiança efetiva do match mais forte (máx. 25);
    - ``corroboracao``: feeds distintos além do 1º (+3 cada, máx. 6)
      e tipos de IOC distintos além do 1º (+2 cada, máx. 4);
    - ``contexto``: criticidade do ativo, usuário privilegiado e
      desfecho de sucesso, quando presentes (máx. 8).

    Sem ``matches``, reaproveita ``ori.matches`` de um alerta já
    enriquecido. Faixas: <20 informational, <40 low, <65 medium,
    <85 high, ≥85 critical. Mais evidência nunca reduz o score.
    """
    if not isinstance(alerta, dict):
        raise ApiError(f"alerta deve ser objeto JSON, não "
                       f"{type(alerta).__name__}")
    if matches is None:
        lista = _matches_embutidos(alerta) or []
    else:
        lista = [_match_dict(m) for m in matches]

    explicacao: list[str] = []
    severidade, origem = _severidade_declarada(alerta)
    base = _SEVERIDADE_BASE.get(str(severidade).strip().lower()) \
        if severidade not in (None, "") else None
    if base is None:
        base = _SEVERIDADE_DESCONHECIDA
        explicacao.append(
            f"severidade ausente/desconhecida ({severidade!r}): "
            f"base neutra {base:g}")
    elif origem in ("severity", "severidade", "nivel"):
        explicacao.append(f"severidade {severidade}: base {base:g}")
    else:
        explicacao.append(f"severidade {severidade} (via {origem}): "
                          f"base {base:g}")

    confiancas = [_confianca_match(m) for m in lista]
    ioc = round(max(confiancas, default=0.0) * _PESO_IOC, 2)
    if lista:
        explicacao.append(
            f"IOC mais forte com confiança efetiva "
            f"{max(confiancas):g}/100: +{ioc:g}")
    else:
        explicacao.append("nenhum IOC casado: +0")

    feeds = sorted({f for m in lista for f in _feeds_do_match(m)})
    tipos = {str(m.get("type")) for m in lista if m.get("type")}
    corroboracao = min(_TETO_CORROBORACAO,
                       min(6.0, max(0, len(feeds) - 1) * 3.0)
                       + min(4.0, max(0, len(tipos) - 1) * 2.0))
    if corroboracao:
        explicacao.append(
            f"corroboração ({len(feeds)} feed(s), {len(tipos)} tipo(s) "
            f"de IOC): +{corroboracao:g}")

    contexto, notas = _componente_contexto(_campos_alerta(alerta))
    explicacao.extend(notas)

    componentes = {"severidade_base": base, "ioc": ioc,
                   "corroboracao": corroboracao, "contexto": contexto}
    total = round(max(0.0, min(100.0, sum(componentes.values()))), 1)
    return Score(score=total, faixa=_faixa(total), componentes=componentes,
                 explicacao=explicacao, matches_considerados=len(lista),
                 feeds=feeds).to_dict()


# ------------------------------------------------- importação multi-fonte
def _expandir_registro_fontes(record: Any) -> list[Any]:
    """Um registro multi-fonte → um por fonte (dedupe funde na store).

    Pontes de integração que emitem várias fontes num registro só:
    ``exportar_indicadores()``/``Indicator.to_dict()``
    (``confidence_by_source`` + ``sources``) e
    ``NormalizedIOC.to_record()`` dos conectores CTI
    (``source="misp+opencti"``). Sem expandir, a reimportação criava
    feed fictício com ``+`` ou perdia as fontes p/ a fonte padrão.
    A confiança por fonte é preservada quando informada.
    """
    if not isinstance(record, dict):
        return [record]
    por_fonte = record.get("confidence_by_source")
    if isinstance(por_fonte, dict) and por_fonte:
        base = {k: v for k, v in record.items()
                if k not in ("confidence_by_source", "sources")}
        return [{**base, "source": str(fonte), "confidence": conf}
                for fonte, conf in sorted(por_fonte.items(),
                                          key=lambda kv: str(kv[0]))
                if str(fonte).strip()]
    fontes = record.get("sources")
    if isinstance(fontes, (list, tuple)):
        nomes = [str(f).strip() for f in fontes if str(f).strip()]
        if len(nomes) > 1:
            base = {k: v for k, v in record.items() if k != "sources"}
            return [{**base, "source": nome} for nome in nomes]
        if len(nomes) == 1 and not (record.get("source")
                                    or record.get("feed")):
            return [{**record, "source": nomes[0]}]
    for chave in ("source", "feed", "provider"):
        valor = record.get(chave)
        if isinstance(valor, str) and "+" in valor:
            nomes = [p.strip() for p in valor.split("+") if p.strip()]
            if len(nomes) > 1:
                return [{**record, chave: nome} for nome in nomes]
    return [record]


def _expandir_fontes_json(texto: str) -> str:
    """Expande registros multi-fonte de JSON/JSONL; resto intacto.

    Texto que não parseia como JSON nem JSONL volta como veio, para a
    quarentena do núcleo contar o erro do mesmo jeito de sempre.
    """
    try:
        dados = json.loads(texto)
    except json.JSONDecodeError:
        linhas, mudou = [], False
        for linha in texto.splitlines():
            if not linha.strip():
                continue
            try:
                registro = json.loads(linha)
            except json.JSONDecodeError:
                linhas.append(linha)      # linha ruim: quarentena conta
                continue
            expandidos = _expandir_registro_fontes(registro)
            mudou = (mudou or len(expandidos) > 1
                     or expandidos[0] is not registro)
            linhas.extend(json.dumps(r, ensure_ascii=False)
                          for r in expandidos)
        return "\n".join(linhas) if mudou else texto
    if isinstance(dados, list):
        registros, envolver = dados, None
    elif isinstance(dados, dict):
        chave = next((k for k in ("objects", "indicators", "iocs",
                                  "data", "items", "results")
                      if isinstance(dados.get(k), list)), None)
        registros = dados[chave] if chave else [dados]
        envolver = chave
    else:
        return texto
    expandidos = [r for registro in registros
                  for r in _expandir_registro_fontes(registro)]
    if len(expandidos) == len(registros) and all(
            novo is velho for novo, velho in zip(expandidos, registros)):
        return texto
    if envolver:
        return json.dumps({**dados, envolver: expandidos},
                          ensure_ascii=False)
    return json.dumps(expandidos, ensure_ascii=False)


# ----------------------------------------------------------------------- API
class OriApi:
    """Fachada com estado: um :class:`IndicatorStore` + as 4 operações."""

    def __init__(self, *, min_confianca: float = 50.0,
                 store: IndicatorStore | None = None,
                 tenant_id: str | None = None,
                 environment: str = "prod") -> None:
        """Usa a store dada ou cria uma com a confiança mínima informada.

        Com ``tenant_id``, a instância fica presa ao cliente/ambiente:
        alerta ou IOC marcado com outro tenant é recusado (nunca
        enriquecido com IOCs de outro cliente) e a saída é carimbada.
        Sem tenant = modo local single-tenant (compatibilidade).
        """
        try:
            self.tenant_id = (normalize_tenant_id(tenant_id)
                              if tenant_id else None)
            self.environment = (normalize_tenant_id(environment)
                                if self.tenant_id else None)
        except TenancyError as exc:
            raise ApiError(str(exc)) from exc
        if store is not None:
            self.store = store
            return
        try:
            self.store = IndicatorStore(min_confidence=min_confianca)
        except CtiError as exc:
            raise ApiError(str(exc)) from exc

    def _conferir_escopo(self, registro: dict[str, Any],
                         rotulo: str = "registro") -> None:
        """Recusa registro marcado com outro tenant/ambiente."""
        if not self.tenant_id:
            return
        campos = _campos_alerta(registro) if rotulo == "alerta" else registro
        for chave, esperado in (("tenant_id", self.tenant_id),
                                ("ori.tenant_id", self.tenant_id),
                                ("environment", self.environment),
                                ("ori.environment", self.environment)):
            valor = campos.get(chave)
            if valor not in (None, "") and str(valor) != esperado:
                raise ApiError(
                    f"{rotulo} de outro escopo ({chave}={valor!r}) "
                    f"recusado em {self.tenant_id}/{self.environment} "
                    "(isolamento cross-tenant)")

    def _conferir_texto_ioc(self, texto: str, formato: str) -> None:
        """IOC marcado com outro tenant não entra na store do cliente."""
        if not self.tenant_id:
            return
        registros: list[Any] = []
        if formato in ("json", "jsonl"):
            try:
                dados = json.loads(texto)
                registros = dados if isinstance(dados, list) else [dados]
            except ValueError:
                for linha in texto.splitlines():
                    try:
                        registros.append(json.loads(linha))
                    except ValueError:
                        continue
        else:  # csv: só colunas de escopo importam aqui
            linhas = [ln for ln in texto.splitlines() if ln.strip()]
            if linhas:
                cabecalho = [c.strip() for c in linhas[0].split(",")]
                for linha in linhas[1:]:
                    valores = linha.split(",")
                    registros.append(dict(zip(cabecalho, valores)))
        pendentes = list(registros)
        while pendentes:
            item = pendentes.pop()
            if isinstance(item, dict):
                self._conferir_escopo(item, "IOC")
                pendentes.extend(v for v in item.values()
                                 if isinstance(v, (dict, list)))
            elif isinstance(item, list):
                pendentes.extend(item)

    # ---------------------------------------------------------- importar
    @staticmethod
    def _detectar_formato(texto: str, nome: str = "") -> str:
        """Infere csv/json/jsonl pela extensão ou pelo início do texto."""
        sufixo = Path(nome).suffix.lower()
        if sufixo == ".csv":
            return "csv"
        if sufixo == ".jsonl":
            return "jsonl"
        if sufixo in (".json", ".stix"):
            return "json"
        return "json" if texto.lstrip("\ufeff \t\r\n").startswith(
            ("{", "[")) else "csv"

    def _ingerir_texto(self, texto: str, *, formato: str, fonte: str,
                       agora: datetime, nome: str = "") -> dict[str, Any]:
        """Ingere o texto na store e devolve formato + contadores."""
        if not isinstance(texto, str):
            raise ApiError("entrada de IOC deve ser texto, não "
                           f"{type(texto).__name__}")
        texto = texto.lstrip("\ufeff")   # BOM UTF-8 (exportação Windows)
        if not texto.strip():
            raise ApiError("entrada de IOC vazia")
        if formato == "auto":
            formato = self._detectar_formato(texto, nome or fonte)
        self._conferir_texto_ioc(texto, formato)
        try:
            if formato in ("json", "jsonl"):
                resultado = self.store.ingest_json(
                    _expandir_fontes_json(texto), source=fonte, now=agora)
            else:
                resultado = self.store.ingest_csv(
                    texto, source=fonte, now=agora)
        except CtiError as exc:
            raise ApiError(str(exc)) from exc
        return {"formato": formato, **resultado.to_dict()}

    def importar_texto(self, texto: str, *, formato: str = "auto",
                       fonte: str = "entrada", nome: str = "stdin",
                       agora: Any = None) -> dict[str, Any]:
        """Importa IOCs de texto JSON/JSONL/CSV já em memória."""
        if formato not in _FORMATOS_ENTRADA:
            raise ApiError(f"formato de entrada inválido: {formato!r} "
                           f"(use {'/'.join(_FORMATOS_ENTRADA)})")
        entrada = self._ingerir_texto(
            texto, formato=formato, fonte=fonte or nome, nome=nome,
            agora=_agora_ou(agora))
        return self.resumo_importacao([{"arquivo": nome, **entrada}])

    def importar_arquivos(self, arquivos: Iterable[str | Path], *,
                          fonte_padrao: str | None = None,
                          formato_entrada: str = "auto",
                          agora: Any = None) -> dict[str, Any]:
        """Importa IOCs de arquivos locais JSON/JSONL/CSV (sem rede).

        ``fonte_padrao`` só nomeia registros sem ``source``/``feed``
        próprio. Registro inválido é contado em ``rejected`` com o
        motivo, sem derrubar a importação inteira (quarentena do CTI).
        """
        if formato_entrada not in _FORMATOS_ENTRADA:
            raise ApiError(f"formato de entrada inválido: "
                           f"{formato_entrada!r}")
        momento = _agora_ou(agora)
        entradas: list[dict[str, Any]] = []
        for arquivo in arquivos:
            caminho = str(arquivo)
            if _URL_RE.match(caminho):
                raise ApiError("importação offline: URL não é aceita "
                               f"({caminho})")
            if caminho == "-":
                raise ApiError("'-' (stdin) é tratado pela CLI; na API "
                               "use importar_texto()")
            path = Path(caminho)
            if not path.is_file():
                raise ApiError(f"arquivo de IOC não encontrado: {caminho}")
            try:
                # utf-8-sig: BOM de exportação Windows não rejeita o
                # 1º registro; caminho único p/ auto e formato forçado
                # (rótulo jsonl e expansão multi-fonte valem nos dois).
                entrada = self._ingerir_texto(
                    path.read_text(encoding="utf-8-sig"),
                    formato=formato_entrada, nome=caminho,
                    fonte=fonte_padrao or path.name, agora=momento)
            except (CtiError, OSError, UnicodeDecodeError) as exc:
                raise ApiError(f"{caminho}: {exc}") from exc
            entradas.append({"arquivo": caminho, **entrada})
        if not entradas:
            raise ApiError("nenhum arquivo de IOC informado")
        return self.resumo_importacao(entradas)

    def resumo_importacao(self, entradas: list[dict[str, Any]]
                           ) -> dict[str, Any]:
        """Agrega entradas de importação e o estado final da store."""
        return {
            "tenant_id": self.tenant_id, "environment": self.environment,
            "arquivos": entradas,
            "aceitos": sum(e["accepted"] for e in entradas),
            "fundidos": sum(e["merged"] for e in entradas),
            "rejeitados": sum(e["rejected"] for e in entradas),
            "total_registros": sum(e["total"] for e in entradas),
            "total_indicadores": len(self.store),
            "fontes": sorted({fonte for ind in self.store.all()
                               for fonte in ind.sources}),
            "indicadores": [ind.to_dict() for ind in self.store.all()],
        }

    def exportar_indicadores(self) -> list[dict[str, Any]]:
        """IOCs normalizados/deduplicados, prontos p/ gravar em JSON."""
        return [ind.to_dict() for ind in self.store.all()]

    # -------------------------------------------------------- enriquecer
    def _momento_alerta(self, alerta: dict[str, Any],
                        agora: Any) -> datetime:
        """Instante do match: agora, carimbo do alerta ou relógio atual."""
        if agora is not None:
            return _agora_ou(agora)
        campos = _campos_alerta(alerta)
        for chave in ("@timestamp", "timestamp", "created_at",
                      "criado_em", "time", "data_hora"):
            if campos.get(chave) not in (None, ""):
                try:
                    momento = parse_momento(campos[chave])
                except ApiError:
                    break          # carimbo quebrado: cai p/ agora
                if momento is not None:
                    return momento
        return datetime.now(timezone.utc)

    def enriquecer_alerta(self, alerta: dict[str, Any], *,
                          agora: Any = None) -> dict[str, Any]:
        """Cópia do alerta + bloco ``ori`` (matches, feeds, score).

        Não altera o dict recebido nem a severidade original: a faixa
        do score entra como ``severidade_sugerida``. O instante do
        match é ``agora``, senão o carimbo do próprio alerta (IOC
        expirado na época do alerta não casa), senão o relógio atual.
        """
        if not isinstance(alerta, dict):
            raise ApiError(f"alerta deve ser objeto JSON, não "
                           f"{type(alerta).__name__}")
        self._conferir_escopo(alerta, "alerta")
        momento = self._momento_alerta(alerta, agora)
        matches = self.store.match_event(_campos_alerta(alerta), at=momento)
        matches_dict = [m.to_dict() for m in matches]
        score = calcular_score(alerta, matches_dict)
        avisos: list[str] = []
        if len(self.store) == 0:
            avisos.append("nenhum IOC carregado: enriquecimento só "
                          "com severidade/contexto do alerta")
        elif not matches_dict:
            avisos.append("nenhum IOC casou com este alerta")
        saida = copy.deepcopy(alerta)
        if self.tenant_id:
            saida["tenant_id"] = self.tenant_id
            saida["ori.tenant_id"] = self.tenant_id
            saida["environment"] = self.environment
            saida["ori.environment"] = self.environment
        saida["ori"] = {
            "tenant_id": self.tenant_id, "environment": self.environment,
            "versao_api": VERSAO_API,
            "enriquecido_em": momento.isoformat(),
            "total_matches": len(matches_dict),
            "matches": matches_dict,
            "feeds": score["feeds"],
            "score": score,
            "severidade_sugerida": score["faixa"],
            "avisos": avisos,
        }
        return saida

    def calcular_score(self, alerta: dict[str, Any],
                       matches: Iterable[Any] | None = None
                       ) -> dict[str, Any]:
        """Score do alerta; sem matches e com IOCs carregados, casa antes."""
        if isinstance(alerta, dict):
            self._conferir_escopo(alerta, "alerta")
        if matches is None and len(self.store) > 0 \
                and _matches_embutidos(alerta) is None:
            momento = self._momento_alerta(alerta, None)
            matches = self.store.match_event(_campos_alerta(alerta),
                                             at=momento)
        return calcular_score(alerta, matches)

    # ------------------------------------------------------------- feeds
    def listar_feeds(self, *, agora: Any = None) -> dict[str, Any]:
        """Agrega os IOCs por fonte/feed (indicador multi-fonte conta
        em cada feed; ``total_indicadores`` é o nº distinto)."""
        momento = _agora_ou(agora)
        ativos = {ind.key for ind in self.store.active(momento)}
        por_feed: dict[str, dict[str, Any]] = {}
        for ind in self.store.all():
            for fonte, conf in ind.confidence_by_source.items():
                feed = por_feed.setdefault(fonte, {
                    "feed": fonte, "indicadores": 0, "ativos": 0,
                    "revogados": 0, "expirados": 0, "_tipos": Counter(),
                    "_tags": Counter(), "_confs": [],
                    "_primeiro": ind.first_seen, "_ultimo": ind.last_seen,
                    "_expira": None})
                feed["indicadores"] += 1
                feed["ativos"] += ind.key in ativos
                feed["revogados"] += bool(ind.revoked)
                feed["expirados"] += momento >= ind.expires_at
                feed["_tipos"][ind.type] += 1
                feed["_tags"].update(ind.tags)
                feed["_confs"].append(conf)
                feed["_primeiro"] = min(feed["_primeiro"], ind.first_seen)
                feed["_ultimo"] = max(feed["_ultimo"], ind.last_seen)
                if ind.key in ativos and (feed["_expira"] is None
                                          or ind.expires_at < feed["_expira"]):
                    feed["_expira"] = ind.expires_at
        feeds = []
        for feed in por_feed.values():
            confs = feed.pop("_confs")
            feeds.append({
                **{k: v for k, v in feed.items()
                   if not k.startswith("_")},
                "tipos": dict(sorted(feed["_tipos"].items())),
                "tags": sorted(feed["_tags"]),
                "confianca_media": round(sum(confs) / len(confs), 2),
                "confianca_maxima": max(confs),
                "primeiro_visto": feed["_primeiro"].isoformat(),
                "ultimo_visto": feed["_ultimo"].isoformat(),
                "proxima_expiracao": (feed["_expira"].isoformat()
                                      if feed["_expira"] else None),
            })
        feeds.sort(key=lambda f: (-f["indicadores"], f["feed"]))
        return {
            "tenant_id": self.tenant_id, "environment": self.environment,
            "gerado_em": momento.isoformat(),
            "total_feeds": len(feeds),
            "total_indicadores": len(self.store),
            "indicadores_ativos": len(ativos),
            "feeds": feeds,
        }


# ------------------------------------------------------- atalhos funcionais
def _api_com_iocs(arquivos_ioc: Iterable[str | Path],
                  min_confianca: float, agora: Any) -> OriApi:
    """Cria a API e importa os arquivos de IOC, se houver."""
    api = OriApi(min_confianca=min_confianca)
    arquivos = list(arquivos_ioc)
    if arquivos:
        api.importar_arquivos(arquivos, agora=agora)
    return api


def enriquecer_alerta(alerta: dict[str, Any],
                      arquivos_ioc: Iterable[str | Path] = (), *,
                      min_confianca: float = 50.0,
                      agora: Any = None) -> dict[str, Any]:
    """Atalho: cria a API, importa os IOCs e enriquece o alerta."""
    api = _api_com_iocs(arquivos_ioc, min_confianca, agora)
    return api.enriquecer_alerta(alerta, agora=agora)


def listar_feeds(arquivos_ioc: Iterable[str | Path], *,
                 min_confianca: float = 50.0,
                 agora: Any = None) -> dict[str, Any]:
    """Atalho: importa os arquivos e lista os feeds agregados."""
    api = _api_com_iocs(arquivos_ioc, min_confianca, agora)
    return api.listar_feeds(agora=agora)
