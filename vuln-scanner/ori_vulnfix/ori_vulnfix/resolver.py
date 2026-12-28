"""FixResolver: achado -> opcao de correcao.

Fontes (somente locais, sem rede):
- catalogo local de correcoes (`data/fixdb/fixes.json`), com entradas de
  pacote, atualizacao de sistema operacional, ajuste de configuracao e
  entrada sem patch (rota de mitigacao);
- inteligencia do proprio ORI (CVE/KEV/EPSS/CVSS) recebida como dicionario.

Regras duras:
- nunca inventa versao: se nao houver versao alvo no catalogo, nao ha correcao;
- rejeita correcao cujo alvo seja <= versao instalada;
- prioriza KEV, depois EPSS alto, depois CVSS (via `risk_for` e no desempate);
- devolve sempre o motivo quando nao encontra correcao + rota de mitigacao.
"""
from __future__ import annotations

import dataclasses as dc
import json

from .models import (FindingRef, FixOption, RemediationKind, RISK_RANK,
                     Severity)
from .versions import VersionError, compare, in_ranges, version_key

CONF_HIGH = "alta"
CONF_MEDIUM = "media"
CONF_LOW = "baixa"
CONFIDENCE_RANK = {CONF_HIGH: 2, CONF_MEDIUM: 1, CONF_LOW: 0}

TARGET_PACKAGE = "package"
TARGET_OS = "os"
TARGET_CONFIG = "config"
TARGET_NONE = "none"

#: Rotas de mitigacao genericas quando o catalogo nao tem patch nem mitigacao.
GENERIC_MITIGATION_ROUTES = (
    {"acao": "restringir_rede",
     "descricao": "Limitar o acesso ao servico por allowlist de rede/firewall."},
    {"acao": "desabilitar_recurso",
     "descricao": "Desativar o recurso ou servico vulneravel quando nao for necessario."},
    {"acao": "compensar_com_controle",
     "descricao": "Aplicar controle compensatorio (proxy, filtro, monitoramento reforcado)."},
    {"acao": "aceitar_risco", "exige_justificativa": True, "exige_prazo": True,
     "descricao": "Registrar risco aceito com justificativa e prazo de revisao."},
)

_CRITICALITY_RANK = {s.value: RISK_RANK[s] for s in Severity}


def _safe_version_key(text) -> tuple:
    """Chave de ordenacao tolerante a versao ausente/ilegivel.

    Opcoes de configuracao nao tem `fixed_version`; a ordenacao nao pode
    levantar `VersionError` por causa disso.
    """
    raw = str(text or "").strip()
    if not raw:
        return (0, ())
    try:
        return (1, version_key(raw))
    except VersionError:
        return (0, ())


@dc.dataclass
class FixResolution:
    """Resultado da resolucao de um achado."""
    finding_id: str
    host: str
    found: bool
    target: dict = dc.field(default_factory=dict)
    option: FixOption | None = None
    confidence: str = ""
    evidence: dict = dc.field(default_factory=dict)
    reason: str = ""
    mitigation: dict = dc.field(default_factory=dict)
    rejected: list = dc.field(default_factory=list)
    risk: dict = dc.field(default_factory=dict)


def normalize_intel(intel: dict | None) -> dict:
    """Normaliza a inteligencia recebida como dicionario.

    Aceita:
      {"CVE-X": {"cvss": 9.8, "epss": 0.9, "kev": true}}
      {"kev": ["CVE-X"], "epss": {"CVE-X": 0.9}, "cvss": {"CVE-X": 9.8}}
      {"cves": {...}}  (mesmo formato do primeiro)
    Retorna sempre {cve: {"kev": bool, "epss": float, "cvss": float|None}}.
    """
    out: dict = {}
    if not intel:
        return out
    if isinstance(intel.get("cves"), dict):
        intel = intel["cves"]
    elif any(k in intel for k in ("kev", "epss", "cvss")):
        kev = set(intel.get("kev") or [])
        epss = dict(intel.get("epss") or {})
        cvss = dict(intel.get("cvss") or {})
        for cve in set(kev) | set(epss) | set(cvss):
            out[str(cve)] = {"kev": cve in kev,
                             "epss": float(epss.get(cve) or 0),
                             "cvss": (float(cvss[cve]) if cvss.get(cve) is not None
                                      else None)}
        return out
    for cve, data in intel.items():
        if not isinstance(data, dict):
            continue
        out[str(cve)] = {"kev": bool(data.get("kev")),
                         "epss": float(data.get("epss") or 0),
                         "cvss": (float(data["cvss"]) if data.get("cvss") is not None
                                  else None)}
    return out


class FixResolver:
    """Resolve achados contra o catalogo local e a inteligencia do ORI."""

    def __init__(self, catalog=None, intel: dict | None = None):
        self.entries: list = []
        self.catalog_example = False
        self.intel: dict = {}
        if catalog is not None:
            self.load_catalog(catalog)
        if intel:
            self.set_intel(intel)

    # ------------------------------------------------------------- carga
    def load_catalog(self, source) -> int:
        """Carrega catalogo de um caminho, de um dict ou de uma lista de entradas."""
        if isinstance(source, str):
            with open(source, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        elif isinstance(source, dict):
            payload = source
        else:
            payload = {"fixes": list(source)}
        entries = payload.get("fixes", []) if isinstance(payload, dict) else payload
        if not isinstance(entries, list):
            raise ValueError("catalogo invalido: 'fixes' deve ser lista")
        self.catalog_example = bool(
            isinstance(payload, dict) and payload.get("example"))
        self.entries = [dict(e) for e in entries if dict(e).get("enabled", True)]
        return len(self.entries)

    def set_intel(self, intel: dict | None) -> None:
        self.intel = normalize_intel(intel)

    # -------------------------------------------------------------- risco
    def risk_for(self, finding: FindingRef, intel: dict | None = None) -> dict:
        """Contexto de risco do achado: KEV > EPSS > CVSS > criticidade."""
        data = self.intel if intel is None else normalize_intel(intel)
        ctx = {"kev": False, "epss": 0.0, "cvss": None}
        for cve in finding.cves or []:
            item = data.get(cve)
            if not item:
                continue
            ctx["kev"] = ctx["kev"] or bool(item.get("kev"))
            ctx["epss"] = max(ctx["epss"], float(item.get("epss") or 0))
            if item.get("cvss") is not None:
                ctx["cvss"] = max(ctx["cvss"] or 0.0, float(item["cvss"]))
        crit = _CRITICALITY_RANK.get(str(finding.criticality).lower(), 2)
        ctx["criticidade_rank"] = crit
        ctx["tier"] = finding.priority_tier
        ctx["order"] = (1 if ctx["kev"] else 0, ctx["epss"],
                        ctx["cvss"] or 0.0, crit)
        return ctx

    # ----------------------------------------------------------- resolve
    def resolve(self, finding, host=None, intel: dict | None = None) -> FixResolution:
        """Resolve um achado em opcao de correcao ou rota de mitigacao."""
        if not isinstance(finding, FindingRef):
            finding = FindingRef.from_scanner(dict(finding))
        risk = self.risk_for(finding, intel)
        result = FixResolution(finding_id=finding.id, host=finding.host,
                               found=False, risk=risk)
        product = (finding.product or "").strip().lower()
        rejected: list = []
        options: list = []
        no_patch: list = []

        for entry in self.entries:
            kind = str(entry.get("kind") or RemediationKind.PATCH.value)

            if kind == RemediationKind.MITIGATION.value or entry.get("available") is False:
                if self._product_matches(entry, product):
                    no_patch.append(entry)
                continue

            if kind == RemediationKind.CONFIG.value:
                check_id = entry.get("check_id") or ""
                if check_id and check_id != finding.check_id:
                    continue
                if not check_id and not self._product_matches(entry, product):
                    continue
                if not entry.get("config_value"):
                    rejected.append({"id": entry.get("id"), "motivo": "sem_valor_config"})
                    continue
                options.append((entry, self._confidence(entry, finding, risk)))
                continue

            # pacote / atualizacao de sistema operacional
            if not self._product_matches(entry, product):
                continue
            if not finding.version:
                rejected.append({"id": entry.get("id"),
                                 "motivo": "versao_instalada_desconhecida"})
                continue
            intervals = entry.get("intervals") or []
            if intervals:
                try:
                    if not in_ranges(finding.version, intervals):
                        continue
                except VersionError:
                    rejected.append({"id": entry.get("id"), "motivo": "versao_ilegivel"})
                    continue
            fixed = str(entry.get("fixed_version") or "").strip()
            if not fixed:
                rejected.append({"id": entry.get("id"), "motivo": "sem_versao_alvo"})
                continue
            try:
                if compare(finding.version, fixed) >= 0:
                    rejected.append({"id": entry.get("id"),
                                     "motivo": "alvo_nao_superior_a_instalada",
                                     "instalada": finding.version, "alvo": fixed})
                    continue
            except VersionError:
                rejected.append({"id": entry.get("id"), "motivo": "versao_ilegivel"})
                continue
            options.append((entry, self._confidence(entry, finding, risk)))

        result.rejected = rejected

        if options:
            # Ordena por versao alvo (menor correcao suficiente primeiro),
            # depois por confianca. A chave tolera opcao sem fixed_version
            # (configuracao), que ordena antes das versoes.
            options.sort(key=lambda pair: (
                _safe_version_key(pair[0].get("fixed_version")),
                -CONFIDENCE_RANK.get(pair[1], 0)))
            entry, confidence = options[0]
            result.found = True
            result.confidence = confidence
            result.option = self._to_option(entry)
            result.target = self._target(entry, finding)
            result.evidence = {
                "origem": "catalogo_local",
                "catalogo_id": entry.get("id"),
                "example": bool(entry.get("example") or self.catalog_example),
                "intervalos": entry.get("intervals") or [],
                "cves": list(entry.get("cves") or []),
                "tempo_estimado_min": entry.get("time_estimate_min"),
                "risco_quebra": entry.get("break_risk"),
                "intel": {"kev": risk["kev"], "epss": risk["epss"],
                          "cvss": risk["cvss"]},
            }
            return result

        if no_patch:
            entry = no_patch[0]
            result.reason = str(entry.get("reason") or "sem_patch_publicado")
            result.mitigation = dict(entry.get("mitigation") or {})
            result.evidence = {"origem": "catalogo_local",
                               "catalogo_id": entry.get("id"),
                               "example": bool(entry.get("example") or self.catalog_example)}
            return result

        result.reason = rejected[0]["motivo"] if rejected else "sem_correcao_no_catalogo"
        result.mitigation = {"rotas": [dict(r) for r in GENERIC_MITIGATION_ROUTES],
                             "aceite_risco": True}
        return result

    def resolve_all(self, findings, inventory=None,
                    intel: dict | None = None) -> list:
        """Resolve uma lista de achados, opcionalmente com inventario por host."""
        index = {}
        if isinstance(inventory, dict):
            index = {str(k): v for k, v in inventory.items()}
        elif inventory:
            for item in inventory:
                data = dc.asdict(item) if dc.is_dataclass(item) else dict(item)
                if data.get("host"):
                    index[str(data["host"])] = data
        out = []
        for raw in findings or []:
            finding = raw if isinstance(raw, FindingRef) else FindingRef.from_scanner(dict(raw))
            out.append(self.resolve(finding, index.get(finding.host), intel))
        return out

    # ------------------------------------------------------------ interno
    @staticmethod
    def _product_matches(entry: dict, product: str) -> bool:
        if not product:
            return False
        names = {str(entry.get("product") or "").strip().lower()}
        names.update(str(a).strip().lower() for a in entry.get("aliases") or [])
        names.discard("")
        return product in names

    @staticmethod
    def _confidence(entry: dict, finding: FindingRef, risk: dict) -> str:
        overlap = set(entry.get("cves") or []) & set(finding.cves or [])
        if overlap:
            if risk.get("kev") or (risk.get("cvss") or 0.0) >= 7.0:
                return CONF_HIGH
            return CONF_MEDIUM
        return CONF_LOW

    @staticmethod
    def _to_option(entry: dict) -> FixOption:
        kind = str(entry.get("kind") or RemediationKind.PATCH.value)
        return FixOption(
            id=str(entry.get("id") or ""),
            product=str(entry.get("product") or ""),
            fixed_version=str(entry.get("fixed_version") or ""),
            os_family=str(entry.get("os_family") or "any"),
            intervals=[list(iv) for iv in (entry.get("intervals") or [])],
            package=str(entry.get("package") or ""),
            kind=kind,
            requires_reboot=bool(entry.get("requires_reboot")),
            pre_snapshot=bool(entry.get("pre_snapshot", True)),
            rollback=dict(entry.get("rollback") or {}),
            cves=list(entry.get("cves") or []),
            references=list(entry.get("references") or []),
            notes=str(entry.get("notes") or ""),
            enabled=True,
        )

    @staticmethod
    def _target(entry: dict, finding: FindingRef) -> dict:
        kind = str(entry.get("kind") or RemediationKind.PATCH.value)
        if kind == RemediationKind.CONFIG.value:
            return {"type": TARGET_CONFIG,
                    "config_key": str(entry.get("config_key") or ""),
                    "config_value": str(entry.get("config_value") or ""),
                    "service": str(entry.get("service") or ""),
                    "package": "", "to_version": "",
                    "from_version": finding.version or ""}
        target_type = TARGET_OS if (entry.get("target") == "os" or entry.get("os_update")) \
            else TARGET_PACKAGE
        return {"type": target_type,
                "package": str(entry.get("package") or ""),
                "to_version": str(entry.get("fixed_version") or ""),
                "from_version": finding.version or "",
                "service": str(entry.get("service") or "")}