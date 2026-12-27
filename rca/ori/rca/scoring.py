"""Hipóteses de causa raiz: templates originais + pontuação ponderada e explicável."""
from __future__ import annotations

from typing import Any, Callable

DEFAULT_WEIGHTS: dict[str, float] = {
    "temporal": 0.16,
    "entity_overlap": 0.14,
    "cti": 0.18,
    "change": 0.14,
    "observability": 0.12,
    "mitre": 0.12,
    "blast": 0.08,
    "baseline": -0.10,   # evidência de comportamento legítimo reduz a pontuação
}

CONFIDENCE_BANDS = ((75.0, "alta"), (50.0, "média"), (25.0, "baixa"), (0.0, "descartada"))


def confidence_label(score: float) -> str:
    for threshold, label in CONFIDENCE_BANDS:
        if score >= threshold:
            return label
    return "descartada"


def _tags(e) -> set[str]:
    return set(getattr(e, "tags", ()) or ())


def _mitre(e) -> set[str]:
    return set(getattr(e, "mitre", ()) or ())


def _match(events, tag_hits: set[str], techs: set[str]) -> list:
    """Evento adere ao padrão quando tem tag-sinal OU técnica MITRE do template."""
    return [e for e in events if (_tags(e) & tag_hits) or (_mitre(e) & techs)]


TEMPLATES: list[dict[str, Any]] = [
    {
        "id": "credential_compromise",
        "title": "Comprometimento de credenciais com uso de conta legítima",
        "techniques": ["T1078", "T1110"],
        "playbook": "PB-01",
        "tag_hits": {"auth", "login", "mfa"},
        "tech_hits": {"T1078", "T1110", "T1111"},
        "cti_types": {"ip", "user", "domain", "hash"},
        "change_keywords": ("senha", "password", "mfa", "token", "chave", "credencial", "credential"),
        "obs_keys": {"auth_failure_rate", "impossible_travel"},
        "missing": [
            "Confirmar com o usuário se reconhece os acessos do período",
            "Verificar alteração recente de MFA/senha no diretório",
            "Checar se o IP de origem já foi visto para este usuário",
        ],
        "checks": [
            "Listar sessões e tokens ativos do usuário no IdP",
            "Comparar horário e geolocalização com a linha de base do usuário",
            "Revisar falhas de autenticação anteriores ao sucesso",
        ],
    },
    {
        "id": "exploited_vulnerability",
        "title": "Exploração de vulnerabilidade em serviço exposto",
        "techniques": ["T1190", "T1203"],
        "playbook": "PB-02",
        "tag_hits": {"exploit", "vuln", "waf"},
        "tech_hits": {"T1190", "T1203", "T1200"},
        "cti_types": {"ip", "domain", "hash"},
        "change_keywords": ("patch", "versão", "versao", "update", "kernel", "serviço", "servico"),
        "obs_keys": {"error_rate", "latency_p99", "exploit_attempt"},
        "missing": [
            "Confirmar versão do serviço e exposição externa no momento do alerta",
            "Verificar se houve requisição anômala ao endpoint explorado",
            "Comparar com janela de patching do ativo",
        ],
        "checks": [
            "Consultar logs do serviço exposto no período do alerta",
            "Verificar se o ativo já tinha o patch aplicado",
            "Checar tentativas anteriores do mesmo IP/origem",
        ],
    },
    {
        "id": "malicious_execution",
        "title": "Execução maliciosa em endpoint (processo atípico)",
        "techniques": ["T1059", "T1106", "T1204"],
        "playbook": "PB-03",
        "tag_hits": {"process", "edr", "execution"},
        "tech_hits": {"T1059", "T1106", "T1204"},
        "cti_types": {"hash", "ip", "domain"},
        "change_keywords": ("instalação", "instalacao", "install", "software"),
        "obs_keys": {"process_anomaly", "edr_alert"},
        "missing": [
            "Obter hash e assinatura do binário executado",
            "Confirmar se o processo é esperado na linha de base do ativo",
            "Verificar se houve instalação legítima autorizada",
        ],
        "checks": [
            "Consultar linha de comando completa e árvore de processos",
            "Comparar o hash com a CTI e com allowlist do ativo",
            "Verificar conexões de rede originadas pelo processo",
        ],
    },
    {
        "id": "lateral_movement",
        "title": "Movimento lateral entre ativos",
        "techniques": ["T1021", "T1570", "T1080"],
        "playbook": "PB-04",
        "tag_hits": {"lateral", "remote_logon"},
        "tech_hits": {"T1021", "T1570", "T1080", "T1078.002"},
        "cti_types": {"ip", "asset", "user"},
        "change_keywords": (),
        "obs_keys": {"smb_anomaly", "remote_logon"},
        "missing": [
            "Listar destinos autenticados a partir do ativo suspeito",
            "Confirmar se o acesso administrativo ao segundo ativo é legítimo",
            "Verificar uso de credenciais de serviço no trajeto",
        ],
        "checks": [
            "Revisar autenticações remotas (SMB/RDP/WinRM) na janela",
            "Checar contas usadas no salto entre ativos",
            "Verificar se o ativo de destino tem ativos a jusante",
        ],
    },
    {
        "id": "data_exfiltration",
        "title": "Exfiltração de dados para destino externo",
        "techniques": ["T1041", "T1048", "T1567"],
        "playbook": "PB-05",
        "tag_hits": {"data", "exfil", "dlp"},
        "tech_hits": {"T1041", "T1048", "T1567"},
        "cti_types": {"domain", "ip"},
        "change_keywords": (),
        "obs_keys": {"egress_volume", "data_access_spike"},
        "missing": [
            "Quantificar volume e classificação dos dados acessados",
            "Confirmar destino e reputação do ponto de saída",
            "Verificar se o destino é um serviço aprovado",
        ],
        "checks": [
            "Comparar volume de saída com a linha de base do ativo",
            "Listar arquivos acessados e sua classificação",
            "Checar destino do tráfego em CTI e em allowlist de saída",
        ],
    },
    {
        "id": "change_misconfiguration",
        "title": "Mudança ou configuração recente como causa",
        "techniques": ["T1562", "T1098"],
        "playbook": "PB-06",
        "tag_hits": {"change", "config"},
        "tech_hits": {"T1562", "T1098"},
        "cti_types": set(),
        "change_keywords": ("config", "política", "politica", "policy", "firewall", "regra",
                            "rule", "permissão", "permissao", "iam", "acl"),
        "obs_keys": {"config_drift", "availability_drop"},
        "missing": [
            "Identificar quem aprovou a mudança e qual o escopo",
            "Confirmar se a mudança antecede o primeiro evento anômalo",
            "Verificar se existe rollback disponível",
        ],
        "checks": [
            "Revisar a mudança mais recente no ativo e seu aprovador",
            "Comparar horário da mudança com o primeiro evento atípico",
            "Checar se outros ativos com a mesma mudança tiveram o mesmo sintoma",
        ],
    },
    {
        "id": "availability_failure",
        "title": "Falha de disponibilidade do ativo/serviço",
        "techniques": [],
        "playbook": "PB-07",
        "tag_hits": {"availability", "error", "outage", "latency"},
        "tech_hits": set(),
        "cti_types": set(),
        "change_keywords": ("deploy", "release", "implantação", "implantacao", "escala", "scale"),
        "obs_keys": {"error_rate", "latency_p99", "availability_drop", "cpu_saturation"},
        "missing": [
            "Confirmar se a degradação é simultânea em outros ativos dependentes",
            "Verificar se houve deploy ou mudança de escala no período",
            "Checar saturação de recursos no ativo",
        ],
        "checks": [
            "Conferir métricas de erro e latência contra a linha de base",
            "Verificar último deploy/escala do serviço",
            "Checar ativos dependentes com o mesmo sintoma",
        ],
    },
]


def _factors(spec: dict[str, Any], ctx: dict[str, Any]) -> tuple[dict[str, float], list]:
    events = ctx["events"]
    matched = _match(events, spec["tag_hits"], spec["tech_hits"])
    total = max(1, len(events))
    share = len(matched) / total

    f: dict[str, float] = {}
    f["temporal"] = ctx["cohesion"] * (1.0 if matched else 0.15)
    f["entity_overlap"] = min(1.0, share * 1.5)

    hits = [h for h in ctx["cti_malicious"] if h.get("type") in spec["cti_types"]]
    f["cti"] = 1.0 if hits else 0.0

    changes = ctx["changes"]
    kws = spec["change_keywords"]
    if any(any(k in (str(c.get("summary", "")) + " " + str(c.get("asset", ""))).lower() for k in kws)
           for c in changes):
        f["change"] = 1.0
    elif changes:
        f["change"] = 0.35
    else:
        f["change"] = 0.0

    obs = [o for o in ctx["obs"] if o.get("key") in spec["obs_keys"]]
    f["observability"] = min(1.0, max((float(o.get("deviation", 0.0)) for o in obs), default=0.0))

    f["mitre"] = 1.0 if set(ctx["mitre"]) & set(spec["techniques"]) else 0.0
    f["blast"] = float(ctx["blast_score"])
    f["baseline"] = 1.0 if ctx["baseline_benign"] else 0.0
    return f, matched


def _evidence(spec: dict[str, Any], ctx: dict[str, Any], f: dict[str, float], matched: list) -> list[dict]:
    ev: list[dict] = []
    total = len(ctx["events"])

    if matched:
        ev.append({"kind": "suporte",
                   "text": f"{len(matched)} de {total} eventos da janela aderem ao padrão “{spec['title']}”"})
    else:
        ev.append({"kind": "lacuna",
                   "text": "Nenhum evento da janela adere ao padrão desta hipótese"})

    hits = [h for h in ctx["cti_malicious"] if h.get("type") in spec["cti_types"]]
    if hits:
        h = hits[0]
        ev.append({"kind": "suporte",
                   "text": f"Indicador {h.get('indicator')} ({h.get('type')}) com veredito malicioso na CTI "
                           f"(fonte: {h.get('source', 'ori.cti')}, score {h.get('score', '-')})"})
    else:
        ev.append({"kind": "lacuna", "text": "Sem confirmação de CTI para os indicadores desta hipótese"})

    if f["change"] >= 1.0:
        ch = next((c for c in ctx["changes"]
                   if any(k in (str(c.get("summary", "")) + " " + str(c.get("asset", ""))).lower()
                          for k in spec["change_keywords"])), ctx["changes"][0])
        ev.append({"kind": "suporte",
                   "text": f"Mudança recente correlacionada: {ch.get('change_id', 'CHG')} — "
                           f"{ch.get('summary', 'mudança sem descrição')} ({ch.get('asset', '-')})"})
    elif ctx["changes"]:
        ev.append({"kind": "lacuna",
                   "text": "Existem mudanças na janela, mas nenhuma com palavra-chave aderente"})
    else:
        ev.append({"kind": "lacuna", "text": "Nenhuma mudança recente registrada na janela"})

    obs = [o for o in ctx["obs"] if o.get("key") in spec["obs_keys"]]
    if obs:
        best = max(obs, key=lambda o: float(o.get("deviation", 0.0)))
        ev.append({"kind": "suporte",
                   "text": f"Observabilidade ({best.get('service', '-')}): {best.get('summary', best.get('key'))} "
                           f"— desvio {float(best.get('deviation', 0.0)) * 100:.0f}% da linha de base"})
    else:
        ev.append({"kind": "lacuna", "text": "Sem sinal de observabilidade aderente nesta janela"})

    inter = sorted(set(ctx["mitre"]) & set(spec["techniques"]))
    if inter:
        ev.append({"kind": "suporte", "text": f"Técnicas MITRE observadas aderentes: {', '.join(inter)}"})

    ev.append({"kind": "suporte",
               "text": f"Coesão temporal {ctx['cohesion'] * 100:.0f}% · raio de impacto "
                       f"{ctx['blast_score'] * 100:.0f}/100"})

    if f["baseline"] >= 1.0:
        ev.append({"kind": "lacuna",
                   "text": "Linha de base indica comportamento legítimo conhecido — pontuação reduzida em 10 pontos"})

    return ev


def score_hypotheses(ctx: dict[str, Any], weights: dict[str, float] | None = None,
                     min_score: float = 12.0) -> list[dict[str, Any]]:
    """Gera, pontua, explica e ranqueia as hipóteses de causa raiz."""
    w = dict(DEFAULT_WEIGHTS)
    w.update(weights or {})

    out: list[dict[str, Any]] = []
    for spec in TEMPLATES:
        f, matched = _factors(spec, ctx)
        raw = sum(w[k] * v for k, v in f.items())
        score = round(max(0.0, min(1.0, raw)) * 100.0, 1)
        if score < min_score:
            continue

        evidence = _evidence(spec, ctx, f, matched)
        gaps = [m for m in spec["missing"]]
        for item in evidence:
            if item["kind"] == "lacuna":
                gaps.append(item["text"])

        narrative = (
            f"Hipótese “{spec['title']}” com pontuação {score:.1f}/100 "
            f"({confidence_label(score)}). {len(matched)} evento(s) aderentes, "
            f"coesão temporal {ctx['cohesion'] * 100:.0f}% e raio de impacto "
            f"{ctx['blast_score'] * 100:.0f}/100."
        )

        out.append({
            "id": spec["id"],
            "title": spec["title"],
            "score": score,
            "confidence": confidence_label(score),
            "techniques": list(spec["techniques"]),
            "playbook": spec["playbook"],
            "factors": {k: round(v, 4) for k, v in f.items()},
            "evidence": evidence,
            "missing": gaps,
            "checks": list(spec["checks"]),
            "narrative": narrative,
        })

    out.sort(key=lambda h: h["score"], reverse=True)
    for i, h in enumerate(out, 1):
        h["rank"] = i
    return out
