"""Geracao deterministica de playbook (YAML) e runbook (Markdown)."""

from . import templates
from .config import CATEGORIES, NOTIFY, SLA, TEMPLATE_ENGINE
from .util import sha256
from .yamlwriter import dump_yaml


def content_hash(text):
    return sha256(text)


def _sorted(d):
    return dict(sorted(d.items(), key=lambda kv: kv[0]))


def build_playbook(rule, tenant_id, version):
    cat = rule["category"] if rule["category"] in CATEGORIES else "generic"
    sev = rule["severity"] if rule["severity"] in SLA else "medium"
    tpl = templates.playbook_template(cat)
    doc = {
        "apiVersion": "ori.ruleops/v1",
        "kind": "ResponsePlaybook",
        "metadata": {
            "doc_key": "playbook:%s" % rule["id"],
            "name": "PB - %s" % rule["name"],
            "version": version,
            "tenant": tenant_id,
            "rule_id": rule["id"],
            "category": cat,
            "severity": sev,
            "engine": TEMPLATE_ENGINE,
            "license": "ORI original - modelo proprio versionado",
        },
        "spec": {
            "trigger": {
                "type": "rule",
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "category": cat,
                "severity": sev,
                "sources": list(rule["sources"]),
                "fields": list(rule["fields"]),
                "thresholds": _sorted(rule["thresholds"]),
                "scope": _sorted(rule["scope"]),
                "mitre": list(rule["mitre"]),
            },
            "sla": dict(SLA[sev]),
            "notifications": [
                {"stage": "deteccao", "channels": list(NOTIFY[sev]), "when": "abertura do caso"},
                {"stage": "contencao", "channels": list(NOTIFY[sev]), "when": "antes de acao destrutiva"},
                {"stage": "encerramento", "channels": list(NOTIFY[sev]), "when": "fechamento com evidencia anexada"},
            ],
            "enrichment": tpl["enrichment"],
            "stages": {
                "triage": tpl["triage"],
                "containment": tpl["containment"],
                "eradication": tpl["eradication"],
                "recovery": tpl["recovery"],
            },
            "guardrails": {
                "destructive_actions_require_human_approval": True,
                "default_execution_mode": "dry_run",
                "approval_expires_minutes": 120,
                "rollback_required": True,
                "silent_credential_change_forbidden": True,
            },
            "closure_criteria": tpl["closure"],
        },
    }
    text = dump_yaml(doc)
    return text, content_hash(text), doc


def build_runbook(rule, tenant_id, version):
    cat = rule["category"] if rule["category"] in CATEGORIES else "generic"
    t = templates.runbook_template(cat)
    sev = rule["severity"]
    lines = []
    a = lines.append

    a("# Runbook Operacional - %s" % rule["name"])
    a("")
    a("| Campo | Valor |")
    a("| --- | --- |")
    a("| Regra | `%s` |" % rule["id"])
    a("| Categoria | `%s` |" % cat)
    a("| Severidade | `%s` |" % sev)
    a("| Versao do runbook | v%s |" % version)
    a("| Versao da regra | v%s |" % rule["version"])
    a("| Tenant | `%s` |" % tenant_id)
    a("| Motor de modelos | `%s` |" % TEMPLATE_ENGINE)
    a("")
    a("> Documento gerado automaticamente. Alteracao manual exige registro de nova versao.")
    a("")

    a("## 1. Finalidade da regra e o que ela detecta")
    a("")
    a("**Descricao:** %s" % rule["description"])
    a("")
    for item in t["o_que_detecta"]:
        a("- %s" % item)
    a("")
    limites = ", ".join("%s=%s" % (k, v) for k, v in sorted(rule["thresholds"].items()))
    a("**Limiares configurados:** %s" % (limites or "sem limiares informados"))
    a("")
    escopo = ", ".join("%s=%s" % (k, v) for k, v in sorted(rule["scope"].items()))
    a("**Escopo:** %s" % (escopo or "global do tenant"))
    a("")

    a("## 2. Tecnicas MITRE ATT&CK relacionadas")
    a("")
    if rule["mitre"]:
        for m in rule["mitre"]:
            a("- `%s`" % m)
    else:
        a("- Nenhuma tecnica informada na regra.")
    a("")

    a("## 3. Pre-requisitos e fontes de log")
    a("")
    a("**Fontes necessarias:**")
    for s in (rule["sources"] or ["nao informadas na regra"]):
        a("- `%s`" % s)
    a("")
    a("**Campos esperados na coleta:**")
    if rule["fields"]:
        for f in rule["fields"]:
            a("- `%s`" % f)
    else:
        a("- nao informados na regra")
    a("")
    a("**Pre-requisitos operacionais:**")
    a("- coleta ativa e relogio sincronizado nas fontes acima")
    a("- retencao suficiente para a janela de investigacao")
    a("- acesso do operador ao console de casos e aos logs de auditoria")
    a("")

    a("## 4. Triagem passo a passo")
    a("")
    a("1. Abrir o caso e confirmar o horario do alerta e o ativo ou identidade envolvidos.")
    a("2. Executar as consultas de apoio da categoria:")
    a("")
    for q in t["queries"]:
        a("```")
        a(q)
        a("```")
    a("")
    a("3. Correlacionar o resultado com o enriquecimento automatico (CTI offline, risco da entidade, historico do ativo ou usuario).")
    a("4. Classificar o caso e registrar a justificativa antes de qualquer acao de contencao.")
    a("")

    a("## 5. Interpretacao de resultado (verdadeiro positivo x falso positivo)")
    a("")
    a("**Sinais de verdadeiro positivo:**")
    for item in t["tp"]:
        a("- %s" % item)
    a("")
    a("**Sinais de falso positivo:**")
    for item in t["fp"]:
        a("- %s" % item)
    a("")

    a("## 6. Escalonamento")
    a("")
    from .config import ESCALATION
    esc = ESCALATION.get(sev, ESCALATION["medium"])
    a("- **Quando:** %s" % esc["when"])
    a("- **Quem acionar:** %s" % ", ".join(esc["who"]))
    a("- **SLA de referencia:** triagem em %s min, contencao em %s min, resolucao em %s min"
      % (SLA.get(sev, SLA["medium"])["triage_minutes"],
         SLA.get(sev, SLA["medium"])["containment_minutes"],
         SLA.get(sev, SLA["medium"])["resolution_minutes"]))
    a("- **Canal:** abertura de caso vinculado a regra e registro no historico do caso.")
    a("")

    a("## 7. Contencao imediata permitida e o que NAO fazer")
    a("")
    a("**Permitido (com aprovacao humana e modo simulado por padrao):**")
    for item in t["contencao_permitida"]:
        a("- %s" % item)
    a("")
    a("**Nao fazer:**")
    for item in t["nao_fazer"]:
        a("- %s" % item)
    a("")

    a("## 8. Evidencias a coletar (ligacao com o DFIR)")
    a("")
    for item in t["evidencias"]:
        a("- %s" % item)
    a("")
    a("Registrar cada evidencia com hash e horario de coleta no caso, preservando a cadeia de custodia.")
    a("")

    a("## 9. Ajuste fino (exclusoes e allowlist)")
    a("")
    for item in t["ajuste_fino"]:
        a("- %s" % item)
    a("")
    a("Toda exclusao ou allowlist deve ter justificativa, dono, prazo de validade e revisao registrada.")
    a("")

    a("## 10. Criterios para desabilitar a regra")
    a("")
    for item in t["desabilitar"]:
        a("- %s" % item)
    a("")

    a("## 11. Historico de versoes do runbook")
    a("")
    a("| Versao | Origem | Observacao |")
    a("| --- | --- | --- |")
    for v in range(1, version + 1):
        a("| v%d | geracao automatica deterministica | modelo %s |" % (v, TEMPLATE_ENGINE))
    a("")

    text = "\n".join(lines)
    return text, content_hash(text), None