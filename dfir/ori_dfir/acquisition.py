# ori_dfir/acquisition.py
"""Plano de aquisicao por tipo de fonte. O modulo orquestra e registra o metodo; nao embute binarios."""
from __future__ import annotations

from .errors import NotFound, ValidationError
from .models import SOURCE_TYPES

PLANS = {
    "disk": {
        "title": "Aquisicao de disco",
        "method_hint": "imagem bit a bit com bloqueador de escrita validado",
        "checklist": [
            ("authorization", "Autorizacao formal registrada (ordem interna, judicial ou contrato)"),
            ("write_blocker", "Bloqueador de escrita (hardware/software) validado antes da coleta"),
            ("identification", "Dispositivo identificado: modelo, serial e capacidade registrados"),
            ("imaging_method", "Metodo de imagem bit a bit definido, com ferramenta e versao anotadas"),
            ("hash_pre", "SHA-256 da origem calculado e anotado antes da imagem"),
            ("image_created", "Imagem gravada em destino controlado"),
            ("hash_post", "SHA-256 da imagem comparado com o da origem"),
            ("seal", "Lacre/acondicionamento e armazenamento em local controlado"),
            ("custody_logged", "Registro de custodia aberto na plataforma"),
        ],
    },
    "memory": {
        "title": "Aquisicao de memoria (volatil)",
        "method_hint": "captura de RAM executada antes de qualquer acao que altere o host",
        "checklist": [
            ("authorization", "Autorizacao formal registrada"),
            ("order_of_volatility", "Coleta respeita a ordem de volatilidade (RAM antes do disco)"),
            ("tool", "Metodo de captura de memoria definido, com ferramenta e versao anotadas"),
            ("hash_pre", "Estado do host documentado antes da captura"),
            ("capture_created", "Arquivo de memoria gravado em destino controlado"),
            ("hash_post", "SHA-256 do arquivo de captura calculado"),
            ("custody_logged", "Registro de custodia aberto na plataforma"),
        ],
    },
    "network": {
        "title": "Aquisicao de rede",
        "method_hint": "captura por espelhamento de porta ou exportacao de registros de fluxo",
        "checklist": [
            ("scope", "Interface/ponto de captura e janela de tempo definidos"),
            ("authorization", "Autorizacao formal registrada"),
            ("capture_method", "Metodo de captura ou exportacao de fluxo definido e anotado"),
            ("capture_created", "Arquivo de captura/exportacao gravado"),
            ("hash_post", "SHA-256 do arquivo calculado"),
            ("custody_logged", "Registro de custodia aberto na plataforma"),
        ],
    },
    "cloud": {
        "title": "Aquisicao em nuvem",
        "method_hint": "solicitacao formal de preservacao ao provedor e exportacao por canal oficial",
        "checklist": [
            ("legal_request", "Solicitacao formal de preservacao (legal hold) enviada ao provedor"),
            ("scope", "Conta, periodo e categorias de dados delimitados"),
            ("authorization", "Autorizacao formal registrada"),
            ("export_method", "Exportacao por canal oficial, formato e integridade documentados"),
            ("hash_post", "SHA-256 dos arquivos exportados calculado"),
            ("custody_logged", "Registro de custodia aberto na plataforma"),
        ],
    },
    "logs": {
        "title": "Aquisicao de logs",
        "method_hint": "copia logica sem alteracao da origem, com fuso horario da origem confirmado",
        "checklist": [
            ("source_id", "Host/origem e caminho dos logs identificados"),
            ("timezone", "Fuso horario da origem confirmado e registrado"),
            ("export_method", "Exportacao por copia logica sem alteracao da origem"),
            ("hash_post", "SHA-256 do arquivo de logs calculado"),
            ("custody_logged", "Registro de custodia aberto na plataforma"),
        ],
    },
}


def plan_template(source_type: str) -> dict:
    if source_type not in PLANS:
        raise ValidationError(f"tipo de fonte sem plano: {source_type}")
    spec = PLANS[source_type]
    return {
        "source_type": source_type,
        "title": spec["title"],
        "method_hint": spec["method_hint"],
        "checklist": [
            {"key": key, "label": label, "done": False, "note": ""} for key, label in spec["checklist"]
        ],
    }


def create_plan(store, *, tenant_id, case_id, actor, source_type, method) -> dict:
    store.authorize(case_id, actor, "acquisition.plan")
    store.get_case(tenant_id, case_id)
    tpl = plan_template(source_type)
    checklist = tpl["checklist"]
    plan_id = store.insert_plan(case_id, source_type, method or tpl["method_hint"], checklist, actor)
    store.record_audit(tenant_id, case_id, actor, "acquisition.plan_create", "plan", plan_id,
                       {"source_type": source_type, "method": method or tpl["method_hint"]})
    return store.get_plan(case_id, plan_id)


def complete_plan_item(store, *, tenant_id, case_id, actor, plan_id, item_key, done=True, note="") -> dict:
    store.authorize(case_id, actor, "acquisition.plan")
    store.get_case(tenant_id, case_id)
    plan = store.get_plan(case_id, plan_id)
    checklist = plan["checklist"]
    found = False
    for item in checklist:
        if item["key"] == item_key:
            item["done"] = bool(done)
            item["note"] = note or item.get("note", "")
            found = True
    if not found:
        raise NotFound(f"item '{item_key}' nao existe no plano {plan_id}")
    updated = store.update_plan(case_id, plan_id, checklist)
    store.record_audit(tenant_id, case_id, actor, "acquisition.plan_item", "plan", plan_id,
                       {"item": item_key, "done": bool(done)})
    return updated