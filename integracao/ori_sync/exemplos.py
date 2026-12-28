"""Dados sinteticos e fluxo integrado de demonstracao (zero rede, zero dado real)."""
from .modulos import RegistroModulos

TENANT_A = "tenant_acme"
TENANT_B = "tenant_globex"

RISCO_CRITICIDADE = {"critica": 0.9, "alta": 0.75, "media": 0.5, "baixa": 0.2}

LOTE_A = {
    "ativos": [
        {"id": "ativ-001", "tenant_id": TENANT_A, "nome": "srv-web-01", "classe": "servidor",
         "criticidade": "alta", "ip": "10.10.0.11", "tags": ["producao", "web"]},
        {"id": "ativ-002", "tenant_id": TENANT_A, "nome": "estacao-012", "classe": "estacao",
         "criticidade": "media", "ip": "10.10.1.12", "tags": ["corporativo"]},
        {"id": "ativ-003", "tenant_id": TENANT_A, "nome": "srv-db-01", "classe": "servidor",
         "criticidade": "critica", "ip": "10.10.0.21", "tags": ["producao", "dados"]},
    ],
    "identidades": [
        {"id": "idt-001", "tenant_id": TENANT_A, "nome": "Ana Souza", "login": "ana.souza",
         "perfil": "analista", "risco": 0.2, "tags": ["financeiro"]},
        {"id": "idt-002", "tenant_id": TENANT_A, "nome": "Bruno Lima", "login": "bruno.lima",
         "perfil": "administrador", "risco": 0.55, "tags": ["ti"]},
    ],
    "indicadores": [
        {"id": "ioc-001", "tenant_id": TENANT_A, "tipo": "hash",
         "valor": "9f2a4c1d7b6e5f8091a2b3c4d5e6f708", "fonte": "feed_aberto",
         "severidade": "alta", "confianca": 0.82, "tags": ["srv"], "mitre": "T1204"},
    ],
    "achados": [
        {"id": "ach-001", "tenant_id": TENANT_A, "ativo_id": "ativ-003",
         "titulo": "Pacote desatualizado com exposicao remota", "severidade": "critica",
         "origem": "vuln_scanner", "cve": "CVE-2026-1111", "pontuacao": 9.1, "status": "aberto"},
    ],
    "alertas": [
        {"id": "alt-000", "tenant_id": TENANT_A, "titulo": "Alerta historico encerrado",
         "severidade": "baixa", "entidade_tipo": "ativo", "entidade_id": "ativ-002",
         "risco": 0.2, "regra": "REG-000", "indicadores": []},
    ],
    "casos": [
        {"id": "caso-001", "tenant_id": TENANT_A, "titulo": "Caso encerrado de referencia",
         "estado": "encerrado", "prioridade": "baixa", "alertas": ["alt-000"]},
    ],
    "evidencias": [
        {"id": "ev-001", "tenant_id": TENANT_A, "caso_id": "caso-001", "tipo": "log",
         "hash": "aa11bb22cc33", "descricao": "Recorte de log sintetico"},
    ],
    "relacoes": [
        {"origem": ["identidade", "idt-002"], "destino": ["ativo", "ativ-001"],
         "relacao": "acessa"},
        {"origem": ["achado", "ach-001"], "destino": ["ativo", "ativ-003"],
         "relacao": "afeta"},
    ],
}

LOTE_B = {
    "ativos": [
        {"id": "ativ-901", "tenant_id": TENANT_B, "nome": "srv-web-99", "classe": "servidor",
         "criticidade": "alta", "ip": "192.168.0.11", "tags": ["producao"]},
    ],
    "identidades": [
        {"id": "idt-901", "tenant_id": TENANT_B, "nome": "Carla Reis", "login": "carla.reis",
         "perfil": "analista", "risco": 0.3, "tags": ["operacoes"]},
    ],
    "indicadores": [
        {"id": "ioc-901", "tenant_id": TENANT_B, "tipo": "dominio", "valor": "exemplo.invalid",
         "fonte": "feed_aberto", "severidade": "media", "confianca": 0.6, "tags": ["srv"]},
    ],
    "achados": [
        {"id": "ach-901", "tenant_id": TENANT_B, "ativo_id": "ativ-901",
         "titulo": "Servico exposto sem autenticacao", "severidade": "alta",
         "origem": "vuln_scanner", "cve": "CVE-2026-3333", "pontuacao": 8.0, "status": "aberto"},
    ],
    "alertas": [
        {"id": "alt-900", "tenant_id": TENANT_B, "titulo": "Alerta sintetico do tenant B",
         "severidade": "media", "entidade_tipo": "ativo", "entidade_id": "ativ-901",
         "risco": 0.4, "regra": "REG-900", "indicadores": []},
    ],
    "casos": [
        {"id": "caso-901", "tenant_id": TENANT_B, "titulo": "Caso sintetico do tenant B",
         "estado": "aberto", "prioridade": "media", "alertas": ["alt-900"]},
    ],
    "evidencias": [
        {"id": "ev-901", "tenant_id": TENANT_B, "caso_id": "caso-901", "tipo": "log",
         "hash": "ff99ee88dd77", "descricao": "Evidencia sintetica do tenant B"},
    ],
    "relacoes": [],
}


def indicador(id_, tenant=TENANT_A, **extra):
    dados = {"id": id_, "tenant_id": tenant, "tipo": "hash", "valor": "abc123def456",
             "fonte": "feed_aberto", "severidade": "alta", "confianca": 0.7, "tags": ["srv"]}
    dados.update(extra)
    return dados


def achado(id_, tenant=TENANT_A, **extra):
    dados = {"id": id_, "tenant_id": tenant, "ativo_id": "ativ-001",
             "titulo": "Achado sintetico", "severidade": "alta", "origem": "vuln_scanner",
             "cve": "CVE-2026-2222", "pontuacao": 7.1, "status": "aberto"}
    dados.update(extra)
    return dados


def alerta(id_, tenant=TENANT_A, entidade_id="ativ-001", **extra):
    dados = {"id": id_, "tenant_id": tenant, "titulo": "Alerta sintetico",
             "severidade": "alta", "entidade_tipo": "ativo", "entidade_id": entidade_id,
             "risco": 0.5, "regra": "REG-1", "indicadores": []}
    dados.update(extra)
    return dados


def semear(ori, ctx, lote):
    """Carrega o lote sintetico no tenant do contexto (via indice + sincronia)."""
    for item in lote["ativos"]:
        ori.escrever(ctx, "nucleo", "ativo", item["id"], item)
        ori.indexar(ctx, "ativo", item["id"], item["nome"], atributos=item,
                    risco=RISCO_CRITICIDADE.get(item.get("criticidade"), 0.3))
    for item in lote["identidades"]:
        ori.escrever(ctx, "nucleo", "identidade", item["id"], item)
        ori.indexar(ctx, "identidade", item["id"], item["nome"], atributos=item,
                    risco=float(item.get("risco", 0.0)))
    for item in lote["indicadores"]:
        ori.escrever(ctx, "cti", "indicador", item["id"], item)
        ori.indexar(ctx, "indicador", item["id"], f"{item['tipo']}:{item['valor'][:16]}",
                    atributos=item, risco=float(item.get("confianca", 0.5)))
    for item in lote["achados"]:
        ori.escrever(ctx, "vuln_scanner", "achado", item["id"], item)
        ori.indexar(ctx, "achado", item["id"], item["titulo"], atributos=item,
                    risco=float(item.get("pontuacao", 5.0)) / 10.0)
    for item in lote["alertas"]:
        ori.escrever(ctx, "deteccao", "alerta", item["id"], item)
        ori.indexar(ctx, "alerta", item["id"], item["titulo"], atributos=item,
                    risco=float(item.get("risco", 0.5)))
    for item in lote["casos"]:
        ori.escrever(ctx, "soar", "caso", item["id"], item)
        ori.indexar(ctx, "caso", item["id"], item["titulo"], atributos=item, risco=0.85)
    for item in lote["evidencias"]:
        ori.escrever(ctx, "dfir", "evidencia", item["id"], item)
    for rel in lote["relacoes"]:
        ori.relacionar(ctx, tuple(rel["origem"]), tuple(rel["destino"]), rel["relacao"])


def executar_fluxo(ori, ctx, lote=None):
    """CTI -> GRC (cruza com ativos) -> deteccao -> SOAR (enriquece e abre caso)."""
    lote = lote or LOTE_A
    resumo = {}
    item_ioc = lote["indicadores"][0]

    with ori.banco.transacao():
        ori.escrever(ctx, "cti", "indicador", item_ioc["id"], item_ioc)
        ori.publicar(ctx, "cti.indicador_novo", item_ioc,
                     f"cti.indicador.{ctx.tenant_id}.{item_ioc['id']}", "indicador", "cti")

    def h_grc(ctx_, topico, payload, linha):
        ativos = ori.buscar(ctx_, "", tipos=["ativo"])
        alvo = ativos[0]
        novo = {"id": "ach-002", "tenant_id": ctx_.tenant_id,
                "ativo_id": alvo["entidade_id"],
                "titulo": "Indicador observado em ativo exposto",
                "severidade": payload.get("severidade", "alta"), "origem": "vuln_scanner",
                "cve": "CVE-2026-0001", "pontuacao": 7.8, "status": "aberto"}
        ori.escrever(ctx_, "grc", "achado", novo["id"], novo)
        ori.indexar(ctx_, "achado", novo["id"], novo["titulo"], atributos=novo, risco=0.78)
        ori.relacionar(ctx_, ("indicador", payload["id"]), ("achado", novo["id"]), "fundamenta")
        ori.publicar(ctx_, "grc.achado_vinculado", novo,
                     f"grc.achado.{ctx_.tenant_id}.{novo['id']}", "achado", "grc")
        resumo["achado"] = novo

    resumo["drenagem_grc"] = ori.drenar(ctx, "grc", handler=h_grc, topico="cti.indicador_novo")
    resumo["drenagem_achado"] = ori.drenar(ctx, "cti_pro", topico="grc.achado_vinculado")

    item_alerta = {"id": "alt-001", "tenant_id": ctx.tenant_id,
                   "titulo": "Indicador malicioso em ativo critico", "severidade": "alta",
                   "entidade_tipo": "ativo", "entidade_id": "ativ-001", "risco": 0.0,
                   "regra": "REG-IND-ATIVO", "indicadores": [item_ioc["id"]]}
    with ori.banco.transacao():
        ori.escrever(ctx, "deteccao", "alerta", item_alerta["id"], item_alerta)
        ori.publicar(ctx, "alerta.criado", item_alerta,
                     f"alerta.{ctx.tenant_id}.{item_alerta['id']}", "alerta", "deteccao")

    def h_soar(ctx_, topico, payload, linha):
        enriquecido = ori.enriquecer_alerta(ctx_, payload)
        ori.escrever(ctx_, "soar", "alerta", enriquecido["id"], enriquecido)
        caso = {"id": "caso-002", "tenant_id": ctx_.tenant_id,
                "titulo": "Caso: " + enriquecido["titulo"], "estado": "aberto",
                "prioridade": "alta", "alertas": [enriquecido["id"]]}
        ori.escrever(ctx_, "soar", "caso", caso["id"], caso)
        ori.indexar(ctx_, "caso", caso["id"], caso["titulo"], atributos=caso, risco=0.9)
        ori.relacionar(ctx_, ("alerta", enriquecido["id"]), ("caso", caso["id"]), "origina")
        ori.publicar(ctx_, "caso.atualizado", caso,
                     f"caso.{ctx_.tenant_id}.{caso['id']}", "caso", "soar")
        resumo["caso"] = caso

    resumo["drenagem_soar"] = ori.drenar(ctx, "soar", handler=h_soar, topico="alerta.criado")
    resumo["drenagem_caso"] = ori.drenar(ctx, "nucleo", topico="caso.atualizado")
    resumo["saude"] = ori.painel_saude(ctx)
    return resumo


def modulos_de_demonstracao():
    return RegistroModulos()