#!/usr/bin/env python3
"""Gera os 26 workflows n8n importáveis do ORI SIEM (originais, sem credenciais).

Uso: python3 scripts/generate_n8n_workflows.py [--check]

Modelo de segurança (detalhes em docs/n8n.md):
- Segredos nunca são embutidos: vêm de variáveis de ambiente do n8n
  (ORI_API_URL, ORI_API_TOKEN, ORI_WEBHOOK_SECRET, ORI_NOTIFY_URL,
  ORI_TENANT_ID). Exige N8N_BLOCK_ENV_ACCESS_IN_NODE=false no compose;
  por isso só administradores podem editar workflows.
- Todo webhook falha fechado: header x-ori-webhook-secret (ou
  x-gitlab-token) deve ser igual a ORI_WEBHOOK_SECRET (>= 32 chars),
  senão responde 401 sem processar. GitHub: o reverse proxy valida a
  assinatura HMAC e injeta o header interno.
- Envelope validado em Code node: tenant_id (header x-ori-tenant-id,
  corpo ou query, sem divergência), ambiente em allowlist, tamanho
  máximo, remoção de chaves sensíveis e idempotency_key (header
  idempotency-key / x-github-delivery / x-gitlab-event-uuid, corpo
  event_id/idempotency_key ou hash determinístico do conteúdo).
  A API do ORI continua obrigada a vincular token <-> tenant.
- HTTP: timeout, sem seguir redirect (não vaza Authorization), retry
  com a mesma Idempotency-Key e saída de erro tratada (502 genérico
  no webhook; alerta + StopAndError no agendamento). O token da API
  só vai para ORI_API_URL, nunca para ORI_NOTIFY_URL.
- SOAR (05): dry-run, aprovação registrada no ORI por aprovador
  autenticado (separação de funções e expiração no servidor); o link
  de retomada do Wait apenas acorda o workflow, que então consulta o
  status autoritativo na API antes de executar somente o request_id
  original, com idempotency própria. Recusa/expiração são auditadas.
"""
import json
import re
import sys
import uuid
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "automations" / "n8n" / "workflows"
API = "={{ $env.ORI_API_URL }}"
NS = uuid.UUID("6f1d2c3a-0000-4000-8000-000000000001")  # namespace fixo p/ ids determinísticos
SECRET_IF = ("={{ !!$env.ORI_WEBHOOK_SECRET && $env.ORI_WEBHOOK_SECRET.length >= 32 && "
             "(($json.headers?.['x-ori-webhook-secret'] || $json.headers?.['x-gitlab-token'] || '') "
             "=== $env.ORI_WEBHOOK_SECRET) }}")
FOOTER = ("\nSegurança: webhook exige x-ori-webhook-secret; tenant validado; "
          "idempotência + retry; segredos só via env. Ver docs/n8n.md.")


def _id(slug, name):
    return str(uuid.uuid5(NS, f"ori-n8n:{slug}:{name}"))


def node(slug, name, typ, x, params=None, tv=1, y=300, **extra):
    n = {"parameters": params or {}, "id": _id(slug, name), "name": name,
         "type": typ, "typeVersion": tv, "position": [x, y]}
    n.update(extra)
    return n


def webhook(slug, name, path, x=0):
    return node(slug, name, "n8n-nodes-base.webhook", x,
                {"httpMethod": "POST", "path": path, "responseMode": "responseNode",
                 "options": {}}, 2)


def schedule(slug, name, cron, x=0):
    return node(slug, name, "n8n-nodes-base.scheduleTrigger", x,
                {"rule": {"interval": [{"field": "cronExpression", "expression": cron}]}}, 1.2)


def http(slug, name, method, url, x, body=None, auth=True, idem=None, tenant=None,
         y=300, tries=3):
    headers = [{"name": "Content-Type", "value": "application/json"}]
    if auth:  # token só para a API do ORI, nunca p/ notify/terceiros
        headers.insert(0, {"name": "Authorization",
                           "value": "=Bearer {{ $env.ORI_API_TOKEN }}"})
    if idem:
        headers.append({"name": "Idempotency-Key", "value": idem})
    if tenant:
        headers.append({"name": "X-ORI-Tenant-Id", "value": tenant})
    p = {"method": method, "url": url, "sendHeaders": True,
         "headerParameters": {"parameters": headers},
         "options": {"timeout": 30000,
                     "redirect": {"redirect": {"followRedirects": False}}}}
    if body:
        p.update({"sendBody": True, "contentType": "json",
                  "specifyBody": "json", "jsonBody": body})
    # Retry só é seguro porque toda chamada leva Idempotency-Key estável.
    return node(slug, name, "n8n-nodes-base.httpRequest", x, p, 4.2, y=y,
                retryOnFail=True, maxTries=tries, waitBetweenTries=5000,
                onError="continueErrorOutput")


def code(slug, name, js, x, y=300):
    return node(slug, name, "n8n-nodes-base.code", x, {"jsCode": js}, 2, y=y)


def ifnode(slug, name, cond, x, y=300):
    return node(slug, name, "n8n-nodes-base.if", x,
                {"conditions": {"options": {"caseSensitive": True, "leftValue": "",
                                            "typeValidation": "loose"},
                                "conditions": [{"id": _id(slug, name + ":cond"),
                                                "leftValue": cond, "rightValue": True,
                                                "operator": {"type": "boolean",
                                                             "operation": "true"}}],
                                "combinator": "and"}, "options": {}}, 2, y=y)


def respond(slug, name, x, body_expr, status=200, y=300):
    return node(slug, name, "n8n-nodes-base.respondToWebhook", x,
                {"respondWith": "json", "responseBody": body_expr,
                 "options": {"responseCode": status,
                             "responseHeaders": {"entries": [
                                 {"name": "Content-Type", "value": "application/json"}]}}},
                1.1, y=y)


def stop_error(slug, name, message, x, y=520):
    return node(slug, name, "n8n-nodes-base.stopAndError", x,
                {"errorMessage": message}, 1, y=y)


def sticky(slug, text):
    return node(slug, "Nota", "n8n-nodes-base.stickyNote", -300,
                {"content": text, "height": 220, "width": 360}, 1, y=180)


def wf(slug, name, nodes, edges, note, timeout=300):
    names = [n["name"] for n in nodes]
    if len(names) != len(set(names)):
        raise ValueError(f"{slug}: nomes de nós duplicados")
    conns = {}
    for src, dst, out in edges:
        if src not in names or dst not in names:
            raise ValueError(f"{slug}: aresta inválida {src} -> {dst}")
        conns.setdefault(src, {}).setdefault("main", [])
        while len(conns[src]["main"]) <= out:
            conns[src]["main"].append([])
        conns[src]["main"][out].append({"node": dst, "type": "main", "index": 0})
    settings = {"executionOrder": "v1", "timezone": "America/Sao_Paulo",
                "saveDataSuccessExecution": "none",  # payload não fica no histórico
                "saveDataErrorExecution": "all", "saveManualExecutions": False}
    if timeout:  # SOAR aguarda aprovação: sem timeout de execução
        settings["executionTimeout"] = timeout
    return {"name": name, "nodes": [sticky(slug, note + FOOTER)] + nodes,
            "connections": conns, "active": False, "settings": settings,
            "pinData": {}, "meta": {"templateCredsSetupCompleted": False},
            "tags": [{"name": "ori-siem"}]}


VALIDATE = r"""
// Valida envelope multi-tenant. Nunca lança: devolve valid=false + error_code
// para o IF responder 400 genérico (sem detalhe interno ao chamador).
const j = $input.first().json || {};
const headers = j.headers || {}, query = j.query || {};
let body = j.body;
const fail = (error_code) => [{ json: { valid: false, error_code } }];
const TENANT = /^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$/;
const IDEM = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/;
const ENVS = ['prod', 'staging', 'lab', 'dev'];
const SENSITIVE = /^(authorization|proxy-authorization|x-ori-webhook-secret|x-gitlab-token|password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|secret|__proto__|constructor|prototype)$/i;
function clean(v, depth) {
  if (depth > 10) return null;
  if (Array.isArray(v)) return v.map((i) => clean(i, depth + 1));
  if (v && typeof v === 'object') {
    const o = {};
    for (const [k, val] of Object.entries(v)) if (!SENSITIVE.test(k)) o[k] = clean(val, depth + 1);
    return o;
  }
  return v;
}
function fnv(s) { // hash determinístico p/ idempotência de retry idêntico
  let h = 0xcbf29ce484222325n;
  for (let i = 0; i < s.length; i++) { h ^= BigInt(s.charCodeAt(i)); h = (h * 0x100000001b3n) & 0xffffffffffffffffn; }
  return 'fnv1a64-' + h.toString(16).padStart(16, '0');
}
if (body === undefined || body === null) return fail('body_obrigatorio');
if (!__ALLOW_ARRAY__ && (typeof body !== 'object' || Array.isArray(body))) return fail('body_deve_ser_objeto');
if (typeof body !== 'object') return fail('body_deve_ser_objeto');
let raw; try { raw = JSON.stringify(body); } catch (e) { return fail('body_invalido'); }
if (raw.length > 1000000) return fail('payload_muito_grande');
const bodyObj = Array.isArray(body) ? {} : body;
const tenants = [headers['x-ori-tenant-id'], bodyObj.tenant_id, query.tenant_id]
  .filter((t) => t !== undefined && t !== null && t !== '');
if (!tenants.length) return fail('tenant_id_obrigatorio');
if (tenants.some((t) => typeof t !== 'string' || !TENANT.test(t))) return fail('tenant_id_invalido');
if (new Set(tenants).size > 1) return fail('tenant_id_divergente');
const environment = bodyObj.environment || 'prod';
if (!ENVS.includes(environment)) return fail('environment_invalido');
if (__REQUIRE_ACTION__ && (typeof bodyObj.action !== 'string' || !bodyObj.action.trim() || bodyObj.action.length > 128))
  return fail('action_obrigatoria');
let idem = headers['idempotency-key'] || headers['x-github-delivery'] ||
  headers['x-gitlab-event-uuid'] || bodyObj.idempotency_key || bodyObj.event_id || '';
if (idem && (typeof idem !== 'string' || !IDEM.test(idem))) return fail('idempotency_key_invalida');
if (!idem && __REQUIRE_IDEMPOTENCY__) return fail('idempotency_key_obrigatoria');
if (!idem) idem = fnv(tenants[0] + ':' + raw);
return [{ json: { valid: true, tenant_id: tenants[0], environment,
  idempotency_key: idem, source: '__SLUG__',
  received_at: new Date().toISOString(), payload: clean(body, 0) } }];
""".strip()


def validate_js(slug, require_idempotency=False, allow_array=False, require_action=False):
    return (VALIDATE.replace("__SLUG__", slug)
            .replace("__REQUIRE_IDEMPOTENCY__", str(require_idempotency).lower())
            .replace("__ALLOW_ARRAY__", str(allow_array).lower())
            .replace("__REQUIRE_ACTION__", str(require_action).lower()))


def webhook_head(slug, path, **validate_kw):
    """Webhook -> segredo (401) -> envelope (400). Devolve nós/arestas e x livre."""
    n = [webhook(slug, "Webhook", path),
         ifnode(slug, "Segredo válido?", SECRET_IF, 220),
         respond(slug, "Responder 401", 440,
                 "={{ JSON.stringify({ok:false,error:'nao_autorizado'}) }}", 401, y=520),
         code(slug, "Validar envelope", validate_js(slug, **validate_kw), 440),
         ifnode(slug, "Envelope válido?", "={{ $json.valid === true }}", 660),
         respond(slug, "Responder 400", 880,
                 "={{ JSON.stringify({ok:false,error:$json.error_code}) }}", 400, y=520)]
    e = [("Webhook", "Segredo válido?", 0), ("Segredo válido?", "Validar envelope", 0),
         ("Segredo válido?", "Responder 401", 1), ("Validar envelope", "Envelope válido?", 0),
         ("Envelope válido?", "Responder 400", 1)]
    return n, e, 880  # próximo x (saída verdadeira do IF de envelope)


def simple_webhook(slug, title, endpoint, note, **validate_kw):
    n, e, x = webhook_head(slug, f"ori-{slug}", **validate_kw)
    n += [http(slug, "Enviar ao ORI SIEM", "POST", f"{API}{endpoint}", x,
               "={{ JSON.stringify($json) }}",
               idem="={{ $json.idempotency_key }}", tenant="={{ $json.tenant_id }}"),
          respond(slug, "Responder 202", x + 220,
                  "={{ JSON.stringify({ok:true,status:'aceito',"
                  "idempotency_key:$('Validar envelope').first().json.idempotency_key}) }}", 202),
          respond(slug, "Responder 502", x + 220,
                  "={{ JSON.stringify({ok:false,error:'upstream_indisponivel',"
                  "idempotency_key:$('Validar envelope').first().json.idempotency_key}) }}",
                  502, y=520)]
    e += [("Envelope válido?", "Enviar ao ORI SIEM", 0),
          ("Enviar ao ORI SIEM", "Responder 202", 0),
          ("Enviar ao ORI SIEM", "Responder 502", 1)]  # saída 1 = erro do HTTP
    return slug, wf(slug, title, n, e, note)


def simple_schedule(slug, title, cron, endpoint, note, method="POST", slot="yyyy-MM-dd"):
    if not re.fullmatch(r"(\S+ ){4}\S+", cron):
        raise ValueError(f"{slug}: cron inválido {cron!r}")
    idem = f"={{{{ '{slug}-' + $now.toFormat('{slot}') }}}}"
    body = None
    if method == "POST":
        body = ("={{ JSON.stringify({trigger:'schedule',workflow:'" + slug + "',"
                "tenant_id:$env.ORI_TENANT_ID||'all-tenants',"
                f"scheduled_slot:$now.toFormat('{slot}'),at:$now.toISO()}}) }}}}")
    n = [schedule(slug, "Agendamento", cron),
         http(slug, "Chamar ORI SIEM", method, f"{API}{endpoint}", 220, body,
              idem=idem, tenant="={{ $env.ORI_TENANT_ID || 'all-tenants' }}"),
         code(slug, "Resumir resultado",
              "const j=$input.first().json||{};"
              f"return [{{json:{{ok:true,workflow:'{slug}',at:new Date().toISOString(),"
              "result_keys:Object.keys(j).slice(0,20)}}}}];", 440),
         http(slug, "Alertar falha", "POST", "={{ $env.ORI_NOTIFY_URL }}", 440,
              "={{ JSON.stringify({tipo:'workflow_falhou',workflow:'" + slug + "',"
              "at:$now.toISO(),detalhe:String($json.error?.message||'erro upstream').slice(0,300)}) }}",
              auth=False, idem=f"={{{{ '{slug}-alerta-' + $now.toFormat('{slot}') }}}}",
              y=520, tries=2),
         stop_error(slug, "Falhar execução",
                    f"Workflow {slug}: chamada ao ORI SIEM falhou após retries.", 660)]
    e = [("Agendamento", "Chamar ORI SIEM", 0),
         ("Chamar ORI SIEM", "Resumir resultado", 0),
         ("Chamar ORI SIEM", "Alertar falha", 1),
         ("Alertar falha", "Falhar execução", 0),
         ("Alertar falha", "Falhar execução", 1)]  # alerta falhar não mascara a falha
    return slug, wf(slug, title, n, e, note)


def soar():
    slug = "05-soar-aprovacao-humana"
    n, e, x = webhook_head(slug, "ori-soar", require_idempotency=True, require_action=True)
    prep = (
        "const j=$input.first().json||{};const v=$('Validar envelope').first().json;"
        "const request_id=j.request_id||j.id||'';"
        "const ok=/^[A-Za-z0-9][A-Za-z0-9._:-]{3,127}$/.test(request_id);"
        "return [{json:{valid:ok,error_code:ok?undefined:'request_id_ausente',request_id,"
        "tenant_id:v.tenant_id,environment:v.environment,action:v.payload.action,"
        "idempotency_key:v.idempotency_key}}];")
    audit_body = lambda evento, status: (
        "={{ JSON.stringify({evento:'" + evento + "',"
        "tenant_id:$('Preparar aprovação').first().json.tenant_id,"
        "request_id:$('Preparar aprovação').first().json.request_id,"
        f"status:'{status}',at:$now.toISO()}}) }}}}")
    req = "$('Preparar aprovação').first().json.request_id"
    ten = "$('Preparar aprovação').first().json.tenant_id"
    n += [
        http(slug, "Registrar solicitação (dry-run)", "POST", f"{API}/api/v1/soar/requests", x,
             "={{ JSON.stringify({...$json,dry_run:true,approval_required:true}) }}",
             idem="={{ $json.idempotency_key }}", tenant="={{ $json.tenant_id }}"),
        respond(slug, "Responder 502 registro", x + 220,
                "={{ JSON.stringify({ok:false,error:'upstream_indisponivel'}) }}", 502, y=520),
        code(slug, "Preparar aprovação", prep, x + 220),
        ifnode(slug, "request_id válido?", "={{ $json.valid === true }}", x + 440),
        respond(slug, "Responder 502 contrato", x + 660,
                "={{ JSON.stringify({ok:false,error:'upstream_indisponivel'}) }}", 502, y=520),
        # Notify é serviço interno confiável do ORI: resume_url é capacidade
        # de acordar o workflow e NUNCA deve ir a e-mail/chat do aprovador.
        http(slug, "Pedir aprovação humana", "POST", "={{ $env.ORI_NOTIFY_URL }}", x + 660,
             "={{ JSON.stringify({tipo:'aprovacao_soar',tenant_id:$json.tenant_id,"
             "request_id:$json.request_id,action:$json.action,resume_url:$execution.resumeUrl,"
             "instrucao:'Aprovar/recusar no ORI autenticado; o ORI retoma o workflow.'}) }}",
             auth=False, idem="={{ $json.request_id + ':notify-approval' }}",
             tenant="={{ $json.tenant_id }}"),
        respond(slug, "Responder 502 notificação", x + 880,
                "={{ JSON.stringify({ok:false,error:'notificacao_indisponivel',"
                "request_id:$('Preparar aprovação').first().json.request_id}) }}", 502, y=520),
        respond(slug, "Responder 202 pendente", x + 880,
                "={{ JSON.stringify({ok:true,status:'pending_approval',"
                "request_id:$('Preparar aprovação').first().json.request_id}) }}", 202),
        node(slug, "Aguardar aprovação humana", "n8n-nodes-base.wait", x + 1100,
             {"resume": "webhook",
              "options": {"webhookSuffix": "aprovacao", "limitWaitTime": True,
                          "limitType": "hours", "limitAmount": 24}}, 1.1),
        # O payload da retomada é ignorado: o status autoritativo vem da API.
        http(slug, "Verificar aprovação no ORI", "GET",
             f"={{{{ $env.ORI_API_URL + '/api/v1/soar/requests/' + encodeURIComponent({req}) + '/approval' }}}}",
             x + 1320, idem=f"={{{{ {req} + ':verify' }}}}", tenant=f"={{{{ {ten} }}}}"),
        http(slug, "Auditar falha de verificação", "POST", f"{API}/api/v1/audit", x + 1540,
             audit_body("soar_verificacao_falhou", "erro"),
             idem=f"={{{{ {req} + ':audit-verify-error' }}}}", tenant=f"={{{{ {ten} }}}}",
             y=740),
        ifnode(slug, "Aprovado no ORI?",
               "={{ $json.status === 'approved' && !!$json.approver_id && "
               "(!$json.requested_by || $json.approver_id !== $json.requested_by) }}", x + 1540),
        http(slug, "Executar ação aprovada", "POST", f"{API}/api/v1/soar/execute", x + 1760,
             f"={{{{ JSON.stringify({{request_id:{req},tenant_id:{ten}}}) }}}}",
             idem=f"={{{{ {req} + ':execute' }}}}", tenant=f"={{{{ {ten} }}}}"),
        http(slug, "Auditar recusa ou expiração", "POST", f"{API}/api/v1/audit", x + 1760,
             audit_body("soar_nao_aprovado", "recusado_ou_expirado"),
             idem=f"={{{{ {req} + ':audit-refusal' }}}}", tenant=f"={{{{ {ten} }}}}",
             y=520),
        http(slug, "Auditar execução", "POST", f"{API}/api/v1/audit", x + 1980,
             audit_body("soar_executado", "executado"),
             idem=f"={{{{ {req} + ':audit-executed' }}}}", tenant=f"={{{{ {ten} }}}}"),
        http(slug, "Auditar falha de execução", "POST", f"{API}/api/v1/audit", x + 1980,
             audit_body("soar_execucao_falhou", "erro"),
             idem=f"={{{{ {req} + ':audit-execute-error' }}}}", tenant=f"={{{{ {ten} }}}}",
             y=520),
        stop_error(slug, "Falhar execução SOAR",
                   "SOAR: verificação/execução/auditoria falhou; ver auditoria do ORI.",
                   x + 2200, y=520),
    ]
    e += [("Envelope válido?", "Registrar solicitação (dry-run)", 0),
          ("Registrar solicitação (dry-run)", "Preparar aprovação", 0),
          ("Registrar solicitação (dry-run)", "Responder 502 registro", 1),
          ("Preparar aprovação", "request_id válido?", 0),
          ("request_id válido?", "Pedir aprovação humana", 0),
          ("request_id válido?", "Responder 502 contrato", 1),
          ("Pedir aprovação humana", "Responder 202 pendente", 0),
          ("Pedir aprovação humana", "Responder 502 notificação", 1),
          ("Responder 202 pendente", "Aguardar aprovação humana", 0),
          ("Aguardar aprovação humana", "Verificar aprovação no ORI", 0),
          ("Verificar aprovação no ORI", "Aprovado no ORI?", 0),
          ("Verificar aprovação no ORI", "Auditar falha de verificação", 1),
          ("Aprovado no ORI?", "Executar ação aprovada", 0),
          ("Aprovado no ORI?", "Auditar recusa ou expiração", 1),
          ("Executar ação aprovada", "Auditar execução", 0),
          ("Executar ação aprovada", "Auditar falha de execução", 1),
          ("Auditar falha de verificação", "Falhar execução SOAR", 0),
          ("Auditar falha de verificação", "Falhar execução SOAR", 1),
          ("Auditar falha de execução", "Falhar execução SOAR", 0),
          ("Auditar falha de execução", "Falhar execução SOAR", 1),
          ("Auditar recusa ou expiração", "Falhar execução SOAR", 1),
          ("Auditar execução", "Falhar execução SOAR", 1)]
    return slug, wf(slug, "ORI 05 - SOAR com aprovação humana", n, e,
                    "Ação destrutiva: dry-run + aprovação humana registrada no ORI "
                    "(autenticada, separação de funções, expira em 24 h). O link de "
                    "retomada só acorda o workflow; executa apenas o request_id "
                    "original após status 'approved' confirmado na API.",
                    timeout=0)


def build():
    items = [
        simple_webhook("01-ingestao-logs", "ORI 01 - Ingestão de logs",
                       "/api/v1/ingest",
                       "Webhook de logs (objeto ou array). Tenant via header/corpo/query.",
                       allow_array=True),
        simple_schedule("02-cti-feeds", "ORI 02 - CTI feeds (MISP/OpenCTI/abuse.ch)",
                        "0 */2 * * *", "/api/v1/cti/sync",
                        "Sincroniza feeds CTI respeitando licença/TTL/confiança no ORI.",
                        slot="yyyy-MM-dd-HH"),
        simple_schedule("03-vulnerabilidades-kev-epss",
                        "ORI 03 - Vulnerabilidades KEV/EPSS/NVD/OSV",
                        "30 3 * * *", "/api/v1/vuln/sync",
                        "Atualiza KEV, EPSS, NVD, OSV e GitHub Advisory; priorização no ORI."),
        simple_webhook("04-alertas-triagem", "ORI 04 - Triagem de alertas",
                       "/api/v1/alerts/triage",
                       "Recebe alerta, valida tenant e envia para triagem/priorização."),
        soar(),
        simple_webhook("06-tickets", "ORI 06 - Tickets/ITSM", "/api/v1/tickets",
                       "Abre/atualiza ticket (ITSM configurado no ORI). "
                       "Idempotency-Key obrigatória: retry não duplica ticket.",
                       require_idempotency=True),
        simple_webhook("07-notificacoes", "ORI 07 - Notificações", "/api/v1/notify",
                       "Roteia notificações conforme severidade e tenant. "
                       "Idempotency-Key obrigatória: retry não renotifica.",
                       require_idempotency=True),
        simple_schedule("08-dashboards-refresh", "ORI 08 - Dashboards refresh",
                        "*/15 * * * *", "/api/v1/dashboards/refresh",
                        "Atualiza agregações dos dashboards.", slot="yyyy-MM-dd-HH-mm"),
        simple_schedule("09-backup", "ORI 09 - Backup", "0 2 * * *",
                        "/api/v1/backup/run",
                        "Backup diário idempotente por dia; teste restore periodicamente."),
        simple_schedule("10-healthcheck", "ORI 10 - Healthcheck", "*/5 * * * *",
                        "/healthz", "Healthcheck a cada 5 min; falha alerta e marca "
                        "a execução como erro.", method="GET", slot="yyyy-MM-dd-HH-mm"),
        simple_schedule("11-qualidade-testes", "ORI 11 - Qualidade e testes",
                        "0 6 * * 1-5", "/api/v1/quality/run",
                        "Dispara suite de qualidade/testes e registra resultado."),
        simple_webhook("12-github-ci", "ORI 12 - GitHub CI", "/api/v1/ci/github",
                       "GitHub Actions: proxy valida HMAC e injeta x-ori-webhook-secret; "
                       "tenant_id na query da URL do webhook; idempotência via "
                       "x-github-delivery."),
        simple_webhook("13-gitlab-ci", "ORI 13 - GitLab CI", "/api/v1/ci/gitlab",
                       "GitLab CI: secret token = ORI_WEBHOOK_SECRET (x-gitlab-token); "
                       "tenant_id na query; idempotência via x-gitlab-event-uuid."),
        simple_schedule("14-cloud-custos", "ORI 14 - Cloud custos/FinOps",
                        "0 7 * * *", "/api/v1/cloud/costs",
                        "Coleta custos cloud e alerta desvio de orçamento."),
        simple_schedule("15-cloud-saude", "ORI 15 - Cloud saúde", "*/10 * * * *",
                        "/api/v1/cloud/health", "Saúde de VM/serviços cloud.",
                        method="GET", slot="yyyy-MM-dd-HH-mm"),
        simple_schedule("16-relatorio-executivo", "ORI 16 - Relatório executivo semanal",
                        "0 8 * * 1", "/api/v1/reports/executive",
                        "Relatório executivo semanal (tenant em ORI_TENANT_ID ou todos)."),
        simple_schedule("17-relatorio-sla-mttr", "ORI 17 - Relatório SLA/MTTR",
                        "0 8 * * *", "/api/v1/reports/sla", "SLA, MTTD e MTTR diários."),
        simple_webhook("18-identidade-ueba", "ORI 18 - Identidade/UEBA",
                       "/api/v1/identity/events",
                       "Eventos IAM/UEBA (login, MFA, privilégio) para correlação."),
        simple_webhook("19-ativos-asm", "ORI 19 - Ativos/ASM", "/api/v1/assets/sync",
                       "Sincroniza ativos e superfície de ataque (ASM)."),
        simple_webhook("20-endpoint-edr", "ORI 20 - Endpoint/EDR", "/api/v1/edr/events",
                       "Alertas EDR normalizados para o caso único."),
        simple_webhook("21-rede-ndr", "ORI 21 - Rede/NDR", "/api/v1/ndr/events",
                       "Eventos NDR/Zeek/Suricata para correlação."),
        simple_webhook("22-cloud-cspm", "ORI 22 - Cloud CSPM/CNAPP",
                       "/api/v1/cloud/findings", "Achados CSPM/CNAPP/Kubernetes."),
        simple_webhook("23-ot-ics", "ORI 23 - OT/ICS (passivo)", "/api/v1/ot/events",
                       "Eventos OT passivos; nenhuma ação automática em OT."),
        simple_schedule("24-compliance-lgpd-iso", "ORI 24 - Compliance LGPD/ISO",
                        "0 9 1 * *", "/api/v1/compliance/report",
                        "Evidências mensais LGPD/ISO 27001.", slot="yyyy-MM"),
        simple_webhook("25-casos-dfir", "ORI 25 - Casos/DFIR", "/api/v1/cases",
                       "Abre/atualiza caso DFIR. Idempotency-Key obrigatória.",
                       require_idempotency=True),
        simple_schedule("26-retencao-arquivamento", "ORI 26 - Retenção e arquivamento",
                        "30 1 * * *", "/api/v1/retention/run",
                        "Retenção hot/warm/cold e arquivamento WORM (idempotente por dia)."),
    ]
    slugs = [s for s, _ in items]
    if len(slugs) != len(set(slugs)):
        raise ValueError("slugs duplicados")
    return items


def main(argv=None):
    check = "--check" in (argv if argv is not None else sys.argv[1:])
    items = build()
    expected = {f"{slug}.json": json.dumps(data, ensure_ascii=False, indent=2) + "\n"
                for slug, data in items}
    if check:
        problems = []
        for name, text in expected.items():
            path = OUT / name
            if not path.exists() or path.read_text() != text:
                problems.append(f"desatualizado: {name}")
        for path in sorted(OUT.glob("*.json")):
            if path.name not in expected:
                problems.append(f"extra/obsoleto: {path.name}")
        if problems:
            print("\n".join(problems))
            return 1
        print(f"{len(items)} workflows n8n ok em {OUT}")
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in expected.items():
        (OUT / name).write_text(text)
    print(f"{len(items)} workflows n8n gerados em {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
