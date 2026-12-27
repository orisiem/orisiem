"""Valida workflows n8n: grafo, segurança, idempotência/retry/erro e o JS.

Sem rede nem credenciais: o JS dos Code nodes e as expressões críticas
(segredo do webhook, aprovação SOAR) são executados localmente com Node,
quando disponível, sobre fixtures sintéticas.
"""
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WF = ROOT / "automations" / "n8n" / "workflows"
SECRET = re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|"
                    r"-----BEGIN|password\s*[:=]\s*['\"][^'\"]+|"
                    r"Bearer\s+(?!\{\{)[A-Za-z0-9._-]{8,})", re.I)
NODE = shutil.which("node")


def load(name):
    return json.loads((WF / name).read_text())


def nodes_by_name(data):
    return {n["name"]: n for n in data["nodes"]}


def edges(data):
    for src, conns in data["connections"].items():
        for out, targets in enumerate(conns["main"]):
            for t in targets:
                yield src, t["node"], out


def reachable(data, start, banned=()):
    adj = {}
    for src, dst, _ in edges(data):
        adj.setdefault(src, []).append(dst)
    seen, stack = set(), [start]
    while stack:
        cur = stack.pop()
        if cur in seen or cur in banned:
            continue
        seen.add(cur)
        stack.extend(adj.get(cur, []))
    return seen


def run_js(code, payload, validated=None):
    """Executa jsCode de Code node com $input/$ sintéticos; devolve o retorno."""
    script = (
        f"const $input={{first:()=>({{json:{json.dumps(payload)}}})}};"
        f"const $=(n)=>({{first:()=>({{json:{json.dumps(validated or {})}}})}});"
        f"const r=(()=>{{{code}}})();console.log(JSON.stringify(r));")
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True,
                         timeout=30)
    if out.returncode != 0:
        raise AssertionError(f"node falhou: {out.stderr}")
    return json.loads(out.stdout)[0]["json"]


def run_expr(expr, json_obj, env=None):
    """Avalia expressão n8n ={{ ... }} com $json/$env sintéticos."""
    assert expr.startswith("={{") and expr.endswith("}}"), expr
    script = (f"const $json={json.dumps(json_obj)};"
              f"const $env={json.dumps(env or {})};"
              f"console.log(JSON.stringify({expr[3:-2]}));")
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True,
                         timeout=30)
    if out.returncode != 0:
        raise AssertionError(f"node falhou: {out.stderr}")
    return json.loads(out.stdout)


class TestCatalogoEGrafo(unittest.TestCase):
    def files(self):
        return sorted(WF.glob("*.json"))

    def test_catalogo_exato_26(self):
        self.assertEqual(len(self.files()), 26)
        prefixes = [f.name[:2] for f in self.files()]
        self.assertEqual(prefixes, [f"{i:02d}" for i in range(1, 27)])

    def test_json_grafo_e_metadados(self):
        webhook_paths = []
        for f in self.files():
            data = json.loads(f.read_text())
            by_name = nodes_by_name(data)
            self.assertEqual(len(by_name), len(data["nodes"]), f.name)  # nomes únicos
            ids = [n["id"] for n in data["nodes"]]
            self.assertEqual(len(set(ids)), len(ids), f.name)
            for i in ids:
                uuid.UUID(i)
            self.assertTrue(data["name"].startswith("ORI"), f.name)
            self.assertFalse(data["active"], f.name)  # importa inativo
            self.assertEqual(data["settings"]["timezone"], "America/Sao_Paulo", f.name)
            self.assertEqual(data["settings"]["saveDataSuccessExecution"], "none", f.name)
            self.assertFalse(data["settings"]["saveManualExecutions"], f.name)
            self.assertIn("stickyNote", [n["type"].split(".")[-1] for n in data["nodes"]])
            triggers = [n for n in data["nodes"]
                        if n["type"].endswith((".webhook", ".scheduleTrigger"))]
            self.assertEqual(len(triggers), 1, f.name)
            for n in triggers:
                if n["type"].endswith(".webhook"):
                    webhook_paths.append(n["parameters"]["path"])
                    self.assertEqual(n["parameters"]["httpMethod"], "POST", f.name)
            seen = reachable(data, triggers[0]["name"])
            for n in data["nodes"]:  # nada órfão/inatingível (exceto a nota)
                if not n["type"].endswith(".stickyNote"):
                    self.assertIn(n["name"], seen, f"{f.name}:{n['name']}")
            for src, dst, out in edges(data):
                self.assertIn(src, by_name, f.name)
                self.assertIn(dst, by_name, f.name)
                self.assertIn(out, (0, 1), f.name)
            for n in data["nodes"]:  # IF sempre com os dois ramos ligados
                if n["type"].endswith(".if"):
                    outs = data["connections"][n["name"]]["main"]
                    self.assertEqual(len(outs), 2, f"{f.name}:{n['name']}")
                    self.assertTrue(all(outs), f"{f.name}:{n['name']}")
        self.assertEqual(len(webhook_paths), len(set(webhook_paths)))

    def test_crons_validos(self):
        ranges = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
        for f in self.files():
            for n in load(f.name)["nodes"]:
                if not n["type"].endswith(".scheduleTrigger"):
                    continue
                cron = n["parameters"]["rule"]["interval"][0]["expression"]
                fields = cron.split()
                self.assertEqual(len(fields), 5, f"{f.name}:{cron}")
                for field, (lo, hi) in zip(fields, ranges):
                    for part in field.split(","):
                        base = part.split("/")[0]
                        if base == "*":
                            continue
                        for v in base.split("-"):
                            self.assertTrue(v.isdigit() and lo <= int(v) <= hi,
                                            f"{f.name}:{cron}")


class TestSegurancaEHttp(unittest.TestCase):
    def files(self):
        return sorted(WF.glob("*.json"))

    def test_sem_credenciais_embutidas(self):
        for f in self.files():
            text = f.read_text()
            self.assertIsNone(SECRET.search(text), f.name)
            self.assertNotIn('"credentials"', text, f.name)
            self.assertNotIn("http://", text, f.name)  # URL só via env
            self.assertIn("$env.ORI_API_URL", text, f.name)

    def test_todo_webhook_exige_segredo_antes_de_validar(self):
        for f in self.files():
            data = load(f.name)
            if not any(n["type"].endswith(".webhook") for n in data["nodes"]):
                continue
            by_name = nodes_by_name(data)
            self.assertIn("Segredo válido?", by_name, f.name)
            cond = by_name["Segredo válido?"]["parameters"]["conditions"]["conditions"][0]
            self.assertIn("ORI_WEBHOOK_SECRET", cond["leftValue"], f.name)
            self.assertIn(">= 32", cond["leftValue"], f.name)
            es = set(edges(data))
            self.assertIn(("Webhook", "Segredo válido?", 0), es, f.name)
            self.assertIn(("Segredo válido?", "Validar envelope", 0), es, f.name)
            self.assertIn(("Segredo válido?", "Responder 401", 1), es, f.name)
            self.assertIn(("Envelope válido?", "Responder 400", 1), es, f.name)
            resp401 = by_name["Responder 401"]["parameters"]
            self.assertEqual(resp401["options"]["responseCode"], 401, f.name)

    def test_http_retry_idempotencia_erro_e_token_so_na_api(self):
        for f in self.files():
            data = load(f.name)
            for n in data["nodes"]:
                if not n["type"].endswith(".httpRequest"):
                    continue
                tag = f"{f.name}:{n['name']}"
                self.assertTrue(n["retryOnFail"], tag)
                self.assertGreaterEqual(n["maxTries"], 2, tag)
                self.assertGreater(n["waitBetweenTries"], 0, tag)
                self.assertEqual(n["onError"], "continueErrorOutput", tag)
                self.assertEqual(n["parameters"]["options"]["timeout"], 30000, tag)
                redirect = n["parameters"]["options"]["redirect"]["redirect"]
                self.assertFalse(redirect["followRedirects"], tag)
                headers = {h["name"]: h["value"] for h in
                           n["parameters"]["headerParameters"]["parameters"]}
                self.assertIn("Idempotency-Key", headers, tag)
                url = n["parameters"]["url"]
                if "ORI_NOTIFY_URL" in url:  # token nunca vaza p/ notify
                    self.assertNotIn("Authorization", headers, tag)
                    self.assertNotIn("ORI_API_TOKEN", json.dumps(n), tag)
                else:
                    self.assertIn("ORI_API_URL", url, tag)
                    self.assertEqual(headers.get("Authorization"),
                                     "=Bearer {{ $env.ORI_API_TOKEN }}", tag)
                    self.assertIn("X-ORI-Tenant-Id", headers, tag)
                outs = data["connections"].get(n["name"], {}).get("main", [])
                self.assertGreaterEqual(len(outs), 2, tag)  # saída de erro ligada
                self.assertTrue(outs[1], tag)

    def test_agendamento_idempotente_por_slot_e_alerta_sem_token(self):
        for f in self.files():
            data = load(f.name)
            if not any(n["type"].endswith(".scheduleTrigger") for n in data["nodes"]):
                continue
            by_name = nodes_by_name(data)
            headers = {h["name"]: h["value"] for h in by_name["Chamar ORI SIEM"]
                       ["parameters"]["headerParameters"]["parameters"]}
            self.assertIn("$now.toFormat", headers["Idempotency-Key"], f.name)
            self.assertIn(f.stem, headers["Idempotency-Key"], f.name)
            es = set(edges(data))
            self.assertIn(("Chamar ORI SIEM", "Alertar falha", 1), es, f.name)
            self.assertIn(("Alertar falha", "Falhar execução", 0), es, f.name)
            self.assertIn(("Alertar falha", "Falhar execução", 1), es, f.name)


class TestSoarAprovacao(unittest.TestCase):
    def setUp(self):
        self.data = load("05-soar-aprovacao-humana.json")
        self.by_name = nodes_by_name(self.data)

    def test_executar_so_apos_wait_verificacao_e_aprovacao(self):
        # Remover qualquer guarda torna "Executar" inatingível.
        for guard in ("Aguardar aprovação humana", "Verificar aprovação no ORI",
                      "Aprovado no ORI?", "Pedir aprovação humana",
                      "Registrar solicitação (dry-run)"):
            seen = reachable(self.data, "Webhook", banned={guard})
            self.assertNotIn("Executar ação aprovada", seen, guard)
        preds = [(s, o) for s, d, o in edges(self.data)
                 if d == "Executar ação aprovada"]
        self.assertEqual(preds, [("Aprovado no ORI?", 0)])
        es = set(edges(self.data))
        self.assertIn(("Aprovado no ORI?", "Auditar recusa ou expiração", 1), es)
        self.assertIn(("Executar ação aprovada", "Auditar execução", 0), es)
        self.assertIn(("Executar ação aprovada", "Auditar falha de execução", 1), es)

    def test_dry_run_wait_com_limite_e_execucao_por_request_id(self):
        text = json.dumps(self.data)
        self.assertIn("dry_run:true", text)
        self.assertIn("approval_required:true", text)
        wait = self.by_name["Aguardar aprovação humana"]["parameters"]
        self.assertEqual(wait["resume"], "webhook")
        self.assertTrue(wait["options"]["limitWaitTime"])
        self.assertEqual(wait["options"]["limitAmount"], 24)
        execute = self.by_name["Executar ação aprovada"]["parameters"]
        # Executa o request_id original, nunca o payload de quem retomou.
        self.assertIn("Preparar aprovação", execute["jsonBody"])
        self.assertNotIn("$json.query", text)
        self.assertNotIn("aprovado=sim", text)
        verify = self.by_name["Verificar aprovação no ORI"]["parameters"]
        self.assertEqual(verify["method"], "GET")
        self.assertIn("/approval", verify["url"])
        notify = self.by_name["Pedir aprovação humana"]["parameters"]
        self.assertIn("resumeUrl", notify["jsonBody"])
        self.assertNotIn("ORI_API_TOKEN", json.dumps(notify))

    @unittest.skipUnless(NODE, "node indisponível")
    def test_expressao_aprovacao(self):
        cond = self.by_name["Aprovado no ORI?"]["parameters"]["conditions"]["conditions"][0]
        expr = cond["leftValue"]
        self.assertTrue(run_expr(expr, {"status": "approved", "approver_id": "ana",
                                        "requested_by": "bob"}))
        self.assertFalse(run_expr(expr, {"status": "approved", "approver_id": "bob",
                                         "requested_by": "bob"}))  # sem separação
        self.assertFalse(run_expr(expr, {"status": "pending", "approver_id": "ana"}))
        self.assertFalse(run_expr(expr, {"status": "expired", "approver_id": "ana"}))
        self.assertFalse(run_expr(expr, {"status": "approved"}))  # sem aprovador
        self.assertFalse(run_expr(expr, {"aprovado": "sim"}))  # payload da retomada


@unittest.skipUnless(NODE, "node indisponível")
class TestValidacaoJs(unittest.TestCase):
    def validate_code(self, name):
        return nodes_by_name(load(name))["Validar envelope"]["parameters"]["jsCode"]

    def test_segredo_webhook_expressao(self):
        data = load("04-alertas-triagem.json")
        cond = nodes_by_name(data)["Segredo válido?"]["parameters"]["conditions"]["conditions"][0]
        expr, secret = cond["leftValue"], "s" * 40
        ok = {"headers": {"x-ori-webhook-secret": secret}}
        self.assertTrue(run_expr(expr, ok, {"ORI_WEBHOOK_SECRET": secret}))
        self.assertTrue(run_expr(expr, {"headers": {"x-gitlab-token": secret}},
                                 {"ORI_WEBHOOK_SECRET": secret}))
        self.assertFalse(run_expr(expr, {"headers": {"x-ori-webhook-secret": "errado"}},
                                  {"ORI_WEBHOOK_SECRET": secret}))
        self.assertFalse(run_expr(expr, ok, {}))  # sem env: falha fechado
        self.assertFalse(run_expr(expr, {"headers": {"x-ori-webhook-secret": "curto"}},
                                  {"ORI_WEBHOOK_SECRET": "curto"}))  # < 32
        self.assertFalse(run_expr(expr, {"headers": {}}, {"ORI_WEBHOOK_SECRET": secret}))

    def test_envelope_valido_e_limpeza(self):
        code = self.validate_code("04-alertas-triagem.json")
        r = run_js(code, {"headers": {"x-ori-tenant-id": "tenant-a"}, "query": {},
                          "body": {"tenant_id": "tenant-a", "event_id": "evt-123456",
                                   "password": "x", "nested": {"api_key": "y", "v": 1},
                                   "__proto__": {"polluted": True}}})
        self.assertTrue(r["valid"])
        self.assertEqual(r["idempotency_key"], "evt-123456")
        self.assertNotIn("password", r["payload"])
        self.assertNotIn("api_key", r["payload"]["nested"])
        self.assertNotIn("__proto__", r["payload"])

    def test_envelope_rejeicoes(self):
        code = self.validate_code("04-alertas-triagem.json")
        cases = [
            ({"headers": {}, "query": {}, "body": {}}, "tenant_id_obrigatorio"),
            ({"headers": {"x-ori-tenant-id": "tenant-a"}, "query": {},
              "body": {"tenant_id": "outro-tenant"}}, "tenant_id_divergente"),
            ({"headers": {}, "query": {}, "body": {"tenant_id": "tenant;drop"}},
             "tenant_id_invalido"),
            ({"headers": {}, "query": {},
              "body": {"tenant_id": "tenant-a", "environment": "prod;rm"}},
             "environment_invalido"),
            ({"headers": {}, "query": {}, "body": [1, 2]}, "body_deve_ser_objeto"),
            ({"headers": {}, "query": {}}, "body_obrigatorio"),
            ({"headers": {"idempotency-key": "curta"}, "query": {},
              "body": {"tenant_id": "tenant-a"}}, "idempotency_key_invalida"),
        ]
        for payload, expected in cases:
            r = run_js(code, payload)
            self.assertFalse(r["valid"], payload)
            self.assertEqual(r["error_code"], expected, payload)

    def test_idempotencia_fontes_e_hash_deterministico(self):
        code = self.validate_code("12-github-ci.json")  # tenant na query, delivery id
        r = run_js(code, {"headers": {"x-github-delivery": "delivery-1234"},
                          "query": {"tenant_id": "tenant-a"}, "body": {"ref": "main"}})
        self.assertTrue(r["valid"])
        self.assertEqual(r["idempotency_key"], "delivery-1234")
        code04 = self.validate_code("04-alertas-triagem.json")
        payload = {"headers": {}, "query": {}, "body": {"tenant_id": "tenant-a", "v": 1}}
        a, b = run_js(code04, payload), run_js(code04, payload)
        self.assertEqual(a["idempotency_key"], b["idempotency_key"])  # retry igual
        payload["body"] = {"tenant_id": "tenant-a", "v": 2}
        self.assertNotEqual(a["idempotency_key"],
                            run_js(code04, payload)["idempotency_key"])

    def test_idempotencia_obrigatoria_e_array_so_na_ingestao(self):
        code06 = self.validate_code("06-tickets.json")
        r = run_js(code06, {"headers": {}, "query": {}, "body": {"tenant_id": "tenant-a"}})
        self.assertEqual(r["error_code"], "idempotency_key_obrigatoria")
        code01 = self.validate_code("01-ingestao-logs.json")
        r = run_js(code01, {"headers": {"x-ori-tenant-id": "tenant-a"}, "query": {},
                            "body": [{"msg": "log1"}, {"msg": "log2"}]})
        self.assertTrue(r["valid"])
        self.assertEqual(len(r["payload"]), 2)

    def test_soar_exige_action_e_preparar_aprovacao(self):
        code = self.validate_code("05-soar-aprovacao-humana.json")
        base = {"headers": {"idempotency-key": "soar-req-0001"}, "query": {}}
        r = run_js(code, {**base, "body": {"tenant_id": "tenant-a"}})
        self.assertEqual(r["error_code"], "action_obrigatoria")
        r = run_js(code, {**base, "body": {"tenant_id": "tenant-a",
                                           "action": "isolate_host"}})
        self.assertTrue(r["valid"])
        prep = nodes_by_name(load("05-soar-aprovacao-humana.json"))[
            "Preparar aprovação"]["parameters"]["jsCode"]
        validated = {"tenant_id": "tenant-a", "environment": "prod",
                     "payload": {"action": "isolate_host"},
                     "idempotency_key": "soar-req-0001"}
        self.assertTrue(run_js(prep, {"request_id": "req-1234"}, validated)["valid"])
        self.assertFalse(run_js(prep, {}, validated)["valid"])  # sem request_id
        self.assertFalse(run_js(prep, {"request_id": "../etc"}, validated)["valid"])


class TestGeradorComposeDocs(unittest.TestCase):
    def test_gerador_deterministico_e_check(self):
        spec = importlib.util.spec_from_file_location(
            "gen_n8n", ROOT / "scripts" / "generate_n8n_workflows.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.build(), mod.build())
        self.assertEqual(len(mod.build()), 26)
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" /
                               "generate_n8n_workflows.py"), "--check"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        with tempfile.TemporaryDirectory() as tmp:  # --check detecta arquivo extra
            mod.OUT = Path(tmp)
            for slug, data in mod.build():
                (mod.OUT / f"{slug}.json").write_text(
                    json.dumps(data, ensure_ascii=False, indent=2) + "\n")
            self.assertEqual(mod.main(["--check"]), 0)
            (mod.OUT / "99-obsoleto.json").write_text("{}")
            self.assertEqual(mod.main(["--check"]), 1)

    def test_compose_e_env_example(self):
        compose = (ROOT / "automations" / "n8n" / "docker-compose.yml").read_text()
        for needle in ("127.0.0.1:5678", "N8N_BLOCK_ENV_ACCESS_IN_NODE=false",
                       "ORI_WEBHOOK_SECRET=${ORI_WEBHOOK_SECRET:?",
                       "EXECUTIONS_DATA_PRUNE=true", "cap_drop",
                       "no-new-privileges", "N8N_IMAGE"):
            self.assertIn(needle, compose)
        env = (ROOT / "automations" / "n8n" / ".env.example").read_text()
        for var in ("N8N_ENCRYPTION_KEY", "ORI_API_URL", "ORI_API_TOKEN",
                    "ORI_WEBHOOK_SECRET", "ORI_NOTIFY_URL", "ORI_TENANT_ID",
                    "WEBHOOK_URL"):
            self.assertRegex(env, rf"(?m)^{var}=")
        for var in ("N8N_ENCRYPTION_KEY", "ORI_API_TOKEN", "ORI_WEBHOOK_SECRET"):
            self.assertRegex(env, rf"(?m)^{var}=$")  # sem segredo de exemplo

    def test_docs_cobrem_contrato(self):
        docs = (ROOT / "docs" / "n8n.md").read_text()
        for needle in ("x-ori-webhook-secret", "ORI_WEBHOOK_SECRET", "Idempotency-Key",
                       "pending_approval", "approver_id", "resume_url",
                       "Error Workflow", "America/Sao_Paulo", "--check",
                       "test_n8n_workflows", "token ↔ tenant"):
            self.assertIn(needle, docs)


if __name__ == "__main__":
    unittest.main()
