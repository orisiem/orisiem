"""Testes do nucleo ORI SIEM (offline, sem rede, sem dados reais)."""
from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from orisiem.dedup import dedup_key
from orisiem.detect.condition import evaluate
from orisiem.detect.operators import match_value
from orisiem.detect.rule import load_rules
from orisiem.errors import ConfigError, ConnectorError, ParseError, RuleError
from orisiem.indicators import Indicator, IndicatorStore
from orisiem.ingest import parse_record
from orisiem.models import Alert, Event, utcnow
from orisiem.normalize import normalize
from orisiem.risk import band, exposure_score, incident_score
from orisiem.store import Store
from orisiem.tenancy import lookup, parse_api_keys

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "rules"
PLAYBOOKS = ROOT / "playbooks"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)


class TestParsers(unittest.TestCase):
    """Parsers de ingestao: JSON, syslog, CEF, chave=valor e texto livre."""

    def test_syslog_ssh_falha(self):
        """Linha syslog de falha SSH vira logon com resultado failure."""
        p = parse_record(
            "2026-12-26T12:00:05Z ws01 sshd[123]: Failed password for root "
            "from 198.51.100.7 port 22 ssh2")
        self.assertEqual(p.fmt, "syslog")
        self.assertEqual(p.fields["event.action"], "logon")
        self.assertEqual(p.fields["event.outcome"], "failure")
        self.assertEqual(p.fields["user.name"], "root")
        self.assertEqual(p.fields["source.ip"], "198.51.100.7")
        self.assertEqual(p.fields["host.name"], "ws01")

    def test_syslog_rfc3164_usa_ano_corrente(self):
        """Syslog sem ano (Dec 25 21:00:00) recebe o ano corrente, nunca 1900."""
        p = parse_record(
            "Dec 25 21:00:00 ws01 sshd[1]: Accepted password for ana "
            "from 198.51.100.7 port 22 ssh2")
        self.assertEqual(p.fmt, "syslog")
        self.assertEqual(p.timestamp.year, utcnow().year)

    def test_json_achata_e_extrai(self):
        """JSON aninhado e achatado em chaves pontuadas e mantem o timestamp."""
        p = parse_record('{"@timestamp":"2026-12-26T12:00:00Z","event":'
                         '{"action":"logon"},"user":{"name":"ana"}}')
        self.assertEqual(p.fmt, "json")
        self.assertEqual(p.fields["event.action"], "logon")
        self.assertEqual(p.fields["user.name"], "ana")
        self.assertIsNotNone(p.timestamp)

    def test_cef(self):
        """Linha CEF traz cabecalho, severidade mapeada e extensao chave=valor."""
        p = parse_record("CEF:0|Acme|FW|1.0|100|Acesso negado|8|"
                         "src=203.0.113.9 dst=10.0.0.5 dpt=22 suser=ana")
        self.assertEqual(p.fmt, "cef")
        self.assertEqual(p.fields["source.ip"], "203.0.113.9")
        self.assertEqual(p.fields["event.severity"], "high")

    def test_kv(self):
        """Linha com tres ou mais pares chave=valor e tratada como kv."""
        p = parse_record("acao=login usuario=ana ip=203.0.113.5 status=ok")
        self.assertEqual(p.fmt, "kv")
        self.assertEqual(p.fields["usuario"], "ana")

    def test_texto_livre_nao_quebra(self):
        """Texto livre nao gera erro: vira campo message."""
        p = parse_record("linha qualquer sem estrutura")
        self.assertEqual(p.fields["message"], "linha qualquer sem estrutura")

    def test_registro_vazio(self):
        """Registro vazio levanta ParseError (vai para quarentena)."""
        with self.assertRaises(ParseError):
            parse_record("   ")


class TestOperadores(unittest.TestCase):
    """Operadores de comparacao de campo."""

    def test_eq_case_insensitive(self):
        """Igualdade de texto ignora maiusculas."""
        self.assertTrue(match_value("Logon", "logon", "eq"))

    def test_lista_no_actual_e_or(self):
        """Lista no valor atual do evento e combinada com OR, inclusive em in."""
        self.assertTrue(match_value(["22", "3389"], 3389, "in"))
        self.assertFalse(match_value(["22", "3389"], 8080, "in"))

    def test_contains_lista(self):
        """Lista no esperado em contains e OR entre itens."""
        self.assertTrue(match_value("powershell -enc abc", ["-enc", "-e "], "contains"))

    def test_cidr(self):
        """cidr aceita IP dentro da rede e recusa fora dela."""
        self.assertTrue(match_value("10.1.2.3", "10.0.0.0/8", "cidr"))
        self.assertFalse(match_value("203.0.113.5", "10.0.0.0/8", "cidr"))

    def test_glob_e_regex(self):
        """glob e re funcionam sobre texto."""
        self.assertTrue(match_value("a$", "*$", "glob"))
        self.assertTrue(match_value("ABC123", r"\d+", "re"))

    def test_regex_invalida_vira_rule_error(self):
        """Regex invalida vira RuleError, nao re.error cru."""
        with self.assertRaises(RuleError):
            match_value("abc", "[", "re")

    def test_operador_desconhecido(self):
        """Operador fora da allowlist levanta RuleError."""
        with self.assertRaises(RuleError):
            match_value("abc", "x", "explode")

    def test_none_nunca_casa(self):
        """Campo ausente nunca casa, exceto em exists."""
        self.assertFalse(match_value(None, "x", "eq"))
        self.assertTrue(match_value(None, False, "exists"))


class TestCondicao(unittest.TestCase):
    """Parser booleano de condicoes (sem eval)."""

    def test_precedencia(self):
        """and tem precedencia sobre or."""
        self.assertTrue(evaluate("a or b and c", {"a": True, "b": False, "c": False}))

    def test_negacao(self):
        """not inverte o resultado."""
        self.assertTrue(evaluate("not a", {"a": False}))

    def test_1_of(self):
        """'1 of padrao' casa quando qualquer selecao casa."""
        self.assertTrue(evaluate("1 of sel_*", {"sel_a": False, "sel_b": True}))

    def test_all_of_them(self):
        """'all of them' exige todas as selecoes."""
        self.assertTrue(evaluate("all of them", {"a": True, "b": True}))

    def test_selecao_desconhecida(self):
        """Selecao inexistente levanta RuleError."""
        with self.assertRaises(RuleError):
            evaluate("nao_existe", {"a": True})

    def test_condicao_profunda_nao_estoura(self):
        """Condicao muito longa vira RuleError, nao RecursionError."""
        with self.assertRaises(RuleError):
            evaluate("not " * 3000 + "a", {"a": True})


class TestRegras(unittest.TestCase):
    """Carregamento e validacao de regras YAML."""

    def test_carrega_diretorio(self):
        """Diretorio rules/ carrega todas as regras validas."""
        rules = load_rules([RULES])
        self.assertGreaterEqual(len(rules), 6)

    def test_regra_sem_condition_falha(self):
        """Regra sem detection.condition e recusada."""
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / "ruim.yml"
            file.write_text("id: x\ntitle: y\ndetection: {}\n", encoding="utf-8")
            with self.assertRaises(RuleError):
                load_rules([td])

    def test_duplicada_falha(self):
        """Id de regra duplicado entre arquivos e recusado."""
        with tempfile.TemporaryDirectory() as td:
            for name in ("a.yml", "b.yml"):
                (Path(td) / name).write_text(
                    "id: dup\ntitle: t\ndetection:\n  sel: {a: 1}\n  condition: sel\n",
                    encoding="utf-8")
            with self.assertRaises(RuleError):
                load_rules([td])


class TestCorrelacao(unittest.TestCase):
    """Correlacao temporal por janela deslizante."""

    def _engine(self):
        """Monta um Engine com as regras do repositorio."""
        from orisiem.detect.engine import Engine
        return Engine(load_rules([RULES]))

    def _ev(self, i: int, ip: str = "203.0.113.5") -> Event:
        """Cria evento de falha de logon deslocado i*20s no tempo."""
        return Event(fields=normalize({"event.action": "logon",
                                       "event.outcome": "failure",
                                       "user.name": "joao", "source.ip": ip}),
                     timestamp=NOW + timedelta(seconds=i * 20), tenant_id="t1")

    def test_bruteforce_dispara_no_quinto(self):
        """Cinco falhas em 5 minutos disparam a regra de forca bruta."""
        engine = self._engine()
        alerts = []
        for i in range(5):
            alerts.extend(engine.process(self._ev(i)))
        self.assertTrue(any(a.rule_id == "corr-bruteforce-001" for a in alerts))

    def test_evento_fora_de_ordem_nao_quebra_janela(self):
        """Evento fora de ordem nao corrompe a janela deslizante."""
        engine = self._engine()
        alerts = []
        for i in (0, 3, 1, 4, 2):
            alerts.extend(engine.process(self._ev(i)))
        self.assertTrue(any(a.rule_id == "corr-bruteforce-001" for a in alerts))


class TestRisco(unittest.TestCase):
    """Scoring de risco auditavel."""

    def test_exemplo_documentado(self):
        """Exemplo 90/80/70/80/60 produz 79."""
        self.assertEqual(incident_score(90, 80, 70, 80, 60), 79)

    def test_faixas(self):
        """Limiares de faixa: 85 critical, 70 high, 45 medium."""
        self.assertEqual(band(85), "critical")
        self.assertEqual(band(70), "high")
        self.assertEqual(band(45), "medium")
        self.assertEqual(band(44), "low")

    def test_exposure_com_kev(self):
        """KEV eleva o score de exposicao."""
        self.assertGreaterEqual(exposure_score(80, 70, 9.8, kev=True), 85)


class TestDedupEStore(unittest.TestCase):
    """Deduplicacao, casos e trilha de auditoria."""

    def test_chave_estavel_na_mesma_hora(self):
        """Mesmo bucket de tempo gera a mesma chave; tenant diferente muda a chave."""
        a = dedup_key("t1", "r1", "joao", NOW)
        b = dedup_key("t1", "r1", "joao", NOW + timedelta(minutes=5))
        c = dedup_key("t2", "r1", "joao", NOW)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_store_deduplica_alerta(self):
        """Alerta com a mesma dedup_key e recusado na segunda vez."""
        store = Store()
        alert = Alert(rule_id="r1", title="t", severity="high",
                      event_ids=("e1",), tenant_id="t1", dedup_key="k1")
        self.assertTrue(store.add_alert(alert))
        self.assertFalse(store.add_alert(alert))

    def test_auditoria_encadeada_integra(self):
        """Cadeia de hashes da trilha permanece integra apos gravacoes."""
        store = Store()
        store.audit("t1", "ana", "case.create", "c1")
        store.audit("t1", "ana", "case.update", "c1")
        self.assertTrue(store.verify_audit())

    def test_isolamento_entre_tenants(self):
        """Caso de um tenant nao aparece na listagem de outro."""
        store = Store()
        store.create_case("t1", "caso A", "high")
        self.assertEqual(store.list_cases("t2"), [])
        self.assertEqual(len(store.list_cases("t1")), 1)

    def test_eventos_isolados_por_tenant(self):
        """Evento de um tenant nao aparece na consulta de outro."""
        store = Store()
        store.add_event(Event(fields={"source.ip": "203.0.113.5"}, tenant_id="t1"))
        self.assertEqual(len(store.events("t1")), 1)
        self.assertEqual(store.events("t2"), [])

    def test_janela_respeita_maxlen(self):
        """Janela por tenant descarta os eventos mais antigos no limite."""
        store = Store(max_events=2)
        for i in range(3):
            store.add_event(Event(fields={"n": i}, tenant_id="t1"))
        self.assertEqual(len(store.events("t1")), 2)


class TestTenancy(unittest.TestCase):
    """RBAC por chave de API."""

    def test_permissoes(self):
        """Admin escreve caso; viewer nao; chave invalida nao autentica."""
        principals = parse_api_keys("chave-admin-1:t1:admin;chave-viewer-1:t1:viewer")
        admin = lookup(principals, "chave-admin-1")
        viewer = lookup(principals, "chave-viewer-1")
        self.assertTrue(admin and admin.can("case:write"))
        self.assertFalse(viewer and viewer.can("case:write"))
        self.assertIsNone(lookup(principals, "inexistente"))

    def test_spec_invalida(self):
        """Spec mal formada ou papel desconhecido levantam ConfigError."""
        with self.assertRaises(ConfigError):
            parse_api_keys("sem-formato")
        with self.assertRaises(ConfigError):
            parse_api_keys("chave12345:t1:superuser")


class TestIndicadores(unittest.TestCase):
    """Indicadores CTI com TLP e validade."""

    def test_enriquece_por_ip(self):
        """Indicador de IP casa com source.ip do evento."""
        store = IndicatorStore()
        store.add(Indicator(value="203.0.113.9", kind="ip", source="misp", confidence=80))
        event = Event(fields={"source.ip": "203.0.113.9"}, tenant_id="t1")
        self.assertEqual(len(store.enrich(event)), 1)

    def test_indicador_expirado_e_ignorado(self):
        """Indicador fora da validade nao entra no indice."""
        store = IndicatorStore()
        store.add(Indicator(value="203.0.113.9", kind="ip", source="misp",
                            valid_until=NOW - timedelta(days=1)))
        self.assertEqual(len(store), 0)


class TestSoar(unittest.TestCase):
    """Playbooks SOAR com aprovacao e render seguro."""

    def test_render_nao_acessa_atributo(self):
        """Render so le chaves de dados; atributo Python nao existe no contexto."""
        from orisiem.soar import render
        ctx = {"alert": {"context": {"source.ip": "203.0.113.10"}}}
        self.assertEqual(render("{{ alert.context.source.ip }}", ctx), "203.0.113.10")
        self.assertEqual(render("{{ alert.__class__ }}", ctx), "")

    def test_passo_com_aprovacao_pausa(self):
        """Passo com requires_approval pausa a execucao antes de rodar."""
        from orisiem.soar import ActionRegistry, Playbook, Runner, Step
        registry = ActionRegistry(dry_run=True)
        registry.register("notify.log", lambda p: {"status": "dry_run", "text": p.get("text")})
        playbook = Playbook(id="pb1", title="t", trigger={"rule_ids": ["r1"]},
                            steps=(Step(id="s1", action="notify.log", params={"text": "x"}),
                                   Step(id="s2", action="notify.log", params={"text": "y"},
                                        requires_approval=True)))
        execution = Runner(registry).run(playbook, Alert(rule_id="r1", title="t",
                                                         severity="high", event_ids=("e1",)))
        self.assertEqual(execution.status, "paused_approval")
        self.assertEqual(execution.trail[0]["status"], "ok")

    def test_acao_nao_registrada_e_recusada(self):
        """Acao fora da allowlist e recusada com ConnectorError."""
        from orisiem.soar import ActionRegistry
        with self.assertRaises(ConnectorError):
            ActionRegistry().run("shell.exec", {})

    def test_render_aninhado(self):
        """Params aninhados (dict dentro de dict) tambem sao renderizados."""
        from orisiem.soar import ActionRegistry, Playbook, Runner, Step
        captured: dict = {}
        registry = ActionRegistry(dry_run=True)
        registry.register("captura", lambda p: captured.update(p) or {"status": "ok"})
        playbook = Playbook(
            id="pb3", title="t", trigger={},
            steps=(Step(id="s1", action="captura",
                        params={"texto": "{{ alert.title }}",
                                "nested": {"ip": "{{ alert.context.source.ip }}"}}),))
        Runner(registry).run(playbook, Alert(rule_id="r1", title="titulo", severity="high",
                                             event_ids=("e1",),
                                             context={"source.ip": "203.0.113.10"}))
        self.assertEqual(captured["texto"], "titulo")
        self.assertEqual(captured["nested"]["ip"], "203.0.113.10")

    def test_retry_reexecuta_passo(self):
        """Passo com retries repete a acao apos ConnectorError."""
        from orisiem.soar import ActionRegistry, Playbook, Runner, Step
        calls = {"n": 0}

        def flaky(params):
            calls["n"] += 1
            if calls["n"] == 1:
                raise ConnectorError("falha temporaria")
            return {"status": "ok"}

        registry = ActionRegistry(dry_run=True)
        registry.register("flaky", flaky)
        playbook = Playbook(id="pb2", title="t", trigger={},
                            steps=(Step(id="s1", action="flaky", retries=1),))
        execution = Runner(registry).run(
            playbook, Alert(rule_id="r1", title="t", severity="high", event_ids=("e1",)))
        self.assertEqual(execution.status, "ok")
        self.assertEqual(execution.trail[0]["attempts"], 2)
        self.assertEqual(calls["n"], 2)

    def test_carrega_playbook_exemplo(self):
        """Playbook de exemplo carrega e o gatilho casa com alerta de forca bruta."""
        from orisiem.soar import load_playbooks
        playbooks = load_playbooks([PLAYBOOKS])
        self.assertEqual(len(playbooks), 1)
        self.assertEqual(playbooks[0].id, "pb-resposta-bruteforce")
        self.assertTrue(playbooks[0].triggered_by(
            Alert(rule_id="corr-bruteforce-001", title="t", severity="high",
                  event_ids=("e1",))))


if __name__ == "__main__":
    unittest.main()
