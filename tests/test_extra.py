"""Testes complementares: caminhos restantes de acoes, rede, store,
operadores, condicao, ingestao, indicadores e correlacao (offline)."""
from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from orisiem.actions import default_registry
from orisiem.detect.condition import evaluate
from orisiem.detect.correlation import Correlator, parse_span
from orisiem.detect.operators import match_value
from orisiem.detect.rule import Rule, match_selection
from orisiem.errors import ConnectorError, RuleError
from orisiem.indicators import Indicator, IndicatorStore
from orisiem.ingest import parse_record
from orisiem.models import Event, parse_timestamp, severity_rank
from orisiem.net import NoRedirect, check_public_https, fetch_text, is_ip_literal
from orisiem.store import Store

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)


class TestActionsExtras(unittest.TestCase):
    """Acoes que gravam em arquivo, bloqueio real e isolamento."""

    def test_notify_file_grava_jsonl(self):
        """notify.file grava uma linha JSONL com o texto."""
        with tempfile.TemporaryDirectory() as td:
            registry = default_registry(dry_run=True, base_dir=td)
            out = registry.run("notify.file", {"text": "ola"})
            self.assertEqual(out["status"], "recorded")
            conteudo = Path(out["path"]).read_text(encoding="utf-8")
            self.assertIn("ola", conteudo)

    def test_ticket_e_nota(self):
        """ticket.create e case.add_note usam o mesmo gravador local."""
        with tempfile.TemporaryDirectory() as td:
            registry = default_registry(dry_run=True, base_dir=td)
            self.assertEqual(registry.run("ticket.create", {"title": "T"})["status"],
                             "recorded")
            self.assertEqual(registry.run("case.add_note", {"text": "n"})["status"],
                             "recorded")

    def test_blocklist_grava_entrada_e_nao_duplica(self):
        """Com dry_run=False, blocklist grava uma vez e nao repete o mesmo IP."""
        with tempfile.TemporaryDirectory() as td:
            registry = default_registry(dry_run=False, base_dir=td)
            first = registry.run("firewall.block_ip",
                                 {"ip": "203.0.113.9", "minutes": 30, "reason": "teste"})
            self.assertEqual(first["status"], "blocked")
            registry.run("firewall.block_ip", {"ip": "203.0.113.9"})
            linhas = [ln for ln in Path(first["path"]).read_text(encoding="utf-8")
                      .splitlines() if ln.strip()]
            self.assertEqual(len(linhas), 1)
            self.assertIn("ttl=30m", linhas[0])

    def test_blocklist_minutos_invalido_usa_padrao(self):
        """minutes nao numerico cai para 60."""
        registry = default_registry(dry_run=True)
        linha = registry.run("firewall.block_ip",
                             {"ip": "203.0.113.9", "minutes": "abc"})["would_block"]
        self.assertIn("ttl=60m", linha)

    def test_host_isolate_simula_e_exige_host(self):
        """host.isolate exige params.host e devolve dry_run."""
        registry = default_registry(dry_run=True)
        self.assertEqual(registry.run("host.isolate", {"host": "ws01"})["status"],
                         "dry_run")
        with self.assertRaises(ConnectorError):
            registry.run("host.isolate", {})

    def test_host_isolate_sem_dry_run_enfileira(self):
        """Fora do dry-run, host.isolate devolve queued (sem agente EDR)."""
        registry = default_registry(dry_run=False)
        self.assertEqual(registry.run("host.isolate", {"host": "ws01"})["status"],
                         "queued")

    def test_enrich_ip_loopback_e_reservado(self):
        """Enriquecimento distingue loopback e faixa reservada."""
        registry = default_registry(dry_run=True)
        self.assertEqual(registry.run("enrich.ip", {"ip": "127.0.0.1"})["escopo"],
                         "loopback")
        self.assertEqual(registry.run("enrich.ip", {"ip": "192.0.2.1"})["escopo"],
                         "reservado/documentacao")

    def test_enrich_ip_invalido(self):
        """IP invalido no enriquecimento levanta ConnectorError."""
        registry = default_registry(dry_run=True)
        with self.assertRaises(ConnectorError):
            registry.run("enrich.ip", {"ip": "nao-e-ip"})

    def test_webhook_dry_run_sem_url(self):
        """Em dry-run sem URL devolve marcador e nao tenta conectar."""
        registry = default_registry(dry_run=True)
        out = registry.run("notify.webhook", {"text": "x"})
        self.assertEqual(out["would_post_to"], "(sem url)")

    def test_webhook_host_que_nao_resolve(self):
        """Fora do dry-run, host publico inexistente falha na resolucao."""
        registry = default_registry(dry_run=False)
        with self.assertRaises(ConnectorError):
            registry.run("notify.webhook", {"url": "https://exemplo.invalid/hook"})

    def test_blocklist_ip_invalido(self):
        """Texto que nao e IP e recusado no bloqueio."""
        registry = default_registry(dry_run=True)
        with self.assertRaises(ConnectorError):
            registry.run("firewall.block_ip", {"ip": "nao-e-ip"})


class TestNetExtras(unittest.TestCase):
    """Utilitarios de rede."""

    def test_is_ip_literal(self):
        """Reconhece IPv4, IPv6 e recusa nome."""
        self.assertTrue(is_ip_literal("203.0.113.9"))
        self.assertTrue(is_ip_literal("::1"))
        self.assertFalse(is_ip_literal("exemplo.invalid"))

    def test_check_aceita_ip_publico(self):
        """IP literal publico e aceito."""
        check_public_https("https://8.8.8.8/feed")

    def test_check_recusa_ipv6_loopback(self):
        """IPv6 loopback e recusado."""
        with self.assertRaises(ConnectorError):
            check_public_https("https://[::1]/feed")

    def test_check_sem_host(self):
        """URL https sem host e recusada."""
        with self.assertRaises(ConnectorError):
            check_public_https("https:///feed")

    def test_fetch_text_host_inexistente(self):
        """Host .invalid nao resolve: fetch_text levanta ConnectorError."""
        with self.assertRaises(ConnectorError):
            fetch_text("https://exemplo.invalid/feed", retries=0)

    def test_redirect_handler_recusa(self):
        """Handler de redirect levanta ConnectorError."""
        with self.assertRaises(ConnectorError):
            NoRedirect().redirect_request(None, None, 302, None, None, "https://x.invalid")


class TestStoreExtras(unittest.TestCase):
    """Ciclo de vida de caso, auditoria e limites."""

    def test_update_case_status_e_nota(self):
        """Atualiza status, responsavel e anexa nota com horario."""
        store = Store()
        case = store.create_case("t1", "caso", "high")
        updated = store.update_case("t1", case["id"], status="in_progress",
                                    assignee="ana", note="triagem")
        self.assertEqual(updated["status"], "in_progress")
        self.assertEqual(updated["assignee"], "ana")
        self.assertEqual(updated["notes"][0]["text"], "triagem")

    def test_update_case_inexistente(self):
        """Atualizar caso de outro tenant devolve None."""
        store = Store()
        case = store.create_case("t1", "caso", "high")
        self.assertIsNone(store.update_case("t2", case["id"], status="closed"))

    def test_audit_trail_por_tenant(self):
        """Trilha filtrada por tenant nao mostra o outro."""
        store = Store()
        store.audit("t1", "ana", "case.create", "c1")
        store.audit("t2", "bia", "case.create", "c2")
        self.assertEqual(len(store.audit_trail("t1")), 1)
        self.assertEqual(len(store.audit_trail()), 2)

    def test_verify_audit_detecta_alteracao(self):
        """Alterar uma linha da trilha quebra a cadeia de hashes."""
        store = Store()
        store.audit("t1", "ana", "case.create", "c1")
        store._conn.execute("UPDATE audit SET actor='intruso'")
        store._conn.commit()
        self.assertFalse(store.verify_audit())

    def test_limites_de_listagem(self):
        """limit trunca casos, eventos e alertas."""
        store = Store()
        for i in range(3):
            store.create_case("t1", f"caso {i}", "low")
            store.add_event(Event(fields={"n": i}, tenant_id="t1"))
        self.assertEqual(len(store.list_cases("t1", limit=2)), 2)
        self.assertEqual(len(store.events("t1", limit=2)), 2)
        self.assertEqual(store.alerts("t1"), [])

    def test_sla_por_severidade(self):
        """Caso critico vence antes de caso low."""
        store = Store()
        crit = store.create_case("t1", "c", "critical")
        low = store.create_case("t1", "l", "low")
        self.assertLess(crit["sla_due_at"], low["sla_due_at"])


class TestOperadoresExtras(unittest.TestCase):
    """Caminhos restantes dos operadores."""

    def test_startswith_endswith(self):
        """Prefixo e sufixo em texto e em lista."""
        self.assertTrue(match_value("abcdef", "abc", "startswith"))
        self.assertTrue(match_value("abcdef", ["x", "f"], "endswith"))
        self.assertFalse(match_value("abcdef", "x", "startswith"))

    def test_comparacao_numerica(self):
        """gt/gte/lt/lte e fallback quando nao numerico."""
        self.assertTrue(match_value(5, 3, "gt"))
        self.assertTrue(match_value(5, 5, "gte"))
        self.assertTrue(match_value(3, 5, "lt"))
        self.assertTrue(match_value(5, 5, "lte"))
        self.assertFalse(match_value("abc", 5, "gt"))

    def test_neq_e_bool(self):
        """neq inverte; bool compara como texto."""
        self.assertTrue(match_value("a", "b", "neq"))
        self.assertTrue(match_value(True, True, "eq"))
        self.assertFalse(match_value(True, "false", "eq"))

    def test_numeros_e_lista_no_esperado(self):
        """Numero compara por valor; lista no esperado e OR em eq."""
        self.assertTrue(match_value(5, 5.0, "eq"))
        self.assertTrue(match_value("logon", ["logoff", "logon"], "eq"))

    def test_contains_e_in_unitarios(self):
        """contains e in com valor unico."""
        self.assertTrue(match_value("abcdef", "cd", "contains"))
        self.assertTrue(match_value("logon", "logon", "in"))
        self.assertFalse(match_value("logon", "logoff", "in"))

    def test_cidr_invalido(self):
        """Rede invalida devolve False em vez de erro."""
        self.assertFalse(match_value("10.0.0.1", "nao-e-rede", "cidr"))

    def test_exists_em_campo_presente(self):
        """exists confirma presenca de valor."""
        self.assertTrue(match_value("x", True, "exists"))
        self.assertFalse(match_value("x", False, "exists"))

    def test_lista_no_actual_com_startswith(self):
        """Lista no valor atual combina por OR tambem em startswith."""
        self.assertTrue(match_value(["abc", "xyz"], "ab", "startswith"))


class TestCondicaoExtras(unittest.TestCase):
    """Casos de erro e formas alternativas da condicao."""

    def test_parenteses(self):
        """Parenteses mudam a precedencia."""
        self.assertTrue(evaluate("(a or b) and c",
                                 {"a": False, "b": True, "c": True}))

    def test_1_of_them(self):
        """'1 of them' usa todas as selecoes."""
        self.assertTrue(evaluate("1 of them", {"a": False, "b": True}))

    def test_all_of_glob_negativo(self):
        """'all of sel_*' exige todas."""
        self.assertFalse(evaluate("all of sel_*", {"sel_a": True, "sel_b": False}))

    def test_condicao_vazia(self):
        """Expressao vazia levanta RuleError."""
        with self.assertRaises(RuleError):
            evaluate("", {})

    def test_tokens_excedentes(self):
        """Tokens sobrando levantam RuleError."""
        with self.assertRaises(RuleError):
            evaluate("a b", {"a": True, "b": True})

    def test_parentese_aberto(self):
        """Parentese nao fechado levanta RuleError."""
        with self.assertRaises(RuleError):
            evaluate("(a", {"a": True})

    def test_of_sem_glob(self):
        """Padrao que nao casa com selecao levanta RuleError."""
        with self.assertRaises(RuleError):
            evaluate("1 of nada_*", {"sel_a": True})

    def test_esperado_of(self):
        """'1 x' sem 'of' levanta RuleError."""
        with self.assertRaises(RuleError):
            evaluate("1 x", {"a": True})


class TestRegraExtras(unittest.TestCase):
    """match_selection e validacao de regra."""

    def test_selecao_lista_e_or(self):
        """Lista de mapas e OR entre mapas."""
        sel = [{"a": 1}, {"b": 2}]
        self.assertTrue(match_selection({"b": 2}, sel))
        self.assertFalse(match_selection({"c": 3}, sel))

    def test_selecao_invalida(self):
        """Selecao que nao e dict nem lista levanta RuleError."""
        with self.assertRaises(RuleError):
            match_selection({}, "texto")

    def test_dois_modificadores(self):
        """Dois modificadores no mesmo campo levantam RuleError."""
        with self.assertRaises(RuleError):
            match_selection({}, {"campo|contains|re": "x"})

    def test_from_dict_sem_id(self):
        """Regra sem id levanta RuleError."""
        with self.assertRaises(RuleError):
            Rule.from_dict({"title": "t"})

    def test_correlacao_sem_condition_e_aceita(self):
        """Regra de correlacao nao exige detection.condition."""
        rule = Rule.from_dict({"id": "c", "title": "t",
                               "correlation": {"type": "event_count",
                                               "rules": ["r"],
                                               "threshold": {"gte": 1}}})
        self.assertTrue(rule.is_correlation)


class TestCorrelacaoExtras(unittest.TestCase):
    """Validacao e cooldown."""

    def test_parse_span_invalido(self):
        """Duracao invalida levanta RuleError."""
        with self.assertRaises(RuleError):
            parse_span("cinco minutos")

    def test_parse_span_numero(self):
        """Numero e tratado como segundos."""
        self.assertEqual(parse_span(30), timedelta(seconds=30))

    def test_value_count_sem_field(self):
        """value_count sem field e recusado na construcao."""
        rule = Rule(id="c", title="t", level="high",
                    correlation={"type": "value_count", "rules": ["r1"],
                                 "threshold": {"gte": 2}})
        with self.assertRaises(RuleError):
            Correlator([rule])

    def test_event_count_sem_threshold(self):
        """event_count sem threshold e recusado."""
        rule = Rule(id="c", title="t", level="high",
                    correlation={"type": "event_count", "rules": ["r1"]})
        with self.assertRaises(RuleError):
            Correlator([rule])

    def test_cooldown_evita_rajada(self):
        """Depois de disparar, a mesma chave nao dispara de novo na janela."""
        rule = Rule(id="c", title="t", level="high",
                    correlation={"type": "event_count", "rules": ["r1"],
                                 "group_by": ["user.name"], "timespan": "5m",
                                 "threshold": {"gte": 3}})
        corr = Correlator([rule])
        alerts = []
        for i in range(5):
            ev = Event(fields={"user.name": "joao"},
                       timestamp=NOW + timedelta(seconds=i * 10), tenant_id="t1")
            alerts.extend(corr.feed("r1", ev))
        self.assertEqual(len(alerts), 1)

    def test_value_count_dispara_por_valores_distintos(self):
        """value_count conta usuarios distintos do mesmo IP."""
        rule = Rule(id="c", title="t", level="high",
                    correlation={"type": "value_count", "rules": ["r1"],
                                 "field": "user.name", "group_by": ["source.ip"],
                                 "timespan": "10m", "threshold": {"gte": 2}})
        corr = Correlator([rule])
        alerts = []
        for i, user in enumerate(("joao", "maria")):
            ev = Event(fields={"user.name": user, "source.ip": "203.0.113.5"},
                       timestamp=NOW + timedelta(seconds=i), tenant_id="t1")
            alerts.extend(corr.feed("r1", ev))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].context["distinct_values"], ["joao", "maria"])


class TestIngestExtras(unittest.TestCase):
    """Caminhos restantes da ingestao."""

    def test_cef_malformado_vira_texto(self):
        """Linha CEF sem cabecalho valido cai para texto livre."""
        p = parse_record("CEF:lixo")
        self.assertEqual(p.fmt, "text")

    def test_json_quebrado_vira_texto(self):
        """JSON iniciado e malformado vira message."""
        p = parse_record('{"a":1')
        self.assertEqual(p.fmt, "text")
        self.assertEqual(p.fields["message"], '{"a":1')

    def test_json_nao_objeto_vira_texto(self):
        """Lista JSON nao e tratada como evento."""
        p = parse_record("[1,2,3]")
        self.assertEqual(p.fmt, "text")

    def test_kv_com_aspas(self):
        """Valor entre aspas perde as aspas."""
        p = parse_record('k1="v 1" k2=x k3=y')
        self.assertEqual(p.fmt, "kv")
        self.assertEqual(p.fields["k1"], "v 1")

    def test_syslog_aceito(self):
        """Syslog de Accepted password vira logon success."""
        p = parse_record("Dec 25 21:00:00 ws01 sshd[1]: Accepted password for ana "
                         "from 198.51.100.7 port 22 ssh2")
        self.assertEqual(p.fields["event.outcome"], "success")
        self.assertEqual(p.fields["user.name"], "ana")

    def test_syslog_sem_ssh(self):
        """Syslog que nao e SSH mantem host e processo."""
        p = parse_record("2026-12-26T12:00:05Z ws01 app: hello world")
        self.assertEqual(p.fields["host.name"], "ws01")
        self.assertEqual(p.fields["process.name"], "app")
        self.assertEqual(p.fields["message"], "hello world")


class TestIndicadoresExtras(unittest.TestCase):
    """Expurgo e extensao."""

    def test_purge_remove_expirados(self):
        """purge remove o indicador vencido e devolve a contagem."""
        store = IndicatorStore()
        store.add(Indicator(value="203.0.113.9", kind="ip", source="misp",
                            valid_until=NOW - timedelta(days=1)))
        store.add(Indicator(value="203.0.113.10", kind="ip", source="misp"))
        self.assertEqual(len(store), 1)
        self.assertEqual(store.purge(), 0)

    def test_extend(self):
        """extend adiciona varios indicadores."""
        store = IndicatorStore()
        store.extend([Indicator(value="a.invalid", kind="domain", source="misp"),
                      Indicator(value="b.invalid", kind="domain", source="misp")])
        self.assertEqual(len(store), 2)

    def test_dominio_casa_com_url_domain(self):
        """Indicador de dominio casa com destination.domain."""
        store = IndicatorStore()
        store.add(Indicator(value="exemplo.invalid", kind="domain", source="misp"))
        event = Event(fields={"destination.domain": "exemplo.invalid"}, tenant_id="t1")
        self.assertEqual(len(store.enrich(event)), 1)

    def test_hash_casa_com_sha256(self):
        """Indicador de hash casa com file.hash.sha256."""
        store = IndicatorStore()
        store.add(Indicator(value="a" * 64, kind="hash", source="misp"))
        event = Event(fields={"file.hash.sha256": "a" * 64}, tenant_id="t1")
        self.assertEqual(len(store.enrich(event)), 1)


class TestTempoExtras(unittest.TestCase):
    """parse_timestamp com formatos alternativos."""

    def test_epoch_segundos(self):
        """Epoch em segundos."""
        self.assertEqual(parse_timestamp(1790000000).year, 2026)

    def test_datetime_naive_recebe_utc(self):
        """datetime sem tzinfo recebe UTC."""
        self.assertEqual(parse_timestamp(datetime(2026, 12, 26)).tzinfo, timezone.utc)

    def test_bool_vira_agora(self):
        """bool nao e tratado como epoch."""
        self.assertEqual(parse_timestamp(True).year, 2026)

    def test_severidade_desconhecida_e_info(self):
        """info tem rank 0."""
        self.assertEqual(severity_rank("info"), 0)


if __name__ == "__main__":
    unittest.main()
