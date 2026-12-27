#!/usr/bin/env python3
"""QA 1 — testes unitários faltantes do core (src/siem_soar) e backend/mvp.

Somente dados sintéticos: IPs de documentação RFC 5737 (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), domínios .invalid, relógio fixo,
diretórios temporários, dry-run e zero rede.

Os bugs da auditoria QA (qa1-core.md) foram corrigidos e seus testes
promovidos de @unittest.expectedFailure a testes comuns de regressão
(bool/epoch, timestamp secundário, regex inválida, correlação fora de
ordem, normalize preservando timestamp, minutes, JSON não-dict).

Rode: python3 -m unittest tests.test_qa_core_quality -v
"""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "backend"))

import mvp as backend_mvp  # noqa: E402
from siem_soar import Engine, Event, IndicatorStore  # noqa: E402
from siem_soar.__main__ import main as cli_main  # noqa: E402
from siem_soar.connectors import (  # noqa: E402
    BlocklistConnector, ConnectorError, EnrichConnector, FileConnector,
    JsonlConnector, SyslogConnector, WebhookConnector, default_registry,
    normalize,
)
from siem_soar.correlation import Correlator, parse_timespan  # noqa: E402
from siem_soar.cti import CtiError  # noqa: E402
from siem_soar.ingest import (  # noqa: E402
    UniversalConnector, deduplicate_events, detect_format,
    normalize_severity, parse_any, parse_many, parse_timestamp_any,
)
from siem_soar.models import Alert, flatten, parse_timestamp, severity_rank  # noqa: E402
from siem_soar.playbooks import (  # noqa: E402
    Playbook, PlaybookError, PlaybookExecutor, eval_when, load_playbooks,
    render,
)
from siem_soar.rules import (  # noqa: E402
    Rule, RuleError, eval_condition, load_rules, match_selection, match_value,
)

T0 = datetime(2026, 12, 25, 21, 0, tzinfo=timezone.utc)
DOC_IP = "203.0.113.10"


def ev_at(minutes=0, **fields):
    """Event sintético no relógio fixo + `minutes`."""
    event = Event.from_dict(fields)
    event.timestamp = T0 + timedelta(minutes=minutes)
    return event


# ------------------------------------------------------------------ models
class TestModelsQA(unittest.TestCase):
    """Models: timestamp, severidade, flatten, Event/Alert e fingerprint."""
    def test_parse_timestamp_epoch_segundos_e_ms_equivalentes(self):
        self.assertEqual(parse_timestamp(1766700000),
                         parse_timestamp(1766700000000))
        self.assertEqual(parse_timestamp(1766700000).tzinfo, timezone.utc)

    def test_parse_timestamp_iso_naive_assume_utc_e_invalido_usa_agora(self):
        self.assertEqual(parse_timestamp("2026-12-25T21:00:00"),
                         datetime(2026, 12, 25, 21, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_timestamp("2026-12-25T18:00:00-03:00"), T0)
        fallback = parse_timestamp("não é data")
        self.assertIsNotNone(fallback.tzinfo)
        self.assertLess(abs((datetime.now(timezone.utc) - fallback)
                            .total_seconds()), 60)

    def test_parse_timestamp_bool_nao_e_epoch(self):
        self.assertNotEqual(parse_timestamp(True).year, 1970)

    def test_severity_rank_ordem_e_desconhecida(self):
        ranks = [severity_rank(s) for s in
                 ("informational", "low", "medium", "high", "critical")]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(severity_rank("HIGH"), severity_rank("high"))
        self.assertEqual(severity_rank("inventada"), severity_rank("low"))
        self.assertEqual(severity_rank(None), severity_rank("low"))

    def test_flatten_aninhado_lista_e_escalar(self):
        self.assertEqual(
            flatten({"a": {"b": 1}, "c": [1, 2], "d": "x"}),
            {"a.b": 1, "c": [1, 2], "d": "x"})
        self.assertEqual(flatten("solto"), {})
        self.assertEqual(flatten("solto", "campo"), {"campo": "solto"})

    def test_event_aliases_default_e_fingerprint(self):
        event = Event.from_dict({"src_ip": DOC_IP, "username": "alice"})
        self.assertEqual(event.get("source.ip"), DOC_IP)
        self.assertEqual(event.get("user.name"), "alice")
        self.assertEqual(event.get("host.name", "sem-host"), "sem-host")
        same = Event.from_dict({"src_ip": DOC_IP, "username": "alice"})
        self.assertEqual(event.fingerprint(), same.fingerprint())
        other = Event.from_dict({"src_ip": DOC_IP, "username": "bob"})
        self.assertNotEqual(event.fingerprint(), other.fingerprint())

    def test_event_from_dict_precedencia_timestamp(self):
        event = Event.from_dict({
            "@timestamp": "2026-12-25T21:00:00Z",
            "timestamp": "2026-01-01T00:00:00Z", "x": 1})
        self.assertEqual(event.timestamp, T0)
        self.assertNotIn("@timestamp", event.fields)

    def test_event_from_dict_nao_vaza_timestamp_secundario(self):
        event = Event.from_dict({
            "@timestamp": "2026-12-25T21:00:00Z",
            "timestamp": "2026-01-01T00:00:00Z"})
        self.assertNotIn("timestamp", event.fields)

    def test_alert_to_dict_serializavel(self):
        alert = Alert(rule_id="r1", title="T", severity="high",
                      event_ids=["e1"], created_at=T0)
        data = alert.to_dict()
        self.assertEqual(data["created_at"], T0.isoformat())
        json.dumps(data)  # não levanta


# ------------------------------------------------------------------- rules
class TestRulesQA(unittest.TestCase):
    """Rules: match_value, condições, erros e load_rules."""
    def test_match_value_exists_in_e_numericos(self):
        self.assertTrue(match_value(None, False, "exists"))
        self.assertFalse(match_value("x", False, "exists"))
        self.assertTrue(match_value("alice", ["bob", "ALICE"], "in"))
        self.assertFalse(match_value("alice", "bob", "in"))
        self.assertTrue(match_value("10", 5, "gt"))
        self.assertTrue(match_value(5, 5, "gte"))
        self.assertTrue(match_value(4, 5, "lt"))
        self.assertTrue(match_value(5, 5, "lte"))
        self.assertFalse(match_value("abc", 5, "gt"))  # não numérico

    def test_match_value_cidr_invalido_e_modificador_desconhecido(self):
        self.assertFalse(match_value("999.1.1.1", "10.0.0.0/8", "cidr"))
        self.assertFalse(match_value(DOC_IP, "rede-invalida", "cidr"))
        with self.assertRaises(RuleError):
            match_value("x", "y", "modificador-inventado")

    def test_match_value_bool_nao_casa_com_int(self):
        self.assertFalse(match_value(True, 1, None))
        self.assertFalse(match_value(1, True, None))
        self.assertTrue(match_value("true", True, None))
        self.assertTrue(match_value(2, [1, 2, 3], None))  # lista = OR

    # corrigido (SEC1-07): regex inválida vira RuleError
    def test_match_value_regex_invalida_vira_rule_error(self):
        with self.assertRaises(RuleError):
            match_value("abc", "[", "re")

    def test_match_selection_or_de_mapas_e_erros(self):
        event = Event.from_dict({"event.action": "logon",
                                 "user.name": "alice"})
        self.assertTrue(match_selection(event, [
            {"event.action": "logout"}, {"user.name": "alice"}]))
        self.assertFalse(match_selection(event, [
            {"event.action": "logout"}, {"user.name": "bob"}]))
        with self.assertRaises(RuleError):
            match_selection(event, {"user.name|contains|re": "a.*"})
        with self.assertRaises(RuleError):
            match_selection(event, "não é mapa")

    def test_eval_condition_precedencia_e_quantificadores(self):
        res = {"a": True, "b": False, "c": False,
               "sel_um": True, "sel_dois": False}
        self.assertTrue(eval_condition("a or b and c", res))  # and > or
        self.assertFalse(eval_condition("(a or b) and c", res))
        self.assertTrue(eval_condition("not b and a", res))
        self.assertTrue(eval_condition("1 of sel_*", res))
        self.assertFalse(eval_condition("all of sel_*", res))
        self.assertTrue(eval_condition("1 of them", res))
        self.assertFalse(eval_condition("all of them", res))

    def test_eval_condition_erros(self):
        for cond in ("", "desconhecida", "(a", "a b", "1 sel_*",
                     "1 of nada_*", "a and"):
            with self.assertRaises(RuleError, msg=cond):
                eval_condition(cond, {"a": True})

    def test_rule_from_dict_erros_e_correlacao_sem_condition(self):
        with self.assertRaises(RuleError):
            Rule.from_dict({"title": "sem id"})
        with self.assertRaises(RuleError):
            Rule.from_dict({"id": "r1", "title": "sem condition",
                            "detection": {"sel": {"x": 1}}})
        corr = Rule.from_dict({"id": "c1", "title": "C", "correlation": {
            "type": "event_count", "rules": ["r1"]}})
        self.assertTrue(corr.is_correlation)
        self.assertFalse(corr.match(Event.from_dict({"x": 1})))

    def test_rule_logsource_divergente_nao_casa(self):
        rule = Rule.from_dict({
            "id": "r1", "title": "T", "logsource": {"product": "windows"},
            "detection": {"sel": {"event.action": "logon"},
                          "condition": "sel"}})
        self.assertFalse(rule.match(Event.from_dict(
            {"event.action": "logon", "product": "linux"})))
        self.assertTrue(rule.match(Event.from_dict(
            {"event.action": "logon", "product": "windows"})))

    def test_load_rules_duplicado_yaml_invalido_e_legado(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "regras.yml"
            doc = ("id: r1\ntitle: A\ndetection: "
                   "{sel: {event.action: logon}, condition: sel}\n")
            path.write_text(doc + "---\n" + doc, encoding="utf-8")
            with self.assertRaises(RuleError):
                load_rules([tmp])
            path.write_text("id: [quebrado\n", encoding="utf-8")
            with self.assertRaises(RuleError):
                load_rules([tmp])
            path.write_text("foo: bar\n---\n" + doc, encoding="utf-8")
            self.assertEqual([r.id for r in load_rules([tmp])], ["r1"])


# ------------------------------------------------------------- correlation
def corr_rule(**corr):
    """Rule mínima com o bloco de correlação dado."""
    return Rule.from_dict({"id": "c1", "title": "C", "level": "high",
                           "correlation": corr})


class TestCorrelationQA(unittest.TestCase):
    """Correlator: janela/fronteira, cooldown, distintos e ordem temporal."""
    def test_parse_timespan_unidades_e_invalido(self):
        self.assertEqual(parse_timespan("30s"), timedelta(seconds=30))
        self.assertEqual(parse_timespan("5m"), timedelta(minutes=5))
        self.assertEqual(parse_timespan("1h"), timedelta(hours=1))
        self.assertEqual(parse_timespan("1d"), timedelta(days=1))
        self.assertEqual(parse_timespan(90), timedelta(seconds=90))
        for bad in ("5x", "", "m5", None):
            with self.assertRaises(RuleError, msg=repr(bad)):
                parse_timespan(bad)

    def test_correlator_validacao(self):
        with self.assertRaises(RuleError):
            Correlator([corr_rule(type="inventado", rules=["r1"])])
        with self.assertRaises(RuleError):
            Correlator([corr_rule(type="event_count", rules=[])])
        with self.assertRaises(RuleError):
            Correlator([corr_rule(type="value_count", rules=["r1"])])
        with self.assertRaises(RuleError):
            Correlator([corr_rule(type="event_count", rules=["r1"],
                                  timespan="logo")])

    def test_event_count_gt_e_fronteira_da_janela(self):
        co = Correlator([corr_rule(
            type="event_count", rules=["r1"], group_by=["user.name"],
            timespan="5m", threshold={"gt": 1})])  # gt 1 == gte 2
        self.assertEqual(co.feed("r1", ev_at(0, **{"user.name": "alice"})), [])
        alerts = co.feed("r1", ev_at(5, **{"user.name": "alice"}))
        self.assertEqual(len(alerts), 1)  # fronteira exata conta (inclusiva)
        self.assertEqual(alerts[0].group_key, {"user.name": "alice"})
        self.assertEqual(alerts[0].kind, "correlation")
        self.assertEqual(alerts[0].context["count"], 2)

    def test_cooldown_evita_tempestade_de_alertas(self):
        co = Correlator([corr_rule(
            type="event_count", rules=["r1"], group_by=["user.name"],
            timespan="5m", threshold={"gte": 2})])
        co.feed("r1", ev_at(0, **{"user.name": "alice"}))
        self.assertEqual(len(co.feed("r1", ev_at(1, **{"user.name": "alice"}))), 1)
        self.assertEqual(co.feed("r1", ev_at(2, **{"user.name": "alice"})), [])
        self.assertEqual(co.feed("r1", ev_at(3, **{"user.name": "alice"})), [])

    def test_value_count_ignora_none_e_conta_distintos(self):
        co = Correlator([corr_rule(
            type="value_count", rules=["r1"], field="destination.port",
            group_by=["source.ip"], timespan="5m", threshold={"gte": 3})])
        base = {"source.ip": DOC_IP}
        self.assertEqual(co.feed("r1", ev_at(0, **base)), [])
        co.feed("r1", ev_at(1, **{**base, "destination.port": 22}))
        co.feed("r1", ev_at(2, **{**base, "destination.port": 22}))  # repetida
        alerts = co.feed("r1", ev_at(3, **{**base, "destination.port": 80}))
        self.assertEqual(alerts, [])  # só 2 distintos
        alerts = co.feed("r1", ev_at(4, **{**base, "destination.port": 443}))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].context["distinct_values"],
                         ["22", "443", "80"])

    def test_temporal_ordered_fora_de_ordem_nao_dispara(self):
        co = Correlator([corr_rule(
            type="temporal_ordered", rules=["falha", "sucesso"],
            group_by=["user.name"], timespan="10m")])
        user = {"user.name": "alice"}
        self.assertEqual(co.feed("sucesso", ev_at(0, **user)), [])
        self.assertEqual(co.feed("falha", ev_at(1, **user)), [])
        self.assertEqual(len(co.feed("sucesso", ev_at(2, **user))), 1)

    def test_evento_fora_de_ordem_nao_quebra_janela(self):
        co = Correlator([corr_rule(
            type="event_count", rules=["r1"], group_by=["user.name"],
            timespan="5m", threshold={"gte": 2})])
        user = {"user.name": "alice"}
        co.feed("r1", ev_at(10, **user))
        # 10 min antes do hit anterior: fora da janela de 5m, sem alerta
        self.assertEqual(co.feed("r1", ev_at(0, **user)), [])


# --------------------------------------------------------------- playbooks
class _Flaky:
    """Ação de playbook que falha N vezes e depois sucede (retry)."""
    def __init__(self, fail_times=2):
        """Configura quantas falhas antecedem o sucesso."""
        self.calls = 0
        self.fail_times = fail_times

    def run(self, params):
        """Falha nas primeiras chamadas e depois sucede."""
        self.calls += 1
        if self.calls <= self.fail_times:
            raise RuntimeError("falha sintética")
        return {"status": "ok", "params": params}


class _AlwaysFail:
    """Ação de playbook que sempre falha."""
    def run(self, params):
        """Sempre levanta falha sintética."""
        raise RuntimeError("sempre falha (sintético)")


def make_alert(severity="high"):
    """Alert sintético p/ testes de playbook."""
    return Alert(rule_id="r1", title="T", severity=severity,
                 event_ids=["e1"], tags=["attack.t1110"],
                 context={"source.ip": DOC_IP, "count": 5}, created_at=T0)


class TestPlaybooksQA(unittest.TestCase):
    """Playbooks: render/when, gatilhos, retries, aprovação e erros."""
    def test_render_preserva_tipo_e_ausente_vira_vazio(self):
        ctx = {"alert": {"context": {"source.ip": DOC_IP, "count": 5}}}
        self.assertEqual(render("{{ alert.context.count }}", ctx), 5)
        self.assertEqual(render("ip={{ alert.context.source.ip }}", ctx),
                         f"ip={DOC_IP}")
        self.assertEqual(render("falta={{ alert.context.nada }}!", ctx),
                         "falta=!")
        self.assertEqual(render({"a": ["{{ alert.context.count }}"]}, ctx),
                         {"a": [5]})
        self.assertEqual(render(42, ctx), 42)

    def test_eval_when_operadores_e_invalido(self):
        ctx = {"alert": {"severity": "critical", "count": 5}}
        self.assertTrue(eval_when(None, ctx))
        self.assertTrue(eval_when("alert.severity in [high, critical]", ctx))
        self.assertTrue(eval_when("alert.severity >= high", ctx))
        self.assertTrue(eval_when("alert.count > 3 and alert.severity != low",
                                  ctx))
        self.assertFalse(eval_when("alert.count < 3", ctx))
        with self.assertRaises(PlaybookError):
            eval_when("isto não é cláusula", ctx)

    def test_triggered_by_vazio_tags_e_severidade(self):
        alert = make_alert()
        self.assertFalse(Playbook(id="p", name="P").triggered_by(alert))
        self.assertTrue(Playbook(
            id="p", name="P", trigger={"tags": ["attack.t1110"]}
        ).triggered_by(alert))
        self.assertFalse(Playbook(
            id="p", name="P", trigger={"tags": ["attack.t9999"]}
        ).triggered_by(alert))
        self.assertFalse(Playbook(
            id="p", name="P", trigger={"min_severity": "critical"}
        ).triggered_by(alert))

    def test_playbook_from_dict_erros_e_load_ignora_legado(self):
        with self.assertRaises(PlaybookError):
            Playbook.from_dict({"id": "p"})
        with self.assertRaises(PlaybookError):
            Playbook.from_dict({"id": "p", "steps": [{"id": "s"}]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pb.yml"
            path.write_text(
                "foo: bar\n---\nid: pb1\nname: PB\nsteps:\n"
                "  - {id: s1, action: notify.file}\n", encoding="utf-8")
            self.assertEqual([p.id for p in load_playbooks([tmp])], ["pb1"])

    def test_executor_retries_partial_e_skipped(self):
        pb = Playbook.from_dict({"id": "pb1", "name": "PB", "steps": [
            {"id": "s1", "action": "flaky", "retries": 2},
            {"id": "s2", "action": "fail", "on_error": "continue"},
            {"id": "s3", "action": "flaky",
             "when": "alert.severity == critical"},
            {"id": "s4", "action": "flaky", "retries": 5,
             "params": {"ip": "{{ alert.context.source.ip }}"}},
        ]})
        flaky = _Flaky(fail_times=2)
        execution = PlaybookExecutor(
            {"flaky": flaky, "fail": _AlwaysFail()}).run(pb, make_alert())
        self.assertEqual(execution.status, "partial")
        self.assertEqual([(s["id"], s["status"]) for s in execution.steps],
                         [("s1", "ok"), ("s2", "error"),
                          ("s3", "skipped"), ("s4", "ok")])
        self.assertEqual(execution.steps[-1]["result"]["params"]["ip"], DOC_IP)

    def test_executor_aprovacao_pausa_e_nao_executa_resto(self):
        pb = Playbook.from_dict({"id": "pb1", "name": "PB", "steps": [
            {"id": "bloquear", "action": "flaky", "requires_approval": True},
            {"id": "depois", "action": "flaky"},
        ]})
        flaky = _Flaky(fail_times=0)
        execution = PlaybookExecutor({"flaky": flaky}).run(pb, make_alert())
        self.assertEqual(execution.status, "paused_approval")
        self.assertEqual(len(execution.steps), 1)
        self.assertEqual(flaky.calls, 0)
        execution = PlaybookExecutor({"flaky": flaky}).run(
            pb, make_alert(), approved_steps=["bloquear"])
        self.assertEqual(execution.status, "completed")
        self.assertEqual(flaky.calls, 2)


# -------------------------------------------------------------- connectors
class TestConnectorsQA(unittest.TestCase):
    """Conectores: JSONL/syslog, webhook, arquivo, blocklist, enrich, registry."""
    def test_jsonl_invalido_vira_mensagem_e_nao_dict_e_ignorado(self):
        lines = '[1, 2]\n"oi"\n123\n\n{"user": "alice"}\n{quebrado'
        events = list(JsonlConnector().read(lines))
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].get("user.name"), "alice")
        self.assertEqual(events[1].get("message"), "{quebrado")

    def test_conectores_preservam_timestamp_do_evento(self):
        event = list(JsonlConnector().read(
            '{"@timestamp": "2026-12-25T21:00:00Z", "user": "alice"}'))[0]
        self.assertEqual(event.timestamp, T0)
        syslog = SyslogConnector().parse_line(
            "2026-12-25T21:00:00Z srv-01 sshd[9]: "
            f"Failed password for alice from {DOC_IP} port 22 ssh2")
        self.assertEqual(syslog.timestamp, T0)

    def test_syslog_aceito_e_pares_kv(self):
        event = SyslogConnector().parse_line(
            "Dec 25 21:00:00 srv-01 sshd[9]: "
            f"Accepted password for alice from {DOC_IP} port 22 ssh2")
        self.assertEqual(event.get("event.outcome"), "success")
        self.assertEqual(event.get("user.name"), "alice")
        kv = SyslogConnector().parse_line(
            f"Dec 25 21:00:00 fw-01 fw: action=deny src={DOC_IP} dport=22")
        self.assertEqual(kv.get("source.ip"), DOC_IP)

    def test_normalize_idempotente(self):
        event = normalize(Event.from_dict(
            {"src_ip": DOC_IP, "user": "alice", "action": "logon",
             "outcome": "failure"}))
        fields_once = dict(event.fields)
        normalize(event)
        self.assertEqual(event.fields, fields_once)

    def test_webhook_dry_run_e_http_recusado_sem_rede(self):
        result = WebhookConnector(dry_run=True).run(
            {"url": "https://example.invalid/hook", "text": "oi"})
        self.assertEqual(result["status"], "dry_run")
        with self.assertRaises(ConnectorError):
            WebhookConnector(dry_run=False).run(
                {"url": "http://example.invalid/hook", "text": "oi"})

    def test_file_connector_grava_jsonl_em_tmp(self):
        with tempfile.TemporaryDirectory() as tmp:
            # padrão é dry_run (não grava); gravação exige liberar
            dry = FileConnector("ticket.create", tmp).run({"text": "x"})
            self.assertEqual(dry["status"], "dry_run")
            result = FileConnector("ticket.create", tmp, dry_run=False).run(
                {"text": "caso sintético", "alert": {"id": "al-1"}})
            self.assertEqual(result["status"], "recorded")
            lines = Path(result["path"]).read_text(
                encoding="utf-8").splitlines()
            record = json.loads(lines[0])
            self.assertEqual(record["alert_id"], "al-1")
            self.assertNotIn("alert", record)

    def test_blocklist_recusas_e_gravacao_deduplicada(self):
        dry = BlocklistConnector(dry_run=True)
        self.assertEqual(dry.run({"ip": DOC_IP})["status"], "dry_run")
        for bad in ("10.0.0.1", "127.0.0.1", "192.168.0.1", "::1",
                    "224.0.0.1", "999.1.1.1", ""):
            with self.assertRaises(ConnectorError, msg=bad):
                dry.run({"ip": bad})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            real = BlocklistConnector(dry_run=False, path=path)
            real.run({"ip": DOC_IP, "minutes": 30})
            real.run({"ip": DOC_IP, "minutes": 30})
            self.assertEqual(len(path.read_text(
                encoding="utf-8").splitlines()), 1)

    # corrigido: minutes inválido/negativo vira ConnectorError
    def test_blocklist_minutes_invalido_vira_connector_error(self):
        with self.assertRaises(ConnectorError):
            BlocklistConnector(dry_run=True).run(
                {"ip": DOC_IP, "minutes": "abc"})
        with self.assertRaises(ConnectorError):
            BlocklistConnector(dry_run=True).run(
                {"ip": DOC_IP, "minutes": -5})

    def test_enrich_escopos_e_ip_invalido(self):
        enrich = EnrichConnector()
        self.assertEqual(enrich.run({"ip": "127.0.0.1"})["escopo"], "loopback")
        self.assertEqual(enrich.run({"ip": "10.0.0.1"})["escopo"], "privado")
        self.assertEqual(enrich.run({"ip": DOC_IP})["escopo"],
                         "reservado/documentacao")
        self.assertEqual(enrich.run({"ip": "2001:db8::1"})["versao"], 6)
        with self.assertRaises(ConnectorError):
            enrich.run({"ip": "não-é-ip"})

    def test_default_registry_dry_run_e_isolate(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = default_registry(dry_run=True, base_dir=tmp)
            self.assertTrue(registry["notify.webhook"].dry_run)
            self.assertTrue(registry["firewall.block_ip"].dry_run)
            isolate = registry["host.isolate"]
            self.assertEqual(isolate.run({"host": "srv-01"})["status"],
                             "dry_run")
            with self.assertRaises(ConnectorError):
                isolate.run({})


# ------------------------------------------------------------------ engine
class TestEngineQA(unittest.TestCase):
    """Engine: detecção x alerta, playbook em tmp e from_paths."""
    def _rule(self, rule_id, level="low", **extra):
        """Rule mínima p/ testes da Engine."""
        return Rule.from_dict({
            "id": rule_id, "title": rule_id, "level": level, **extra,
            "detection": {"sel": {"event.action": "logon"},
                          "condition": "sel"}})

    def test_deteccao_low_sem_alerta_alert_true_e_high_com_alerta(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = Engine([self._rule("r-low"),
                             self._rule("r-flag", alert=True),
                             self._rule("r-high", level="high")],
                            [], base_dir=tmp)
            out = engine.process_many([
                Event.from_dict({"event.action": "logon"}),
                Event.from_dict({"event.action": "outro"})])
            self.assertEqual((len(out[0]["detections"]),
                              len(out[0]["alerts"])), (3, 2))
            self.assertEqual((len(out[1]["detections"]),
                              len(out[1]["alerts"])), (0, 0))
            self.assertEqual(engine.stats["events"], 2)
            self.assertEqual(engine.stats["detections"], 3)
            self.assertEqual(engine.stats["alerts"], 2)

    def test_engine_playbook_executa_em_tmp_e_from_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules_dir = Path(tmp) / "regras"
            pb_dir = Path(tmp) / "playbooks"
            rules_dir.mkdir()
            pb_dir.mkdir()
            (rules_dir / "r.yml").write_text(
                "id: r1\ntitle: Logon\nlevel: high\ndetection:\n"
                "  sel: {event.action: logon}\n  condition: sel\n",
                encoding="utf-8")
            (pb_dir / "pb.yml").write_text(
                "id: pb1\nname: PB\ntrigger: {min_severity: low}\nsteps:\n"
                "  - {id: nota, action: notify.file, "
                "params: {text: sintético}}\n", encoding="utf-8")
            # dry_run padrão: executa simulando, sem gravar arquivo
            engine = Engine.from_paths(rules_dir, pb_dir, base_dir=tmp)
            out = engine.process(Event.from_dict({"event.action": "logon"}))
            self.assertEqual(len(out["executions"]), 1)
            self.assertEqual(out["executions"][0]["status"], "completed")
            self.assertTrue(engine.dry_run)
            self.assertFalse((Path(tmp) / "notify_file.jsonl").exists())
            # liberado explicitamente, grava em tmp
            engine = Engine.from_paths(rules_dir, pb_dir, base_dir=tmp,
                                       dry_run=False)
            engine.process(Event.from_dict({"event.action": "logon"}))
            self.assertTrue((Path(tmp) / "notify_file.jsonl").exists())


# ------------------------------------------------------------------ ingest
class TestIngestQA(unittest.TestCase):
    """ingest.py era o maior módulo do core sem nenhum teste direto."""

    def test_timestamp_any_fusos_epoch_e_invalido(self):
        dt, assumed = parse_timestamp_any("2026-12-25 21:00:00 BRT")
        self.assertEqual(dt, datetime(2026, 12, 26, 0, 0,
                                      tzinfo=timezone.utc))
        self.assertTrue(assumed)
        dt, assumed = parse_timestamp_any(
            "2026-12-25 21:00:00", default_timezone="America/Sao_Paulo")
        self.assertEqual(dt, datetime(2026, 12, 26, 0, 0,
                                      tzinfo=timezone.utc))
        self.assertTrue(assumed)
        self.assertEqual(parse_timestamp_any(1766700000000000)[0],
                         parse_timestamp_any(1766700000)[0])  # µs == s
        dt, _ = parse_timestamp_any("Dec 25 21:00:00", reference_year=2026)
        self.assertEqual(dt, T0)
        self.assertEqual(parse_timestamp_any("lixo"), (None, False))
        self.assertEqual(parse_timestamp_any(None), (None, False))

    def test_normalize_severity_escalas(self):
        self.assertEqual(normalize_severity(9, "cef"), "critical")
        self.assertEqual(normalize_severity(0, "cef"), "informational")
        self.assertEqual(normalize_severity(3), "high")  # syslog sev 3
        self.assertEqual(normalize_severity("warning"), "medium")
        self.assertEqual(normalize_severity("CRITICAL"), "critical")
        self.assertIsNone(normalize_severity("nada"))
        self.assertIsNone(normalize_severity(None))

    def test_detect_format_principais(self):
        self.assertEqual(detect_format("CEF:0|V|P|1|1|N|5|").format, "cef")
        self.assertEqual(detect_format("LEEF:2.0|V|P|1|1|").format, "leef")
        self.assertEqual(detect_format("{quebrado").format, "json")
        self.assertLess(detect_format("{quebrado").confidence, 0.5)
        self.assertEqual(detect_format("a=1 b=2 c=3").format, "key_value")
        self.assertEqual(detect_format("texto livre qualquer").format, "text")
        self.assertEqual(detect_format("").confidence, 0.0)

    def test_parse_any_quarentena_sem_crash(self):
        for raw, fmt in (("", "text"), (b"a\x00b", "binary"),
                         ("{quebrado", "json")):
            result = parse_any(raw)
            self.assertFalse(result.ok, raw)
            self.assertEqual(result.format, fmt)
            self.assertIsNotNone(result.quarantine)
        big = parse_any("x" * 100, max_bytes=10)
        self.assertEqual(big.format, "oversized")
        lista = parse_any([{"a": 1}])
        self.assertFalse(lista.ok)  # lista pede parse_many
        xxe = parse_any('<?xml version="1.0"?>'
                        '<!DOCTYPE x [<!ENTITY e "x">]><Event/>')
        self.assertFalse(xxe.ok)
        self.assertIn("XXE", xxe.quarantine.reason)

    def test_parse_cef_e_leef_extensao(self):
        cef = parse_any(
            "CEF:0|Vendor|Prod|1.0|100|Falha logon|7|"
            f"src={DOC_IP} dst=198.51.100.5 spt=1234 dpt=22 "
            "suser=alice act=deny msg=bloqueado agora")
        self.assertTrue(cef.ok)
        self.assertEqual(cef.event.get("source.ip"), DOC_IP)
        self.assertEqual(cef.event.get("destination.port"), 22)
        self.assertEqual(cef.event.get("user.name"), "alice")
        self.assertEqual(cef.event.get("event.outcome"), "failure")
        self.assertEqual(cef.event.get("event.severity"), "high")
        leef = parse_any(
            "LEEF:2.0|Vendor|Prod|1.0|100|\t"
            f"src={DOC_IP}\tsuser=alice\tact=deny")
        self.assertTrue(leef.ok)
        self.assertEqual(leef.event.get("source.ip"), DOC_IP)
        self.assertEqual(leef.event.get("user.name"), "alice")

    def test_parse_apache_syslog5424_e_kv(self):
        apache = parse_any(
            f'{DOC_IP} - alice [25/Dec/2026:21:00:00 +0000] '
            '"GET /login HTTP/1.1" 403 123 "-" "curl/8"')
        self.assertEqual(apache.format, "apache")
        self.assertEqual(apache.event.get("http.response.status_code"), 403)
        self.assertEqual(apache.event.get("event.outcome"), "failure")
        self.assertEqual(apache.event.timestamp, T0)
        syslog = parse_any(
            f"<134>1 2026-12-25T21:00:00Z srv-01 sshd 123 ID1 "
            f'[ex@1 user="alice"] Failed password for alice from {DOC_IP}')
        self.assertEqual(syslog.format, "syslog_rfc5424")
        self.assertEqual(syslog.event.get("user.name"), "alice")
        self.assertEqual(syslog.event.timestamp, T0)
        kv = parse_any(f"src_ip={DOC_IP} user=alice action=deny dport=22")
        self.assertEqual(kv.format, "key_value")
        self.assertEqual(kv.event.get("event.outcome"), "failure")

    def test_parse_windows_xml_e_cloudtrail(self):
        win = parse_any(
            "<Event><System><EventID>4625</EventID><Computer>SRV-01"
            "</Computer><TimeCreated SystemTime=\"2026-12-25T21:00:00Z\"/>"
            "</System><EventData><Data Name=\"TargetUserName\">alice</Data>"
            f"<Data Name=\"IpAddress\">{DOC_IP}</Data></EventData></Event>")
        self.assertEqual(win.format, "windows_event_xml")
        self.assertEqual(win.event.get("event.action"), "logon")
        self.assertEqual(win.event.get("event.outcome"), "failure")
        self.assertEqual(win.event.get("user.name"), "alice")
        self.assertEqual(win.event.timestamp, T0)
        cloud = parse_any(json.dumps({
            "eventSource": "iam.amazonaws.com", "eventName": "CreateUser",
            "awsRegion": "sa-east-1", "eventTime": "2026-12-25T21:00:00Z",
            "sourceIPAddress": DOC_IP,
            "userIdentity": {"userName": "alice",
                             "accountId": "123456789012"}}))
        self.assertEqual(cloud.format, "aws_cloudtrail")
        self.assertEqual(cloud.event.get("cloud.provider"), "aws")
        self.assertEqual(cloud.event.get("source.ip"), DOC_IP)
        self.assertEqual(cloud.event.timestamp, T0)

    def test_parse_email_e_campo_desconhecido_preservado(self):
        email = parse_any(
            "From: a@example.invalid To: b@example.invalid "
            "Subject: teste spf=pass")
        self.assertEqual(email.format, "email")
        self.assertEqual(email.event.get("email.from.address"),
                         "a@example.invalid")
        self.assertEqual(email.event.get("email.auth.spf"), "pass")
        result = parse_any({"user": "alice", "campo_novo_sintetico": 7,
                            "timestamp": "2026-12-25T21:00:00Z"})
        self.assertEqual(result.event.get("campo_novo_sintetico"), 7)
        self.assertGreaterEqual(
            result.event.get("ori.unknown_field_count"), 1)
        self.assertEqual(result.event.timestamp, T0)

    def test_ip_invalido_vai_para_campo_de_quarentena(self):
        result = parse_any({"src_ip": "999.1.1.1", "user": "alice",
                            "action": "logon", "outcome": "failure",
                            "timestamp": "2026-12-25T21:00:00Z"})
        self.assertTrue(result.ok)
        self.assertIsNone(result.event.get("source.ip"))
        self.assertEqual(result.event.get("ori.invalid.source.ip"),
                         "999.1.1.1")
        self.assertIn("source.ip", result.event.get("ori.invalid_fields"))

    def test_parse_many_misturado_csv_e_stats(self):
        batch = parse_many(
            '{"timestamp": "2026-12-25T21:00:00Z", '
            f'"src_ip": "{DOC_IP}", "user": "alice", "action": "logon", '
            '"outcome": "failure"}\n{quebrado\n'
            "Dec 25 21:01:00 srv-01 sshd[9]: Failed password for bob "
            "from 198.51.100.7 port 22 ssh2", reference_year=2026)
        self.assertEqual(batch.stats["parsed"], 2)
        self.assertEqual(batch.stats["quarantined"], 1)
        self.assertEqual([e.get("user.name") for e in batch.events],
                         ["alice", "bob"])
        csv_batch = parse_many(
            "timestamp,src_ip,user,action\n"
            f"2026-12-25T21:00:00Z,{DOC_IP},alice,deny")
        self.assertEqual(csv_batch.stats["by_format"], {"csv": 1})
        self.assertEqual(csv_batch.events[0].get("source.ip"), DOC_IP)
        self.assertEqual(csv_batch.events[0].timestamp, T0)

    def test_universal_connector_schema_e_quarentena(self):
        connector = UniversalConnector(reference_year=2026)
        events = list(connector.read(
            '{"user": "alice", "campo_novo": 1}\n{quebrado\n'
            '{"user": "bob", "campo_novo": "texto"}'))
        self.assertEqual(len(events), 2)
        self.assertEqual(len(connector.quarantined), 1)
        summary = connector.schema.summary()
        self.assertEqual(summary["events_seen"], 2)
        self.assertEqual(summary["fields"]["campo_novo"]["types"],
                         ["int", "str"])  # conflito de tipo registrado
        self.assertIn("campo_novo",
                      events[1].get("ori.schema.type_conflicts"))


# --------------------------------------------------------------------- cti
class TestCtiGapsQA(unittest.TestCase):
    """Lacunas CTI: min_confidence inválida, contains/get/remove/revoke/purge."""
    def test_min_confidence_invalida(self):
        with self.assertRaises(CtiError):
            IndicatorStore(min_confidence=101)
        with self.assertRaises(CtiError):
            IndicatorStore(min_confidence=-1)

    def test_contains_get_remove_revoke_e_purge(self):
        store = IndicatorStore()
        store.add_record({"type": "ipv4", "value": DOC_IP,
                          "confidence": 90}, now=T0)
        self.assertIn(("ipv4", DOC_IP), store)
        self.assertIsNotNone(store.get("ipv4", DOC_IP))
        self.assertIsNone(store.get("ipv4", "não-é-ip"))
        self.assertTrue(store.revoke("ipv4", DOC_IP))
        self.assertIsNone(store.lookup("ipv4", DOC_IP, at=T0))
        self.assertEqual(store.active(at=T0), [])
        self.assertTrue(store.remove("ipv4", DOC_IP))
        self.assertFalse(store.remove("ipv4", DOC_IP))
        store.add_record({"type": "domain",
                          "value": "evil.example.invalid",
                          "confidence": 90,
                          "valid_until": "2026-12-25T20:00:00Z"}, now=T0)
        self.assertEqual(store.purge_expired(at=T0), 1)
        self.assertEqual(len(store), 0)


# ----------------------------------------------------------------- backend
class TestBackendMvpQA(unittest.TestCase):
    """backend/mvp: normalize e Correlator isolado por usuário."""
    def test_normalize_string_json_e_texto_livre(self):
        event = backend_mvp.normalize(
            '{"message": "login failed", "user": "alice", '
            f'"src_ip": "{DOC_IP}"}}')
        self.assertEqual(event["activity"], "auth_failure")
        self.assertEqual(event["actor"]["user"]["name"], "alice")
        plain = backend_mvp.normalize("login failed user=bob")
        self.assertEqual(plain["actor"]["user"]["name"], "bob")
        self.assertEqual(plain["category"], "authentication")

    def test_correlator_isola_usuario_e_reseta_apos_alerta(self):
        correlator = backend_mvp.Correlator(threshold=2)
        fail = {"message": "failed", "src_ip": DOC_IP}
        self.assertIsNone(correlator.ingest(
            {**fail, "user": "alice"})["alert"])
        self.assertIsNone(correlator.ingest(
            {**fail, "user": "bob"})["alert"])  # não mistura usuários
        result = correlator.ingest({**fail, "user": "alice"})
        self.assertEqual(result["alert"]["count"], 2)
        self.assertEqual(result["playbook"]["status"], "simulated")
        # após alertar, o contador zera: 1 nova falha não realerta
        self.assertIsNone(correlator.ingest(
            {**fail, "user": "alice"})["alert"])
        # evento que não é falha nunca conta
        self.assertIsNone(correlator.ingest(
            {"message": "login ok", "user": "alice",
             "src_ip": DOC_IP})["alert"])

    def test_normalize_json_nao_dict_nao_quebra(self):
        event = backend_mvp.normalize("[1, 2]")
        self.assertIn("message", event)


# ------------------------------------------------------- regressões QA core
class TestRegressaoCoreQA(unittest.TestCase):
    """Regressões dos fixes QA core e bordas vizinhas (sem rede/dados reais)."""

    def test_parse_timestamp_nao_finito_e_fora_de_faixa(self):
        for bad in (float("nan"), float("inf"), float("-inf"), 10**30, False):
            fallback = parse_timestamp(bad)
            self.assertIsNotNone(fallback.tzinfo, repr(bad))
            self.assertNotEqual(fallback.year, 1970, repr(bad))

    def test_from_dict_epoch_zero_e_chaves_secundarias(self):
        event = Event.from_dict({"timestamp": 0, "event.created": "2026-01-01"})
        self.assertEqual(event.timestamp.year, 1970)  # epoch 0 é explícito
        self.assertTrue(event.timestamp_explicit)
        self.assertNotIn("timestamp", event.fields)
        self.assertNotIn("event.created", event.fields)
        sem_ts = Event.from_dict({"user": "alice"})
        self.assertFalse(sem_ts.timestamp_explicit)

    def test_flatten_e_match_value_aninhamento_profundo(self):
        deep = {"a": 1}
        for _ in range(300):
            deep = {"a": deep}
        flat = flatten(deep)  # não estoura a pilha, campo preservado opaco
        self.assertEqual(len(flat), 1)
        nested = "x"
        for _ in range(300):
            nested = [nested]
        self.assertFalse(match_value(nested, "x", None))
        self.assertTrue(match_value([["ot"]], "ot", None))

    def test_eval_condition_profunda_sem_recursion_error(self):
        self.assertTrue(eval_condition("not " * 900 + "sel", {"sel": True}))
        with self.assertRaises(RuleError):
            eval_condition("(" * 100 + "sel" + ")" * 100, {"sel": True})

    def test_parse_timespan_invalido(self):
        for bad in (0, -5, "0s", True, float("nan"), float("inf")):
            with self.assertRaises(RuleError, msg=repr(bad)):
                parse_timespan(bad)

    def test_correlator_validacao_threshold_e_group_by(self):
        with self.assertRaises(RuleError):
            Correlator([corr_rule(type="event_count", rules=["r1"],
                                  threshold={"gte": "cinco"})])
        with self.assertRaises(RuleError):
            Correlator([corr_rule(type="event_count", rules=["r1"],
                                  threshold={"gte": -1})])
        with self.assertRaises(RuleError):  # string viraria chars do campo
            Correlator([corr_rule(type="event_count", rules=["r1"],
                                  group_by="user.name")])
        with self.assertRaises(RuleError):
            Correlator([corr_rule(type="event_count", rules="r1")])

    def test_correlacao_atrasada_completa_janela_e_preserva_futuro(self):
        co = Correlator([corr_rule(
            type="event_count", rules=["r1"], group_by=["user.name"],
            timespan="5m", threshold={"gte": 2})])
        user = {"user.name": "alice"}
        self.assertEqual(co.feed("r1", ev_at(10, **user)), [])
        self.assertEqual(co.feed("r1", ev_at(0, **user)), [])  # futuro não conta
        alerts = co.feed("r1", ev_at(1, **user))  # janela passada completa
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].context["count"], 2)
        # hit futuro (10m) foi preservado: par em 11m alerta de novo
        alerts = co.feed("r1", ev_at(11, **user))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].context["count"], 2)

    def test_normalize_timestamp_explicito_manual_e_da_mensagem(self):
        manual = normalize(Event(fields={"user": "alice"}, timestamp=T0))
        self.assertEqual(manual.timestamp, T0)
        # sem timestamp explícito, o embutido na mensagem ainda é extraído
        da_msg = normalize(Event.from_dict(
            {"message": "2026-12-25T21:00:00Z login failed user=alice"}))
        self.assertEqual(da_msg.timestamp, T0)

    def test_blocklist_minutes_bordas(self):
        dry = BlocklistConnector(dry_run=True)
        self.assertEqual(dry.run({"ip": DOC_IP, "minutes": "30"})["status"],
                         "dry_run")
        for bad in (True, 0, 30.5, 43_201):
            with self.assertRaises(ConnectorError, msg=repr(bad)):
                dry.run({"ip": DOC_IP, "minutes": bad})

    def test_ingest_cloud_variacao_de_tipo_nao_quarentena(self):
        # export real varia tipo (identity string, payload string):
        # evento válido não pode cair em quarentena "unknown"
        casos = [
            ({"timeGenerated": "2026-12-25T21:00:00Z",
              "operationName": "Sign-in", "resourceId": "/subscriptions/x",
              "identity": "alice@example.invalid", "resultType": "50126",
              "callerIpAddress": DOC_IP}, "azure", "alice"),  # @ vira user.email
            ({"eventSource": "iam.amazonaws.com", "eventName": "CreateUser",
              "userIdentity": "alice", "sourceIPAddress": DOC_IP},
             "aws_cloudtrail", "alice"),
            ({"insertId": "1", "logName": "projects/x/logs/y",
              "resource": "gce_instance", "jsonPayload": {"user": "alice"}},
             "gcp", "alice"),
            ({"insertId": "1", "logName": "projects/x/logs/y",
              "resource": {"type": "gce", "labels": "x"},
              "jsonPayload": "login failed"}, "gcp", None),
            ({"EventID": 4625, "Computer": "SRV-01", "System": "x",
              "EventData": {"TargetUserName": "alice"}},
             "windows_event_json", "alice"),
        ]
        for payload, fmt, user in casos:
            result = parse_any(json.dumps(payload))
            self.assertTrue(result.ok, (fmt, result.quarantine))
            self.assertEqual(result.format, fmt)
            if user:
                self.assertEqual(result.event.get("user.name"), user)

    def test_ingest_gcp_azure_completos_e_dedupe(self):
        gcp = parse_any(json.dumps({
            "insertId": "1", "logName": "projects/p/logs/audit",
            "timestamp": "2026-12-25T21:00:00Z", "severity": "ERROR",
            "resource": {"type": "gce_instance",
                         "labels": {"project_id": "proj-sintetico"}},
            "protoPayload": {
                "methodName": "google.cloud.compute.v1.Instances.Insert",
                "serviceName": "compute.googleapis.com",
                "authenticationInfo": {"principalEmail": "alice@example.invalid"},
                "requestMetadata": {"callerIp": DOC_IP},
                "status": {"code": 7}}}))
        self.assertEqual(gcp.format, "gcp")
        self.assertEqual(gcp.event.get("cloud.provider"), "gcp")
        self.assertEqual(gcp.event.get("source.ip"), DOC_IP)
        self.assertEqual(gcp.event.get("event.outcome"), "failure")
        batch = parse_many(json.dumps({"Records": [
            {"timestamp": "2026-12-25T21:00:00Z", "user": "alice"},
            {"timestamp": "2026-12-25T21:00:00Z", "user": "alice"},
            {"timestamp": "2026-12-25T21:01:00Z", "user": "alice"}]}))
        self.assertEqual(batch.stats["parsed"], 3)
        unique, removed = deduplicate_events(batch.events)
        # duplicata exata sai; mesmo conteúdo em outro instante fica
        self.assertEqual((len(unique), removed), (2, 1))

    def test_backend_normalize_nao_dict_e_tipos(self):
        for raw in ("[1, 2]", "123", "null", '"texto"', [1, 2], None, 42):
            event = backend_mvp.normalize(raw)
            self.assertIn("message", event, repr(raw))
            self.assertIn("actor", event, repr(raw))
        event = backend_mvp.normalize({"message": None, "action": 7})
        self.assertEqual(event["activity"], "7")
        self.assertEqual(event["message"], "")


# --------------------------------------------------------------------- cli
class TestCliQA(unittest.TestCase):
    """CLI do core: modo auto, mostrar eventos e dry-run padrão."""
    def test_cli_auto_mostrar_eventos_e_dry_run_padrao(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules_dir = Path(tmp) / "regras"
            pb_dir = Path(tmp) / "playbooks"
            rules_dir.mkdir()
            pb_dir.mkdir()
            (rules_dir / "r.yml").write_text(
                "id: r1\ntitle: Logon\nlevel: high\ndetection:\n"
                "  sel: {event.action: logon, event.outcome: failure}\n"
                "  condition: sel\n", encoding="utf-8")
            events = Path(tmp) / "eventos.log"
            events.write_text(
                '{"timestamp": "2026-12-25T21:00:00Z", '
                f'"src_ip": "{DOC_IP}", "user": "alice", '
                '"action": "logon", "outcome": "failure"}\n{quebrado\n',
                encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli_main(["--regras", str(rules_dir),
                               "--playbooks", str(pb_dir),
                               "--eventos", str(events),
                               "--saida", tmp, "--mostrar-eventos"])
            self.assertEqual(rc, 0)
            summary = json.loads(out.getvalue())
            self.assertTrue(summary["dry_run"])
            self.assertEqual(summary["stats"]["events"], 1)
            self.assertEqual(len(summary["alertas"]), 1)
            self.assertEqual(len(summary["eventos_normalizados"]), 1)
            self.assertEqual(summary["ingestao"]["quarantined"], 1)
            self.assertIn("cef", summary["formatos_suportados"])


if __name__ == "__main__":
    unittest.main()
