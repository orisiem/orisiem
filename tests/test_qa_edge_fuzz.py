#!/usr/bin/env python3
"""QA edge/fuzz: epoch/coerce/tz, tipos/mutação, limites, unicode, PRI,
Event dict e correlação fora de ordem/duplicados/unhashable/validação.

Fixtures 100% sintéticas. Cada teste trava um candidato que antes
travava (hang), levantava exceção crua ou aceitava dado inválido em
silêncio.
"""
import copy
import math
import random
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from siem_soar.correlation import Correlator, parse_timespan  # noqa: E402
from siem_soar.ingest import (  # noqa: E402
    _coerce_int, _tzinfo, normalize_severity, parse_any, parse_many,
    parse_timestamp_any)
from siem_soar.models import Event, flatten, parse_timestamp  # noqa: E402
from siem_soar.rules import Rule, RuleError  # noqa: E402

T0 = datetime(2026, 12, 25, 21, 0, tzinfo=timezone.utc)
INF, NAN = float("inf"), float("nan")


class TestEpochCoerceTz(unittest.TestCase):
    """Epoch inf/nan/gigante não trava; coerce e tz inválidos não levantam."""

    def test_epoch_inf_nan_gigante(self):
        for value in (INF, -INF, NAN, 1e308, "9" * 400, -10**18):
            self.assertEqual(parse_timestamp_any(value), (None, False), value)

    def test_epoch_escalas_validas(self):
        base = parse_timestamp_any(1766700000)[0]
        for scaled in (1766700000000, 1766700000000000, 1766700000000000000):
            self.assertEqual(parse_timestamp_any(scaled)[0], base)

    def test_parse_any_timestamp_inf_nao_trava(self):
        r = parse_any('{"timestamp": Infinity, "message": "x"}')
        self.assertTrue(r.ok)
        self.assertTrue(r.event.fields.get("ori.timestamp_invalid"))

    def test_models_parse_timestamp_invalido_vira_agora(self):
        for value in (INF, -INF, NAN, True, 10**30):
            ts = parse_timestamp(value)
            self.assertIsNotNone(ts.tzinfo)
            self.assertGreater(ts.year, 2020)

    def test_coerce_int_inf_nan_bool_gigante(self):
        for value in (INF, -INF, NAN, "inf", "1e400", True, "9" * 500, None, []):
            self.assertIsNone(_coerce_int(value), value)
        self.assertEqual(_coerce_int(" 443 "), 443)
        self.assertEqual(_coerce_int(443.9), 443)

    def test_porta_inf_vira_campo_invalido_sem_quarentena(self):
        r = parse_any({"src_port": INF, "message": "x"})
        self.assertTrue(r.ok)
        self.assertNotIn("source.port", r.event.fields)
        self.assertIn("source.port", r.event.fields["ori.invalid_fields"])

    def test_severity_inf_nan_fora_da_escala(self):
        for value in (INF, -INF, NAN):
            self.assertIsNone(normalize_severity(value))
            self.assertIsNone(normalize_severity(value, "cef"))
        self.assertIsNone(normalize_severity(99, "cef"))
        self.assertIsNone(normalize_severity(-1, "cef"))
        self.assertIsNone(normalize_severity(10**6, "json"))

    def test_tz_offset_invalido_cai_para_utc(self):
        for name in ("+99:99", "+24:00", "+23:60", "-99:00", "Foo/Bar", 123):
            self.assertEqual(_tzinfo(name), timezone.utc, name)
        dt, assumed = parse_timestamp_any("2026-01-01 10:00:00",
                                          default_timezone="+99:99")
        self.assertEqual((dt.hour, assumed), (10, True))
        r = parse_any({"timestamp": "2026-01-01 10:00:00", "message": "x"},
                      default_timezone="+99:99")
        self.assertTrue(r.ok)

    def test_reference_year_invalido_nao_levanta(self):
        for year in (0, -1, 10000, 99999, "2026", True):
            dt, _ = parse_timestamp_any("Dec 25 10:00:00",
                                        reference_year=year)
            self.assertIsNotNone(dt, year)


class TestParseAnyTiposMutacao(unittest.TestCase):
    """parse_any nunca levanta, não muta nem aliasa a entrada."""

    def test_tipos_nao_suportados_quarentena(self):
        for value in (None, 42, 3.14, True, {1, 2}, object()):
            r = parse_any(value)
            self.assertFalse(r.ok, value)
            self.assertIn("não suportado", r.quarantine.reason)

    def test_bytearray_e_memoryview(self):
        self.assertTrue(parse_any(bytearray(b"user=alice action=login")).ok)
        self.assertTrue(parse_any(memoryview(b"texto de teste ok")).ok)

    def test_dict_nao_mutado_nem_aliasado(self):
        data = {"__ori_format": "csv", "message": "x", "tags": ["a"],
                "nested": {"b": [1]}}
        original = copy.deepcopy(data)
        r = parse_any(data)
        self.assertTrue(r.ok)
        self.assertEqual(data, original)  # __ori_format continua no chamador
        r.event.fields["tags"].append("EVIL")
        self.assertEqual(data["tags"], ["a"])  # sem aliasing de lista

    def test_dict_ciclico_e_chave_tupla_nao_levantam(self):
        cyclic = {"message": "x"}
        cyclic["self"] = cyclic
        r = parse_any(cyclic)  # antes: ValueError escapava da quarentena
        self.assertIsInstance(r.ok, bool)
        r2 = parse_any({(1, 2): "c", 1: "a", None: "b", "message": "x"})
        self.assertTrue(r2.ok, r2.quarantine)

    def test_max_bytes_invalido_usa_padrao(self):
        for bad in (-1, 0, None, "10", True):
            self.assertTrue(parse_any("texto de teste", max_bytes=bad).ok)

    def test_bytes_oversized_quarentena(self):
        r = parse_any(b"x" * 2000, max_bytes=100)
        self.assertFalse(r.ok)
        self.assertEqual(r.format, "oversized")


class TestLimitesRecursao(unittest.TestCase):
    """parse_many tem teto; recursão profunda não estoura a pilha."""

    def test_parse_many_max_records_e_truncated(self):
        batch = parse_many(["linha de teste"] * 50, max_records=10)
        self.assertEqual(batch.stats["total"], 10)
        self.assertTrue(batch.stats["truncated"])
        batch = parse_many(["linha de teste"] * 5, max_records=10)
        self.assertFalse(batch.stats["truncated"])

    def test_parse_many_iteravel_infinito_para_no_teto(self):
        def infinite():
            while True:
                yield "linha de teste"
        batch = parse_many(infinite(), max_records=25)
        self.assertEqual(batch.stats["total"], 25)
        self.assertTrue(batch.stats["truncated"])

    def test_parse_many_max_records_invalido(self):
        for bad in (0, -1, None, "10", True, 1.5):
            with self.assertRaises(ValueError):
                parse_many(["x"], max_records=bad)

    def test_parse_many_vazios_e_tipos(self):
        self.assertEqual(parse_many("").stats["total"], 0)
        self.assertEqual(parse_many([]).stats["total"], 0)
        self.assertEqual(parse_many(None).stats["quarantined"], 1)
        self.assertEqual(parse_many(42).stats["quarantined"], 1)

    def test_dict_profundo_e_flatten(self):
        deep, cur = {}, None
        cur = deep
        for _ in range(2000):
            cur["a"] = {}
            cur = cur["a"]
        cur["message"] = "fundo"
        self.assertTrue(parse_any(deep).ok)
        self.assertEqual(len(flatten(deep)), 1)  # opaco além do limite

    def test_json_texto_profundo_nao_levanta(self):
        r = parse_any('{"a":' * 2000 + "1" + "}" * 2000)
        self.assertIsInstance(r.ok, bool)


class TestUnicode(unittest.TestCase):
    """Unicode hostil é limpo; BOM UTF-16 decodifica; acentos casam alias."""

    def test_ansi_controle_bidi_removidos(self):
        r = parse_any("\x1b[31mERRO\x1b[0m \x01\x02 \u202eataque\u202c fim")
        self.assertTrue(r.ok)
        msg = r.event.fields["message"]
        self.assertNotIn("\x1b", msg)
        self.assertNotIn("\x01", msg)
        self.assertNotIn("\u202e", msg)
        self.assertIn("ERRO", msg)

    def test_surrogate_nao_quebra_encode(self):
        r = parse_any({"message": "antes \ud800 depois"})
        self.assertTrue(r.ok)
        r.event.fields["message"].encode("utf-8")  # não levanta
        r.event.fingerprint()

    def test_utf16_bom_decodifica(self):
        r = parse_any('{"message": "olá", "user": "alice"}'.encode("utf-16"))
        self.assertTrue(r.ok, r.quarantine)
        self.assertEqual(r.event.fields["user.name"], "alice")

    def test_chave_acentuada_casa_alias_pt(self):
        r = parse_any({"usuário": "alice", "ação": "login",
                       "mensagem": "oi"})
        self.assertTrue(r.ok)
        self.assertEqual(r.event.fields["user.name"], "alice")
        self.assertEqual(r.event.fields["event.action"], "login")

    def test_nfc_normaliza_valor(self):
        r = parse_any({"user": "cafe\u0301", "message": "x"})
        self.assertEqual(r.event.fields["user.name"], "caf\u00e9")

    def test_bytes_utf8_invalido_substitui(self):
        r = parse_any(b"msg \xff\xfe invalido aqui")
        self.assertTrue(r.ok)


class TestPRI(unittest.TestCase):
    """PRI syslog válido é 0-191 (facility 0-23, severity 0-7)."""

    def _line(self, pri, version="3164"):
        if version == "3164":
            return (f"<{pri}>Dec 25 10:00:00 host sshd[1]: "
                    "Failed password for bob from 203.0.113.5")
        return f"<{pri}>1 2026-12-25T10:00:00Z host app 1 ID1 - mensagem"

    def test_pri_limites_validos(self):
        for pri, facility in ((0, 0), (13, 1), (191, 23)):
            for version in ("3164", "5424"):
                r = parse_any(self._line(pri, version))
                self.assertTrue(r.ok, (pri, version, r.quarantine))
                self.assertEqual(
                    r.event.fields["log.syslog.facility"], facility)

    def test_pri_invalido_quarentena_clara(self):
        for pri in ("192", "999", "1000", "-1", "abc", ""):
            for version in ("3164", "5424"):
                r = parse_any(self._line(pri, version))
                self.assertFalse(r.ok, (pri, version))
                self.assertIn("PRI", r.quarantine.reason)

    def test_xml_legitimo_nao_e_pri(self):
        r = parse_any("<log><user>alice</user></log>")
        self.assertTrue(r.ok)
        self.assertEqual(r.format, "xml")


class TestEventDict(unittest.TestCase):
    """Event valida tipos, não aliasa e to_dict não é spoofável."""

    def test_from_dict_exige_dict(self):
        for bad in ("texto", None, 42, [("a", 1)]):
            with self.assertRaises(TypeError):
                Event.from_dict(bad)

    def test_from_dict_nao_aliasa(self):
        data = {"@timestamp": "2026-01-01T00:00:00Z", "tags": ["a"]}
        event = Event.from_dict(data)
        event.fields["tags"].append("EVIL")
        self.assertEqual(data["tags"], ["a"])

    def test_fields_e_timestamp_tipos(self):
        with self.assertRaises(TypeError):
            Event(fields="abc")
        with self.assertRaises(TypeError):
            Event(fields={}, timestamp="2026-01-01")
        naive = Event(fields={}, timestamp=datetime(2026, 1, 1))
        self.assertEqual(naive.timestamp.tzinfo, timezone.utc)

    def test_fields_copiado(self):
        fields = {"message": "x"}
        event = Event(fields=fields)
        fields["message"] = "EVIL"
        self.assertEqual(event.fields["message"], "x")

    def test_to_dict_nao_spoofavel(self):
        event = Event(fields={"id": "EVIL", "@timestamp": "EVIL",
                              "source": "EVIL", "message": "x"})
        data = event.to_dict()
        self.assertEqual(data["id"], event.id)
        self.assertNotEqual(data["@timestamp"], "EVIL")
        self.assertEqual(data["source"], event.source)
        self.assertEqual(data["message"], "x")

    def test_fingerprint_ciclico_e_nao_json(self):
        cyclic = {"a": 1}
        cyclic["self"] = cyclic
        self.assertTrue(Event(fields=cyclic).fingerprint())
        self.assertTrue(Event(fields={"s": {1, 2}, "b": b"x"}).fingerprint())


def _rule(**corr):
    base = dict(type="event_count", rules=["r1"], group_by=["user.name"],
                timespan="5m", threshold={"gte": 3})
    base.update(corr)
    return Rule(id="c1", title="t", level="high", correlation=base)


def _ev(seconds=0, user="alice", **fields):
    return Event(fields={"user.name": user, **fields},
                 timestamp=T0 + timedelta(seconds=seconds))


class TestCorrelacaoEdge(unittest.TestCase):
    """Fora de ordem, duplicados, unhashable e validação da correlação."""

    def test_fora_de_ordem_first_last_corretos(self):
        c = Correlator([_rule()])
        alerts = []
        for dt in (120, 0, 60):
            alerts += c.feed("r1", _ev(dt))
        self.assertEqual(len(alerts), 1)
        self.assertLessEqual(alerts[0].context["first_seen"],
                             alerts[0].context["last_seen"])
        self.assertEqual(alerts[0].context["count"], 3)

    def test_temporal_fora_de_ordem_por_timestamp(self):
        c = Correlator([_rule(type="temporal_ordered",
                              rules=["r1", "r2"], threshold={})])
        # r2 chega primeiro mas tem timestamp posterior ao r1 atrasado
        alerts = c.feed("r2", _ev(60)) + c.feed("r1", _ev(0))
        self.assertEqual(len(alerts), 1)

    def test_mesmo_evento_reentregue_nao_conta(self):
        c = Correlator([_rule()])
        event = _ev(0)
        alerts = c.feed("r1", event) + c.feed("r1", event) \
            + c.feed("r1", event)
        self.assertEqual(alerts, [])
        alerts = c.feed("r1", _ev(10)) + c.feed("r1", _ev(20))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(set(alerts[0].event_ids)), 3)

    def test_group_by_unhashable(self):
        c = Correlator([_rule(threshold={"gte": 2})])
        alerts = c.feed("r1", _ev(0, user=["alice", "bob"])) \
            + c.feed("r1", _ev(10, user=["alice", "bob"]))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].group_key["user.name"], ["alice", "bob"])
        c2 = Correlator([_rule(threshold={"gte": 2})])
        alerts = c2.feed("r1", _ev(0, user={"n": "alice"})) \
            + c2.feed("r1", _ev(10, user={"n": "alice"}))
        self.assertEqual(len(alerts), 1)

    def test_value_count_unhashable(self):
        c = Correlator([_rule(type="value_count", field="dst",
                              threshold={"gte": 2})])
        alerts = c.feed("r1", _ev(0, dst=["a"])) \
            + c.feed("r1", _ev(10, dst=["b"]))
        self.assertEqual(len(alerts), 1)

    def test_timestamp_naive_nao_quebra(self):
        c = Correlator([_rule(threshold={"gte": 2})])
        naive = Event(fields={"user.name": "alice"},
                      timestamp=datetime(2026, 12, 25, 21, 1))
        alerts = c.feed("r1", _ev(0)) + c.feed("r1", naive)
        self.assertEqual(len(alerts), 1)

    def test_feed_tipos_invalidos(self):
        c = Correlator([_rule()])
        with self.assertRaises(TypeError):
            c.feed("r1", None)
        with self.assertRaises(TypeError):
            c.feed(None, _ev(0))

    def test_validacao_threshold(self):
        for corr in (dict(threshold={"gte": 0}),
                     dict(threshold={"gte": -1}),
                     dict(threshold={"gte": 2, "gt": 1}),
                     dict(threshold={"gte": "3"}),
                     dict(threshold={"gte": INF}),
                     dict(threshold={"min": 3}),
                     dict(threshold=5)):
            with self.assertRaises(RuleError, msg=str(corr)):
                Correlator([_rule(**corr)])

    def test_validacao_geral(self):
        for corr in (dict(rules="r1"), dict(rules=[]), dict(rules=[1]),
                     dict(group_by="user.name"), dict(group_by=42),
                     dict(type="value_count", field=42),
                     dict(type="value_count", field=""),
                     dict(timespan=0), dict(timespan=-300),
                     dict(timespan=INF), dict(timespan=NAN),
                     dict(timespan=True), dict(timespan="999999999d")):
            with self.assertRaises(RuleError, msg=str(corr)):
                Correlator([_rule(**corr)])

    def test_parse_timespan_limites(self):
        self.assertEqual(parse_timespan("5m"), timedelta(minutes=5))
        for bad in ("9" * 5000 + "d", "0s", -1, INF, NAN, True, None, ""):
            with self.assertRaises(RuleError, msg=repr(bad)):
                parse_timespan(bad)

    def test_atrasado_alem_da_janela_nao_dispara_com_futuro(self):
        c = Correlator([_rule()])
        alerts = []
        for dt in (0, 60, 120):  # dispara e entra em cooldown
            alerts += c.feed("r1", _ev(dt))
        self.assertEqual(len(alerts), 1)
        # atrasados dentro da janela original, durante o cooldown
        for dt in (30, 90, 150):
            alerts += c.feed("r1", _ev(dt))
        self.assertEqual(len(alerts), 1)

    def test_buffer_tem_teto(self):
        from siem_soar.correlation import MAX_HITS_PER_GROUP
        c = Correlator([_rule(threshold={"gte": 10**9})])
        for i in range(MAX_HITS_PER_GROUP + 50):
            c.feed("r1", _ev(i % 200))
        total = sum(len(b) for b in c._buffers.values())
        self.assertLessEqual(total, MAX_HITS_PER_GROUP)


class TestFuzzDeterministico(unittest.TestCase):
    """Fuzz com seed fixa: parse_any/parse_many nunca levantam."""

    def test_fuzz_parse_any_nunca_levanta(self):
        rng = random.Random(20261225)
        alphabet = "<>{}[]|=@:;,.\"\'\\ \t\nabcXYZ019-_/\x00\x1b\ud800é👩"
        for _ in range(600):
            text = "".join(rng.choice(alphabet)
                           for _ in range(rng.randrange(0, 120)))
            result = parse_any(text)
            self.assertIsInstance(result.ok, bool)
            if result.event is not None:
                result.event.fingerprint()
                result.event.to_dict()
        for _ in range(200):
            blob = bytes(rng.randrange(256) for _ in range(rng.randrange(80)))
            self.assertIsInstance(parse_any(blob).ok, bool)
        for _ in range(200):
            data = {rng.choice(["user", "src_port", "timestamp", "x", 1, None]):
                    rng.choice([INF, NAN, None, "alice", 443, [1], {"a": 1},
                                "2026-13-45T99:99:99Z"])
                    for _ in range(rng.randrange(5))}
            self.assertIsInstance(parse_any(data).ok, bool)


if __name__ == "__main__":
    unittest.main()
