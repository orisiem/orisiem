#!/usr/bin/env python3
"""Ingestão universal/normalização automática — fixtures sintéticas."""
import sys
import unittest
from datetime import timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from siem_soar.ingest import (  # noqa: E402
    SUPPORTED_FORMATS, SchemaRegistry, UniversalConnector,
    deduplicate_events, detect_format, event_dedup_key,
    normalize_severity, parse_any, parse_many, parse_timestamp_any)

FIX = ROOT / "exemplos" / "formatos"


class TestFormatos(unittest.TestCase):
    """parse_any por formato (JSON, syslog, CEF/LEEF, KV, XML, cloud, domínios)."""
    def assertEvent(self, raw, fmt=None, **fields):
        """Parseia `raw`, exige ok/formato/campos e presença de OCSF + qualidade."""
        r = parse_any(raw)
        self.assertTrue(r.ok, r.quarantine)
        if fmt:
            self.assertEqual(r.format, fmt)
        for key, value in fields.items():
            self.assertEqual(r.event.fields.get(key), value, key)
        self.assertIn("ocsf.class_uid", r.event.fields)
        self.assertGreater(r.event.fields["ori.quality"], 0)
        return r.event

    def test_json_aliases_e_timezone(self):
        e = self.assertEvent(
            '{"src_ip":"203.0.113.10","user":"DOMINIO\\\\alice",'
            '"action":"login_failed","timestamp":"2026-12-25T21:00:00-03:00"}',
            "json", **{"source.ip": "203.0.113.10", "user.name": "alice",
                       "user.domain": "DOMINIO", "event.outcome": "failure"})
        self.assertEqual(e.timestamp.hour, 0)  # -03:00 -> UTC dia seguinte
        self.assertEqual(e.timestamp.tzinfo, timezone.utc)

    def test_syslog_3164_e_5424(self):
        self.assertEvent(
            "Dec 25 21:00:01 srv-01 sshd[9]: Failed password for root "
            "from 192.0.2.55 port 51000 ssh2", "syslog_rfc3164",
            **{"user.name": "root", "source.ip": "192.0.2.55",
               "event.outcome": "failure"})
        e = self.assertEvent(
            '<134>1 2026-12-25T21:00:00Z srv-01 sshd 9 ID47 '
            '[exampleSDID@32473 iut="3"] Accepted password for alice '
            'from 192.168.1.50', "syslog_rfc5424",
            **{"event.outcome": "success", "host.name": "srv-01"})
        self.assertEqual(
            e.fields["syslog.structured_data.exampleSDID@32473.iut"], "3")

    def test_cef_e_leef(self):
        self.assertEvent(
            "CEF:0|Ex|FW|1.0|100|Malware detected|8|src=203.0.113.10 "
            "dst=10.0.0.5 dpt=443 suser=alice msg=coisa ruim",
            "cef", **{"source.ip": "203.0.113.10",
                      "destination.port": 443, "event.severity": "high",
                      "rule.name": "Malware detected"})
        self.assertEvent(
            "LEEF:2.0|Ex|Proxy|1.0|42|\tsrc=203.0.113.10\tusrName=bob",
            "leef", **{"source.ip": "203.0.113.10", "user.name": "bob"})

    def test_kv_apache_texto(self):
        self.assertEvent(
            "timestamp=2026-12-25T21:00:00Z action=deny src=203.0.113.10 "
            "dst=10.0.0.5 dport=22", "key_value",
            **{"event.outcome": "failure", "destination.port": 22})
        self.assertEvent(
            '203.0.113.10 - alice [25/Dec/2026:21:00:00 -0300] '
            '"GET /admin HTTP/1.1" 403 512 "-" "Mozilla/5.0"', "apache",
            **{"http.response.status_code": 403, "user.name": "alice"})
        e = self.assertEvent(
            "falha vinda de 198.51.100.7 para https://evil.invalid/x "
            "hash " + "a" * 64, "text",
            **{"source.ip": "198.51.100.7", "url.domain": "evil.invalid",
               "file.hash.sha256": "a" * 64})
        self.assertLess(e.fields["ori.quality"], 0.8)

    def test_windows_xml_e_json(self):
        self.assertEvent(
            "<Event><System><EventID>4625</EventID><Channel>Security"
            "</Channel><Computer>WS-01</Computer>"
            '<TimeCreated SystemTime="2026-12-25T21:00:00Z"/></System>'
            '<EventData><Data Name="TargetUserName">alice</Data>'
            '<Data Name="IpAddress">203.0.113.10</Data></EventData></Event>',
            "windows_event_xml",
            **{"user.name": "alice", "event.action": "logon",
               "event.outcome": "failure", "event.code": "4625"})
        self.assertEvent(
            '{"EventID":4624,"Channel":"Security","Computer":"WS-02",'
            '"TimeCreated":"2026-12-25T21:00:00Z","EventData":'
            '{"TargetUserName":"bob","IpAddress":"192.168.1.60"}}',
            "windows_event_json", **{"event.outcome": "success"})

    def test_cloud_aws_azure_gcp(self):
        self.assertEvent(
            '{"eventSource":"iam.amazonaws.com","eventName":"CreateUser",'
            '"awsRegion":"sa-east-1","eventTime":"2026-12-25T21:00:00Z",'
            '"sourceIPAddress":"203.0.113.10","userIdentity":'
            '{"userName":"alice"}}', "aws_cloudtrail",
            **{"cloud.provider": "aws", "user.name": "alice"})
        self.assertEvent(
            '{"timeGenerated":"2026-12-25T21:00:00Z","operationName":'
            '"Microsoft.Compute/virtualMachines/write","resourceId":"/x",'
            '"callerIpAddress":"203.0.113.10","resultType":"Failure"}',
            "azure", **{"cloud.provider": "azure",
                        "event.outcome": "failure"})
        self.assertEvent(
            '{"insertId":"a","logName":"projects/d/logs/audit",'
            '"timestamp":"2026-12-25T21:00:00Z","severity":"ERROR",'
            '"resource":{"type":"gce_instance","labels":'
            '{"project_id":"demo"}},"protoPayload":{"methodName":"insert",'
            '"authenticationInfo":{"principalEmail":"a@exemplo.invalid"},'
            '"requestMetadata":{"callerIp":"203.0.113.10"}}}', "gcp",
            **{"cloud.provider": "gcp", "event.severity": "high"})

    def test_dominios_email_dns_edr_ot_firewall_proxy(self):
        r = parse_any("From: a@exemplo.invalid To: b@exemplo.invalid "
                      "Subject: Fatura spf=fail dkim=none")
        self.assertEqual(r.format, "email")
        self.assertEqual(r.event.fields["email.auth.spf"], "fail")
        for raw, domain in (
                ('{"dns_query":"evil.invalid","qtype":"TXT",'
                 '"src_ip":"10.0.0.20"}', "dns"),
                ('{"process_name":"powershell.exe","command_line":'
                 '"powershell -enc aQBmAA==","hostname":"ws-03"}', "edr"),
                ('{"message":"Modbus write coil to PLC-01",'
                 '"src_ip":"10.0.0.30"}', "ot"),
                ('{"src_ip":"203.0.113.10","dst_ip":"10.0.0.5",'
                 '"dport":22,"action":"deny"}', "firewall"),
                ('{"url":"https://exemplo.invalid/","user_agent":"curl",'
                 '"status_code":200,"src_ip":"10.0.0.9"}', "proxy")):
            r = parse_any(raw)
            self.assertTrue(r.ok)
            self.assertEqual(r.event.fields.get("ori.domain"), domain, raw)
        edr = parse_any('{"process_name":"powershell.exe","command_line":'
                        '"powershell -enc aQBmAA=="}')
        self.assertIn("T1059.001", edr.event.fields["threat.technique.id"])


class TestFluxos(unittest.TestCase):
    """parse_many: arquivo misto, CSV/TSV, wrappers JSON, XXE e quarentena sem crash."""
    def test_arquivo_misto_e_quarentena(self):
        batch = parse_many(FIX / "logs-mistos.log")
        self.assertEqual(batch.stats["quarantined"], 1)
        self.assertGreaterEqual(batch.stats["parsed"], 15)
        for fmt in ("json", "syslog_rfc3164", "syslog_rfc5424", "cef",
                    "leef", "key_value", "apache", "windows_event_xml",
                    "aws_cloudtrail", "azure", "gcp", "windows_event_json",
                    "email"):
            self.assertIn(fmt, batch.stats["by_format"], fmt)

    def test_csv_tsv_com_cabecalho(self):
        csv_batch = parse_many(FIX / "eventos.csv")
        self.assertEqual(csv_batch.stats["by_format"], {"csv": 2})
        self.assertEqual(csv_batch.events[0].fields["destination.port"], 22)
        tsv_batch = parse_many(FIX / "eventos.tsv")
        self.assertEqual(tsv_batch.stats["by_format"], {"tsv": 1})
        self.assertEqual(tsv_batch.events[0].fields["user.name"], "alice")

    def test_wrappers_json_e_jsonl(self):
        batch = parse_many(FIX / "cloudtrail.json")
        self.assertEqual(batch.stats["by_format"], {"aws_cloudtrail": 1})
        batch = parse_many('{"a":1}\n{"a":2}\n')
        self.assertEqual(batch.stats["parsed"], 2)
        batch = parse_many([{"src_ip": "203.0.113.10"}, "texto solto"])
        self.assertEqual(batch.stats["parsed"], 2)

    def test_xml_generico_e_xxe_quarentena(self):
        r = parse_any("<log><user>alice</user><src_ip>203.0.113.10</src_ip></log>")
        self.assertTrue(r.ok)
        self.assertEqual(r.event.fields["user.name"], "alice")
        r = parse_any('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "boom">]>'
                      "<x>&e;</x>")
        self.assertFalse(r.ok)
        self.assertIn("XXE", r.quarantine.reason)

    def test_quarentena_sem_crash(self):
        for raw in ("{quebrado", "", b"\x00\x01binario", "x" * 2_000_000):
            r = parse_any(raw)
            self.assertFalse(r.ok, repr(raw)[:40])
            self.assertIsNotNone(r.quarantine)

    def test_ip_invalido_preservado(self):
        r = parse_any('{"src_ip":"999.1.1.1","user":"alice"}')
        self.assertTrue(r.ok)
        self.assertNotIn("source.ip", r.event.fields)
        self.assertEqual(r.event.fields["ori.invalid.source.ip"], "999.1.1.1")


class TestSchemaETimestamps(unittest.TestCase):
    """SchemaRegistry/evolução, timestamps variados, detect_format e conector universal."""
    def test_schema_evolution(self):
        schema = SchemaRegistry()
        batch = parse_many(
            ['{"src_ip":"203.0.113.10","user":"alice"}',
             '{"src_ip":"203.0.113.11","campo_novo_xyz":"valor"}'],
            schema=schema)
        self.assertEqual(batch.stats["parsed"], 2)
        self.assertIn("campo_novo_xyz", schema.fields)
        self.assertEqual(
            batch.events[1].fields["campo_novo_xyz"], "valor")
        self.assertGreaterEqual(schema.version, 2)
        self.assertTrue(schema.summary()["fingerprint"])

    def test_timestamps_varios_formatos(self):
        cases = [
            ("2026-12-25T21:00:00Z", 21),
            ("2026-12-25 21:00:00", 21),
            ("25/12/2026 21:00:00", 21),
            ("25/Dec/2026:21:00:00 -0300", 0),
            (1798232400, None),          # epoch s
            (1798232400000, None),       # epoch ms
        ]
        for value, hour in cases:
            dt, _ = parse_timestamp_any(value)
            self.assertIsNotNone(dt, value)
            if hour is not None:
                self.assertEqual(dt.hour, hour, value)
        dt, assumed = parse_timestamp_any("2026-12-25 21:00:00",
                                          "America/Sao_Paulo")
        self.assertTrue(assumed)
        self.assertEqual(dt.hour, 0)  # 21h BRT = 00h UTC

    def test_detect_e_connector(self):
        self.assertEqual(detect_format("CEF:0|a|b").format, "cef")
        connector = UniversalConnector()
        events = list(connector.read(FIX / "logs-mistos.log"))
        self.assertGreaterEqual(len(events), 15)
        self.assertEqual(len(connector.quarantined), 1)
        self.assertIsNotNone(connector.schema.summary()["fingerprint"])


class TestMatrizFormatosExtra(unittest.TestCase):
    """Matriz passo a passo: cada formato suportado com fixture sintética."""

    # (rótulo, registro, formato esperado ou domínio ori.domain)
    MATRIZ = [
        ("json", '{"src_ip":"203.0.113.10","user":"alice"}', "json"),
        ("syslog5424", '<134>1 2026-12-25T21:00:00Z srv sshd 9 ID - '
         "Accepted password for alice from 192.168.1.50", "syslog_rfc5424"),
        ("syslog3164", "Dec 25 21:00:00 srv sshd[9]: Failed password "
         "for root from 192.0.2.55", "syslog_rfc3164"),
        ("cef", "CEF:0|Ex|FW|1.0|100|Deny|7|src=203.0.113.10", "cef"),
        ("cef-sobre-syslog", "<134>Dec 25 21:00:00 fw CEF:0|Ex|FW|1.0|100|"
         "Deny|7|src=203.0.113.10 dst=10.0.0.5", "cef"),
        ("leef", "LEEF:2.0|Ex|Proxy|1.0|42|\tsrc=203.0.113.10", "leef"),
        ("leef-delim-custom", "LEEF:2.0|Ex|Proxy|1.0|42|^|"
         "src=203.0.113.10^usrName=bob", "leef"),
        ("xml", "<log><user>alice</user><src_ip>203.0.113.10</src_ip></log>",
         "xml"),
        ("windows-xml", "<Event><System><EventID>4625</EventID>"
         "<Computer>WS-01</Computer></System></Event>",
         "windows_event_xml"),
        ("windows-json", '{"EventID":4624,"Channel":"Security",'
         '"Computer":"WS-02"}', "windows_event_json"),
        ("kv", "action=deny src=203.0.113.10 dst=10.0.0.5 dport=22",
         "key_value"),
        ("texto", "falha vinda de 198.51.100.7", "text"),
        ("apache", '203.0.113.10 - alice [25/Dec/2026:21:00:00 -0300] '
         '"GET /admin HTTP/1.1" 403 512 "-" "Mozilla/5.0"', "apache"),
        ("nginx-error", "2026/12/25 21:00:00 [error] 123#0: *1 connect() "
         "failed, client: 203.0.113.10, server: exemplo.invalid", "nginx"),
        ("cloudtrail", '{"eventSource":"iam.amazonaws.com",'
         '"eventName":"CreateUser","eventTime":"2026-12-25T21:00:00Z"}',
         "aws_cloudtrail"),
        ("azure", '{"timeGenerated":"2026-12-25T21:00:00Z",'
         '"operationName":"Sign-in activity","resourceId":"/x",'
         '"resultType":"50126"}', "azure"),
        ("gcp", '{"insertId":"a","logName":"projects/d/logs/audit",'
         '"timestamp":"2026-12-25T21:00:00Z","severity":"ERROR",'
         '"resource":{"type":"gce_instance","labels":{"project_id":"d"}}}',
         "gcp"),
        ("firewall", '{"src_ip":"203.0.113.10","dst_ip":"10.0.0.5",'
         '"dport":22,"action":"deny"}', "firewall"),
        ("proxy", '{"url":"https://exemplo.invalid/","user_agent":"curl",'
         '"status_code":200}', "proxy"),
        ("dns", '{"dns_query":"evil.invalid","qtype":"TXT"}', "dns"),
        ("email", "From: a@exemplo.invalid To: b@exemplo.invalid "
         "Subject: Fatura spf=fail", "email"),
        ("edr", '{"process_name":"powershell.exe","command_line":'
         '"powershell -enc AA==","hostname":"ws-03"}', "edr"),
        ("ot", '{"message":"Modbus write coil to PLC-01",'
         '"src_ip":"10.0.0.30"}', "ot"),
    ]

    def test_matriz_todos_formatos(self):
        vistos = set()
        for rotulo, raw, esperado in self.MATRIZ:
            r = parse_any(raw, reference_year=2026)
            self.assertTrue(r.ok, rotulo)
            obtido = {r.format, r.event.fields.get("ori.domain")}
            self.assertIn(esperado, obtido, f"{rotulo}: {obtido}")
            vistos.add(esperado)
            # ECS/OCSF sempre presentes
            self.assertIn("event.severity", r.event.fields, rotulo)
            self.assertIn("ocsf.class_uid", r.event.fields, rotulo)
            self.assertIn("ocsf.severity_id", r.event.fields, rotulo)
            self.assertGreaterEqual(r.event.fields["ori.quality"], 0, rotulo)
            self.assertLessEqual(r.event.fields["ori.quality"], 1, rotulo)
        # csv/tsv/jsonl são de lote (cabeçalho/linhas), testados abaixo
        self.assertTrue(vistos <= set(SUPPORTED_FORMATS))

    def test_csv_tsv_jsonl_em_lote(self):
        self.assertEqual(parse_many(FIX / "eventos.csv").stats["by_format"],
                         {"csv": 2})
        self.assertEqual(
            parse_many(FIX / "eventos-ponto-e-virgula.csv")
            .stats["by_format"], {"csv": 2})
        self.assertEqual(parse_many(FIX / "eventos.tsv").stats["by_format"],
                         {"tsv": 1})
        jsonl = parse_many('{"a":1}\n{"a":2}\n')
        self.assertEqual(jsonl.stats["parsed"], 2)

    def test_fixtures_extras(self):
        batch = parse_many(FIX / "logs-extras.log", reference_year=2026)
        self.assertEqual(batch.stats["parsed"], 10)
        self.assertEqual(batch.stats["quarantined"], 0)
        for fmt in ("json", "cef", "leef", "nginx", "syslog_rfc3164",
                    "key_value", "text"):
            self.assertIn(fmt, batch.stats["by_format"], fmt)
        email = parse_many(FIX / "email.eml")
        self.assertEqual(email.stats["parsed"], 1)
        ev = email.events[0]
        self.assertEqual(ev.fields["email.subject"], "Fatura vencida")
        self.assertEqual(ev.fields["email.auth.spf"], "fail")
        self.assertEqual(ev.timestamp.hour, 0)  # 21h -03:00 -> UTC
        sysmon = parse_many(FIX / "windows-sysmon.json").events[0]
        self.assertEqual(sysmon.fields["process.name"], "powershell.exe")
        self.assertIn("T1059.001", sysmon.fields["threat.technique.id"])
        self.assertEqual(sysmon.fields["file.hash.sha256"], "a" * 64)
        self.assertEqual(sysmon.fields["user.name"], "alice")

    def test_syslog_nao_e_edr_e_prosa_nao_e_csv(self):
        r = parse_any("Dec 25 21:00:00 srv sshd[9]: Failed password "
                      "for root from 192.0.2.55", reference_year=2026)
        self.assertNotEqual(r.event.fields.get("ori.domain"), "edr")
        r = parse_any("verificacao concluida, nenhum ransomware "
                      "encontrado, varredura limpa")
        self.assertEqual(r.format, "text")
        self.assertNotIn("threat.technique.id", r.event.fields)
        self.assertEqual(r.event.fields["event.severity"], "informational")


class TestTimestampsExtra(unittest.TestCase):
    """Timestamps/timezones: compacto, IANA, RFC2822, epoch, DST, inválido."""

    def test_formatos_e_fusos(self):
        casos = [
            ("20261225210000", 21),               # compacto, não epoch
            ("2026-12-25 21:00:00 America/Sao_Paulo", 0),
            ("Fri, 25 Dec 2026 21:00:00 -0300", 0),   # RFC 2822
            ("2026-12-25T21:00:00+05:30", 15),
            ("1798232400000000000", 21),          # epoch ns
        ]
        for valor, hora in casos:
            dt, _ = parse_timestamp_any(valor)
            self.assertIsNotNone(dt, valor)
            self.assertEqual(dt.hour, hora, valor)
        # DST: Nova York verão -04, inverno -05
        self.assertEqual(parse_timestamp_any(
            "2026-07-01 12:00:00", "America/New_York")[0].hour, 16)
        self.assertEqual(parse_timestamp_any(
            "2026-01-01 12:00:00", "America/New_York")[0].hour, 17)
        self.assertEqual(parse_timestamp_any("2026-13-45T99:99:99Z"),
                         (None, False))
        self.assertEqual(parse_timestamp_any(-5), (None, False))

    def test_data_hora_separadas_e_invalido_marcado(self):
        r = parse_any('date=2026-12-25 time=21:04:00 devname="FG-01" '
                      'srcip=203.0.113.10 action="deny"')
        self.assertEqual(r.event.timestamp.hour, 21)
        self.assertEqual(r.event.fields["host.name"], "fg-01")
        r = parse_any('{"timestamp":"lixo","src_ip":"203.0.113.10"}')
        self.assertTrue(r.event.fields["ori.timestamp_invalid"])
        self.assertTrue(r.event.fields["ori.timestamp_missing"])


class TestNormalizacaoExtra(unittest.TestCase):
    """ECS/OCSF, severidade por escala, MITRE, validação de faixas."""

    def test_severidade_por_escala(self):
        self.assertEqual(normalize_severity(0, "json"), "informational")
        self.assertEqual(normalize_severity(5, "json"), "critical")
        self.assertEqual(normalize_severity(0, "syslog_rfc5424"), "critical")
        self.assertEqual(normalize_severity(4, "windows_event_json"),
                         "informational")
        self.assertEqual(normalize_severity(2, "windows_event_xml"), "high")
        suricata = parse_any(
            '{"timestamp":"2026-12-25T21:00:00Z","event_type":"alert",'
            '"src_ip":"203.0.113.10","alert":{"signature":"ET X",'
            '"severity":1}}')
        self.assertEqual(suricata.event.fields["event.severity"], "critical")
        self.assertEqual(suricata.event.fields["rule.name"], "ET X")

    def test_faixas_e_mitre_invalido(self):
        r = parse_any('{"src_ip":"203.0.113.10","dport":99999,'
                      '"sport":-1,"status_code":999}')
        self.assertEqual(set(r.event.fields["ori.invalid_fields"]),
                         {"source.port", "destination.port",
                          "http.response.status_code"})
        r = parse_any('{"message":"oi","technique_id":"NAO-EXISTE"}')
        self.assertNotIn("threat.technique.id", r.event.fields)
        self.assertIn("threat.technique.id",
                      r.event.fields["ori.invalid_fields"])
        r = parse_any('{"message":"oi","technique_id":"t1110.001"}')
        self.assertEqual(r.event.fields["threat.technique.id"], ["T1110.001"])

    def test_ecs_categoria_lista_e_acao_camel(self):
        r = parse_any('{"event":{"category":["authentication","network"],'
                      '"action":"logon"}}')
        self.assertEqual(r.event.fields["event.category"],
                         ["authentication", "network"])
        r = parse_any('{"eventSource":"iam.amazonaws.com",'
                      '"eventName":"CreateUser",'
                      '"eventTime":"2026-12-25T21:00:00Z",'
                      '"userIdentity":{"arn":"arn:aws:iam::1:user/alice"}}')
        self.assertEqual(r.event.fields["event.action"], "create_user")
        self.assertEqual(r.event.fields["user.name"], "alice")

    def test_zeek_okta_bind(self):
        zeek = parse_any('{"ts":1798232400.0,"id.orig_h":"203.0.113.10",'
                         '"id.resp_h":"10.0.0.5","id.resp_p":443}')
        self.assertEqual(zeek.event.fields["destination.port"], 443)
        self.assertEqual(zeek.event.fields["event.category"], ["network"])
        okta = parse_any('{"published":"2026-12-25T21:00:00Z",'
                         '"eventType":"user.session.start","actor":'
                         '{"alternateId":"alice@exemplo.invalid"},'
                         '"client":{"ipAddress":"203.0.113.10"},'
                         '"outcome":{"result":"FAILURE"}}')
        self.assertEqual(okta.event.fields["source.ip"], "203.0.113.10")
        self.assertEqual(okta.event.fields["event.category"],
                         ["authentication"])
        bind = parse_any("Dec 25 21:00:00 srv named[1]: client 10.0.0.20 "
                         "query: evil.invalid IN TXT +", reference_year=2026)
        self.assertEqual(bind.event.fields["dns.question.name"],
                         "evil.invalid")
        self.assertEqual(bind.event.fields["ocsf.class_uid"], 4003)


class TestDedupQualidadeSchemaQuarentena(unittest.TestCase):
    """Deduplicação, qualidade, schema registry e quarentena."""

    def test_dedup_exata_e_fingerprint_estavel(self):
        linha = ('{"src_ip":"203.0.113.10","user":"alice",'
                 '"timestamp":"2026-12-25T21:00:00Z"}')
        outra_ordem = ('{"user":"alice","src_ip":"203.0.113.10",'
                       '"timestamp":"2026-12-25T21:00:00Z"}')
        outro_instante = linha.replace("21:00", "22:00")
        batch = parse_many([linha, outra_ordem, outro_instante],
                           dedupe=True)
        self.assertEqual(batch.stats["parsed"], 2)
        self.assertEqual(batch.stats["duplicates_removed"], 1)
        # sem dedupe, nada é removido (correlação conta repetições)
        self.assertEqual(parse_many([linha, linha]).stats["parsed"], 2)
        eventos = parse_many([linha, outra_ordem]).events
        self.assertEqual(eventos[0].fingerprint(),
                         eventos[1].fingerprint())
        self.assertEqual(event_dedup_key(eventos[0]),
                         event_dedup_key(eventos[1]))
        unicos, removidos = deduplicate_events(eventos)
        self.assertEqual((len(unicos), removidos), (1, 1))

    def test_qualidade_ordena_rico_pobre_invalido(self):
        rico = parse_any('{"@timestamp":"2026-12-25T21:00:00Z",'
                         '"src_ip":"203.0.113.10","dst_ip":"10.0.0.5",'
                         '"user":"alice","hostname":"srv",'
                         '"action":"logon","message":"ok"}')
        pobre = parse_any("hello")
        invalido = parse_any('{"src_ip":"999.1.1.1","dport":"xyz",'
                             '"timestamp":"lixo"}')
        self.assertGreater(rico.event.fields["ori.quality"],
                           pobre.event.fields["ori.quality"])
        self.assertGreater(pobre.event.fields["ori.quality"],
                           invalido.event.fields["ori.quality"])

    def test_schema_conflito_tipo_versiona(self):
        schema = SchemaRegistry()
        parse_many(['{"campo":1}', '{"campo":"texto"}'], schema=schema)
        resumo = schema.summary()
        self.assertEqual(resumo["fields"]["campo"]["types"], ["int", "str"])
        self.assertGreaterEqual(resumo["version"], 2)
        self.assertNotIn("log.original", resumo["fields"])

    def test_quarentena_bom_vazio_wrapper_csv(self):
        self.assertTrue(parse_any('\ufeff{"src_ip":"203.0.113.10"}').ok)
        self.assertFalse(parse_any("{}").ok)
        self.assertFalse(parse_any({}).ok)
        self.assertEqual(parse_many('{"Records":[]}').stats["parsed"], 0)
        self.assertEqual(parse_many("timestamp,src_ip,user\n")
                         .stats["parsed"], 0)
        bom_csv = parse_many(
            "\ufefftimestamp,src_ip,user\n"
            "2026-12-25T21:00:00Z,203.0.113.10,alice\n")
        self.assertEqual(bom_csv.stats["by_format"], {"csv": 1})
        ragged = parse_many("timestamp,src_ip,user\n"
                            "2026-12-25T21:00:00Z,203.0.113.10,bob,extra\n")
        self.assertEqual(ragged.events[0].fields["col4"], "extra")
        misto = parse_many("timestamp,src_ip\n"
                           "2026-12-25T21:00:00Z,203.0.113.10\n"
                           '{"src_ip":"203.0.113.11"}\n')
        self.assertEqual(misto.stats["by_format"], {"csv": 1, "json": 1})
        # entrada do chamador nunca é mutada
        original = {"src_ip": "203.0.113.10", "__ori_format": "csv"}
        parse_any(original)
        self.assertIn("__ori_format", original)


if __name__ == "__main__":
    unittest.main()
