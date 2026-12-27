#!/usr/bin/env python3
"""QA CTI/feeds/vulnerabilidades — mocks offline, sem rede/chave/dado real.

Cobre MISP/OpenCTI/STIX/TAXII, abuse.ch (URLhaus/MalwareBazaar/
ThreatFox), KEV/EPSS/CVSS/OSV/GitHub Advisory, TTL/confiança/
proveniência/allowlist, NaN/inf, ``sources`` como string e
export/import (round-trip) dos três stores. Dados sintéticos
(RFC 5737/3849, .invalid, CVE/GHSA fictícios), relógio fixo.
Rode: python3 -m unittest tests.test_qa_cti_feeds_vuln_quality -v
"""
import json
import math
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ori_cti_connectors import (  # noqa: E402
    ConnectorError, TaxiiConnector, fetch_all_mock, get_connector,
    ingest_into_store, make_ioc, mock_payload, parse_payload)
from ori_cti_connectors.models import NormalizedIOC  # noqa: E402
from ori_vuln_feeds import (  # noqa: E402
    VulnerabilityRecord, VulnerabilityStore, cvss_v3_base_score,
    load_demo_store, parse_cisa_kev, parse_epss, parse_github_advisory,
    parse_nvd, parse_osv, rank_records, score_risk)
from ori_vuln_feeds.models import AffectedPackage, VulnFeedError  # noqa: E402
from siem_soar.cti import CtiError, Indicator, IndicatorStore  # noqa: E402

BASE = datetime(2026, 12, 25, 21, 0, tzinfo=timezone.utc)
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NAN, INF = float("nan"), float("inf")


def store_com(*records, min_confidence=50):
    """IndicatorStore com registros no relógio fixo."""
    store = IndicatorStore(min_confidence=min_confidence)
    for record in records:
        store.add_record(record, now=BASE)
    return store


class TestExportImportProveniencia(unittest.TestCase):
    """Round-trip preserva fontes, confiança por fonte e IDs externos."""

    def test_export_import_core_preserva_tudo(self):
        store = store_com(
            {"type": "ipv4", "value": "203.0.113.10", "confidence": 80,
             "source": "feed-a", "tags": ["c2"], "id": "ext-1"},
            {"type": "ipv4", "value": "203.0.113.10", "confidence": 60,
             "source": "feed-b"})
        clone = IndicatorStore()
        result = clone.ingest_json(store.export_json(), source="entrada",
                                   now=BASE)
        self.assertEqual((result.accepted, result.rejected), (1, 0))
        ind = clone.get("ipv4", "203.0.113.10")
        self.assertEqual(ind.confidence_by_source,
                         {"feed-a": 80.0, "feed-b": 60.0})
        self.assertEqual(ind.confidence, 92.0)
        self.assertEqual(ind.external_ids, ["ext-1"])
        self.assertIsNone(ind.valid_until)  # TTL implícito não vira explícito
        self.assertEqual(clone.export_json(), store.export_json())

    def test_export_state_import_state_allowlist_e_limiar(self):
        store = store_com({"type": "domain", "value": "evil.example.invalid",
                           "confidence": 90, "source": "feed-a"},
                          min_confidence=70)
        store.add_allowlist("domain", "bom.example.invalid")
        store.add_allowlist("ipv4-cidr", "192.0.2.0/24")
        clone = IndicatorStore()
        clone.import_state(json.dumps(store.export_state()), now=BASE)
        self.assertEqual(clone.min_confidence, 70)
        self.assertEqual(clone.allowlist, store.allowlist)
        self.assertEqual(len(clone), 1)
        with self.assertRaises(CtiError):
            clone.import_state({"indicators": [], "min_confidence": NAN})
        with self.assertRaises(CtiError):
            clone.import_state("não-json")
        with self.assertRaises(CtiError):
            clone.import_state([1, 2])

    def test_sources_string_e_lista_nao_infla(self):
        store = IndicatorStore()
        store.ingest_json([
            {"type": "ipv4", "value": "203.0.113.11", "confidence": 90,
             "sources": "feed-a"},
            {"type": "ipv4", "value": "203.0.113.12", "confidence": 90,
             "sources": ["feed-a", "feed-b"]},
            {"type": "ipv4", "value": "203.0.113.13",
             "confidence_by_source": {"feed-a": 80, "feed-b": 60}},
        ], now=BASE)
        self.assertEqual(store.get("ipv4", "203.0.113.11").sources, ["feed-a"])
        dois = store.get("ipv4", "203.0.113.12")
        self.assertEqual(dois.sources, ["feed-a", "feed-b"])
        self.assertAlmostEqual(dois.confidence, 90.0, places=1)
        self.assertEqual(store.get("ipv4", "203.0.113.13").confidence, 92.0)

    def test_to_record_roundtrip_sem_feed_ficticio(self):
        result = fetch_all_mock(now=BASE)
        store = IndicatorStore()
        ingest = store.ingest_json(
            json.dumps([ioc.to_record() for ioc in result.iocs]), now=BASE)
        self.assertEqual(ingest.rejected, 0)
        fontes = {s for ind in store.all() for s in ind.sources}
        self.assertFalse(any("+" in f for f in fontes), fontes)
        self.assertEqual(fontes, {s for ioc in result.iocs for s in ioc.sources})
        self.assertEqual(len(store), len(result.iocs))

    def test_vuln_export_import_preserva_fontes_e_kev(self):
        store = load_demo_store()
        clone = VulnerabilityStore()
        new, merged, rejected = clone.import_json(store.export_json())
        self.assertEqual((new, merged, rejected), (len(store), 0, 0))
        topo, copia = store.ranked(now=BASE)[0][0], clone.ranked(now=BASE)[0][0]
        self.assertEqual(copia.to_dict(), topo.to_dict())
        self.assertIn("cisa-kev", copia.sources)
        # reimportar funde (idempotente), item ruim vai p/ quarentena
        self.assertEqual(clone.import_json(store.export_json()),
                         (0, len(store), 0))
        self.assertEqual(clone.import_json([{"id": "lixo"}, 42]), (0, 0, 2))
        with self.assertRaises(VulnFeedError):
            clone.import_json([{"id": "lixo"}], strict=True)
        with self.assertRaises(VulnFeedError):
            clone.import_json("não-json")
        self.assertEqual(clone.import_json({"records": []}), (0, 0, 0))


class TestNaNEEntradasHostis(unittest.TestCase):
    """NaN/inf/bool nunca viram confiança/score máximo nem derrubam lote."""

    def test_confianca_nan_quarentena_em_todos_os_caminhos(self):
        store = IndicatorStore()
        result = store.ingest_json([
            {"type": "ipv4", "value": "203.0.113.1", "confidence": NAN},
            {"type": "ipv4", "value": "203.0.113.2", "confidence": "nan"},
            {"type": "ipv4", "value": "203.0.113.3",
             "confidence_by_source": {"feed-a": INF}},
            {"type": "ipv4", "value": "203.0.113.4", "ttl_days": NAN},
            {"type": "ipv4", "value": "203.0.113.5", "ttl_days": True},
            {"type": "ipv4", "value": "203.0.113.6", "first_seen": NAN},
            {"type": "ipv4", "value": "203.0.113.7", "first_seen": 10 ** 20},
            {"type": "ipv4", "value": "203.0.113.8", "confidence": 90,
             "source": "feed-a"},
        ], now=BASE)
        self.assertEqual((result.accepted, result.rejected), (1, 7))
        with self.assertRaises(CtiError):
            IndicatorStore(min_confidence=NAN)
        with self.assertRaises(CtiError):
            Indicator("ipv4", "203.0.113.1", {"feed-a": NAN})
        with self.assertRaises(ConnectorError):
            NormalizedIOC("ipv4", "203.0.113.1", {"feed-a": INF})
        with self.assertRaises(ConnectorError):
            make_ioc("ipv4", "203.0.113.1", source="x", ttl_days=NAN, now=BASE)
        # confiança 1.0 legítima (0,01 fração) não vira 100 na construção
        ind = Indicator("ipv4", "203.0.113.1", {"feed-a": 1.0})
        self.assertEqual(ind.confidence, 1.0)

    def test_provedores_nan_quarentena(self):
        casos = [
            ("threatfox", {"query_status": "ok", "data": [
                {"ioc": "203.0.113.40:443", "ioc_type": "ip:port",
                 "confidence_level": NAN}]}),
            ("abuseipdb", {"data": [{"ipAddress": "203.0.113.41",
                                     "abuseConfidenceScore": "nan"}]}),
            ("opencti", {"objects": [{"type": "indicator", "confidence": NAN,
                                      "pattern": "[ipv4-addr:value = "
                                                 "'203.0.113.43']"}]}),
            ("misp", {"response": {"Attribute": [
                {"type": "ip-dst", "value": "203.0.113.42", "to_ids": True,
                 "timestamp": NAN}]}}),
        ]
        for provider, payload in casos:
            result = parse_payload(provider, payload, now=BASE)
            self.assertEqual((result.accepted, result.rejected), (0, 1), provider)

    def test_vuln_nan_quarentena_e_score_saneado(self):
        self.assertEqual(parse_epss([{"cve": "CVE-2026-12345",
                                      "epss": NAN}]).rejected, 1)
        self.assertEqual(parse_github_advisory(
            {"ghsa_id": "GHSA-abcd-efgh-ijkl",
             "cvss": {"score": NAN}}).rejected, 1)
        with self.assertRaises(VulnFeedError):
            VulnerabilityRecord(id="CVE-2026-12345", cvss_score=INF)
        record = VulnerabilityRecord(id="CVE-2026-12345", cvss_score=9.8,
                                     epss_score=0.9, epss_percentile=0.9,
                                     kev=True)
        record.cvss_score = NAN      # mutação pós-parse não pontua máximo
        record.epss_score = INF
        assessment = score_risk(record, now=BASE)
        self.assertTrue(math.isfinite(assessment.score))
        self.assertLess(assessment.score, 100)
        self.assertEqual(assessment.components["epss"], 0.0)
        ranked = rank_records([record], now=BASE)
        self.assertTrue(math.isfinite(ranked[0][1].score))


class TestAllowlistTTLConfianca(unittest.TestCase):
    """Allowlist vence por contenção; TTL/decaimento/proveniência coerentes."""

    def test_allowlist_dominio_protege_url_email_subdominio(self):
        store = store_com(
            {"type": "url", "value": "http://evil.example.invalid/x",
             "confidence": 95, "source": "f"},
            {"type": "domain", "value": "sub.evil.example.invalid",
             "confidence": 95, "source": "f"},
            {"type": "email", "value": "phish@evil.example.invalid",
             "confidence": 95, "source": "f"})
        store.add_allowlist("domain", "evil.example.invalid")
        self.assertEqual(store.active(at=BASE), [])
        self.assertEqual(store.match_event(
            {"url.full": "http://evil.example.invalid/x",
             "dns.question.name": "sub.evil.example.invalid",
             "user.email": "phish@evil.example.invalid"}, at=BASE), [])

    def test_allowlist_cidr_protege_ip_e_cidr_menor(self):
        store = store_com(
            {"type": "ipv4", "value": "203.0.113.10", "confidence": 95,
             "source": "f"},
            {"type": "ipv4-cidr", "value": "203.0.113.0/25", "confidence": 95,
             "source": "f"},
            {"type": "ipv4", "value": "198.51.100.9", "confidence": 95,
             "source": "f"})
        store.add_allowlist("ipv4-cidr", "203.0.113.0/24")
        self.assertEqual([i.value for i in store.active(at=BASE)],
                         ["198.51.100.9"])
        self.assertIsNone(store.lookup("ipv4", "203.0.113.10", at=BASE))
        self.assertEqual(store.match_event({"source.ip": "203.0.113.10"},
                                           at=BASE), [])

    def test_last_seen_velho_sem_first_seen_nao_renasce(self):
        velho = (BASE - timedelta(days=60)).isoformat()
        store = store_com({"type": "ipv4", "value": "203.0.113.10",
                           "confidence": 100, "source": "f",
                           "last_seen": velho})
        ind = store.get("ipv4", "203.0.113.10")
        self.assertEqual(ind.last_seen, BASE - timedelta(days=60))
        self.assertFalse(ind.is_active(BASE))          # TTL 30d vencido
        ioc = make_ioc("ipv4", "203.0.113.10", source="f", confidence=100,
                       now=BASE, last_seen=velho)
        self.assertFalse(ioc.is_active(BASE))

    def test_merge_explicito_vencido_nao_mata_ttl_implicito(self):
        store = store_com(
            {"type": "ipv4", "value": "203.0.113.50", "confidence": 90,
             "source": "a", "last_seen": BASE.isoformat()},
            {"type": "ipv4", "value": "203.0.113.50", "confidence": 90,
             "source": "b",
             "last_seen": (BASE - timedelta(days=24)).isoformat(),
             "valid_until": (BASE - timedelta(days=15)).isoformat()})
        self.assertIsNotNone(store.lookup("ipv4", "203.0.113.50", at=BASE))

    def test_ttl_por_tipo_e_decaimento(self):
        for tipo, valor, dias in (("ipv4", "203.0.113.1", 30),
                                  ("domain", "evil.example.invalid", 90),
                                  ("sha256", SHA256, 365)):
            ioc = make_ioc(tipo, valor, source="f", confidence=100, now=BASE)
            self.assertEqual(ioc.expires_at, BASE + timedelta(days=dias), tipo)
            self.assertEqual(
                ioc.effective_confidence(BASE + timedelta(days=dias)), 50.0)


class TestTaxiiStixMispOpenCti(unittest.TestCase):
    """Envelope TAXII 2.1, bundle STIX, MISP e OpenCTI (mock)."""

    def test_taxii_mock_envelope_e_contexto(self):
        result = get_connector("taxii").fetch_mock(now=BASE)
        self.assertEqual((result.provider, result.accepted, result.skipped),
                         ("taxii", 2, 2))   # malware+relationship = contexto
        iocs = {i.key: i for i in result.iocs}
        self.assertEqual(iocs[("ipv4", "192.0.2.77")].confidence, 75)
        self.assertEqual(iocs[("ipv4", "192.0.2.77")].sources, ["taxii"])
        # SCO sem confidence: neutro 50, TTL de domínio 90d
        dominio = iocs[("domain", "taxii.example.invalid")]
        self.assertEqual(dominio.confidence, 50)
        self.assertEqual(dominio.expires_at, dominio.last_seen +
                         timedelta(days=90))
        self.assertIsInstance(get_connector("taxii"), TaxiiConnector)
        self.assertEqual(mock_payload("taxii", BASE)["more"], False)

    def test_taxii_paginacao_revogado_e_envelope_ruim(self):
        pagina = {"id": "envelope--1", "more": True, "next": "tok",
                  "objects": [
                      {"type": "indicator", "id": "indicator--1",
                       "pattern": "[domain-name:value IN "
                                  "('a.example.invalid', 'b.example.invalid')]",
                       "confidence": 80, "revoked": True,
                       "valid_until": "2027-06-01T00:00:00Z"},
                      {"type": "file", "hashes": {"SHA-256": SHA256}},
                      {"type": "indicator",
                       "pattern": "[process:name = 'x']"}]}
        result = parse_payload("taxii", pagina, now=BASE)
        self.assertEqual((result.accepted, result.rejected), (3, 1))
        self.assertEqual(result.active(at=BASE),
                         [i for i in result.iocs if i.type == "sha256"])
        for ruim in ({"objects": "x"}, {"more": True}, 42):
            with self.assertRaises(ConnectorError, msg=repr(ruim)):
                parse_payload("taxii", ruim, now=BASE)
        self.assertEqual(parse_payload("taxii", {"objects": []},
                                       now=BASE).accepted, 0)

    def test_taxii_ingere_no_store_com_proveniencia(self):
        store = IndicatorStore()
        delivered = ingest_into_store(
            get_connector("taxii").fetch_mock(now=BASE), store, now=BASE)
        self.assertEqual(delivered, 2)
        ind = store.get("ipv4", "192.0.2.77")
        self.assertEqual((ind.sources, ind.confidence), (["taxii"], 75.0))
        self.assertIsNotNone(store.lookup("ipv4", "192.0.2.77", at=BASE))

    def test_misp_opencti_formas_alternativas(self):
        misp = parse_payload("misp", [{"type": "domain",
                                       "value": "evil.example.invalid",
                                       "to_ids": "1"}], now=BASE)
        self.assertEqual(misp.iocs[0].confidence, 85)
        opencti = parse_payload("opencti", {"objects": [
            {"type": "ipv4-addr", "value": "203.0.113.9", "confidence": 66},
            {"type": "indicator", "value": "c2.example.invalid"}]}, now=BASE)
        self.assertEqual(opencti.accepted, 2)
        # STIX no núcleo: envelope TAXII também entra via ingest_stix
        store = IndicatorStore()
        result = store.ingest_stix(mock_payload("taxii", BASE), now=BASE)
        self.assertEqual(result.accepted, 2)


class TestAbuseCh(unittest.TestCase):
    """URLhaus/MalwareBazaar/ThreatFox: status, TTL e quarentena."""

    def test_query_status_e_formas(self):
        for provider in ("urlhaus", "malwarebazaar", "threatfox"):
            vazio = parse_payload(provider, {"query_status": "no_results"},
                                  now=BASE)
            self.assertEqual((vazio.accepted, vazio.rejected), (0, 0), provider)
            with self.assertRaises(ConnectorError, msg=provider):
                parse_payload(provider, {"query_status": "invalid_auth"},
                              now=BASE)
        unico = parse_payload("urlhaus", {"query_status": "ok",
                                          "url": "http://evil.example.invalid/",
                                          "url_status": "online"}, now=BASE)
        self.assertEqual(unico.iocs[0].confidence, 90)

    def test_threatfox_ipv6_porta_e_tipo_fora_de_escopo(self):
        result = parse_payload("threatfox", {"query_status": "ok", "data": [
            {"ioc": "[2001:db8::1]:443", "ioc_type": "ip:port",
             "confidence_level": 90},
            {"ioc": "203.0.113.1:0", "ioc_type": "ip:port",
             "confidence_level": 90},
            {"ioc": "x", "ioc_type": "mutex", "confidence_level": 90},
        ]}, now=BASE)
        self.assertEqual((result.accepted, result.rejected, result.skipped),
                         (1, 1, 1))
        self.assertEqual(result.iocs[0].key, ("ipv6", "2001:db8::1"))
        self.assertEqual(result.iocs[0].context["port"], 443)

    def test_malwarebazaar_hash_ruim_e_sem_hash(self):
        result = parse_payload("malwarebazaar", {"query_status": "ok", "data": [
            {"sha256_hash": "z" * 64, "md5_hash": "d41d8cd98f00b204e9800998ecf8427e"},
            {"file_name": "sem-hash.bin"},
        ]}, now=BASE)
        self.assertEqual((result.accepted, result.rejected), (1, 2))
        self.assertEqual(result.iocs[0].type, "md5")


class TestVulnFeeds(unittest.TestCase):
    """KEV/EPSS/CVSS/OSV/GitHub Advisory: parse, fusão e score."""

    def test_cvss_vetores_e_erros(self):
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), 0.0)
        self.assertIsNone(cvss_v3_base_score(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H"))
        self.assertIsNone(cvss_v3_base_score(None))
        for ruim in ("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                     "CVSS:3.1/AV:N", "lixo"):
            with self.assertRaises(VulnFeedError, msg=ruim):
                cvss_v3_base_score(ruim)

    def test_kev_epss_detalhes(self):
        kev = parse_cisa_kev({"vulnerabilities": [{
            "cveID": "CVE-2026-12345", "vendorProject": "Exemplo",
            "product": "Web", "dateAdded": "2026-12-01",
            "dueDate": "2026-12-20", "knownRansomwareCampaignUse": "Unknown",
            "notes": "ver https://exemplo.invalid/nota e "
                     "https://user:pass@exemplo.invalid/x"}]})
        record = kev.records[0]
        self.assertTrue(record.kev)
        self.assertIsNone(record.kev_ransomware)     # Unknown ≠ não
        self.assertEqual(record.references, ["https://exemplo.invalid/nota"])
        assessment = score_risk(record, now=BASE)
        self.assertTrue(assessment.kev_overdue)
        self.assertEqual(assessment.sla_days, 1)
        epss = parse_epss("#model_version:v2026,score_date:2026-12-25\n"
                          "cve,epss,percentile\nCVE-2026-12345,0.5,0.9\n")
        self.assertEqual(epss.records[0].epss_score, 0.5)
        self.assertIsNotNone(epss.records[0].epss_date)

    def test_osv_ghsa_identifiers_e_subcampos_ruins(self):
        osv = parse_osv({"id": "GHSA-abcd-efgh-ijkl",
                         "aliases": "CVE-2026-12345", "severity": "HIGH",
                         "affected": ["x", {"package": "x", "ranges": ["x"]}],
                         "references": "https://exemplo.invalid/x"})
        self.assertEqual(osv.records[0].cve_id, "CVE-2026-12345")
        self.assertEqual(osv.records[0].cvss_severity, "high")
        self.assertEqual(osv.records[0].references,
                         ["https://exemplo.invalid/x"])
        ghsa = parse_github_advisory({
            "ghsa_id": "GHSA-abcd-efgh-ijkl", "severity": "HIGH",
            "identifiers": [{"type": "GHSA", "value": "GHSA-abcd-efgh-ijkl"},
                            {"type": "CVE", "value": "CVE-2026-12345"}],
            "cvss": "9.8", "vulnerabilities": ["x"]})
        self.assertEqual(ghsa.records[0].canonical_id, "CVE-2026-12345")
        self.assertIn("GHSA-abcd-efgh-ijkl", ghsa.records[0].all_ids)

    def test_nvd_subcampos_ruins_nao_derrubam(self):
        result = parse_nvd({"vulnerabilities": [{"cve": {
            "id": "CVE-2026-12345", "metrics": "x", "weaknesses": ["x"],
            "configurations": ["x"], "descriptions": ["x"]}}]})
        self.assertEqual((result.accepted, result.rejected), (1, 0))
        self.assertIsNone(result.records[0].cvss_score)

    def test_record_string_nao_vira_caracteres(self):
        record = VulnerabilityRecord(
            id="CVE-2026-12345", sources="nvd", aliases="GHSA-abcd-efgh-ijkl",
            cwe_ids="CWE-79", references="https://exemplo.invalid/x",
            affected=[{"name": "pacote", "vulnerable_ranges": "<1.0"}])
        self.assertEqual(record.sources, ["nvd"])
        self.assertEqual(record.cwe_ids, ["CWE-79"])
        self.assertEqual(record.references, ["https://exemplo.invalid/x"])
        self.assertEqual(record.affected[0].vulnerable_ranges, ["<1.0"])
        self.assertIsInstance(record.affected[0], AffectedPackage)
        clone = VulnerabilityRecord.from_dict(record.to_dict())
        self.assertEqual(clone.to_dict(), record.to_dict())
        with self.assertRaises(VulnFeedError):
            VulnerabilityRecord.from_dict("x")

    def test_score_exposicao_e_lacunas(self):
        record = VulnerabilityRecord(id="CVE-2026-12345")
        assessment = score_risk(record, "internet", asset_criticality="alta",
                                now=BASE)
        self.assertEqual(assessment.components["exposure"], 9.0)
        self.assertIn("cvss ausente", assessment.data_gaps)
        self.assertIn("epss ausente", assessment.data_gaps)
        with self.assertRaises(VulnFeedError):
            score_risk(record, "marte", now=BASE)


class TestBordasAdicionais(unittest.TestCase):
    """Normalização inválida, match variado e conectores mock de arquivo."""

    def test_normalizacao_invalidos(self):
        store = IndicatorStore()
        result = store.ingest_json([
            {"type": "domain", "value": "203.0.113.1"},
            {"type": "domain", "value": "evil.123"},
            {"type": "domain", "value": "-evil.example.invalid"},
            {"type": "url", "value": "http://evil.example.invalid:99999/"},
            {"type": "url", "value": "ftp://evil.example.invalid/"},
            {"type": "ipv4-cidr", "value": "0.0.0.0/0"},
            {"type": "ipv6-cidr", "value": "203.0.113.0/24"},
            {"type": "email", "value": "sem-arroba"},
            {"type": "md5", "value": "abcd"},
            {"type": "desconhecido", "value": "x"},
            {"type": "ipv4", "value": None},
            {"type": "ipv4", "value": "203.0.113.1", "confidence": 90,
             "source": "f"},
        ], now=BASE)
        self.assertEqual((result.accepted, result.rejected), (1, 11))
        with self.assertRaises(CtiError):
            store.ingest_json([{"type": "ipv4", "value": "lixo"}],
                              now=BASE, strict=True)

    def test_match_ipv6_hash_email_texto_e_curinga(self):
        store = store_com(
            {"type": "ipv6", "value": "2001:db8::1", "confidence": 95,
             "source": "f"},
            {"type": "sha256", "value": SHA256, "confidence": 95,
             "source": "f"},
            {"type": "domain", "value": "*.evil.example.invalid",
             "confidence": 95, "source": "f"})
        matches = store.match_event({
            "source.ip": "2001:db8::1", "file.hash.sha256": SHA256,
            "dns.question.name": "a.b.evil.example.invalid",
            "message": f"contato 2001:db8::1 hash {SHA256}"}, at=BASE)
        self.assertEqual({m.indicator.type for m in matches},
                         {"ipv6", "sha256", "domain"})
        self.assertEqual(store.match_event(
            {"dns.question.name": "evil.example.invalid"}, at=BASE), [])
        self.assertTrue(store.revoke("ipv6", "2001:db8::1"))
        self.assertFalse(store.revoke("ipv6", "2001:db8::2"))
        self.assertEqual(store.purge_expired(at=BASE + timedelta(days=400)), 3)

    def test_csv_jsonl_e_arquivo_local(self):
        import tempfile
        store = IndicatorStore()
        csv_result = store.ingest_csv(
            "type;value;confidence;source\n"
            "ipv4;203.0.113.20;90;feed-a\n"
            "domain;evil.example.invalid;85;feed-b\n", now=BASE)
        self.assertEqual(csv_result.accepted, 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "iocs.jsonl"
            path.write_text(
                '{"type": "ipv4", "value": "203.0.113.21", '
                '"confidence": 90, "source": "feed-a"}\n{quebrado\n',
                encoding="utf-8")
            result = store.load_file(path, now=BASE)
            self.assertEqual((result.accepted, result.rejected), (1, 1))
            with self.assertRaises(CtiError):
                store.load_file("https://feed.example.invalid/iocs.json")

    def test_vuln_conectores_arquivo_e_strict(self):
        import tempfile
        from ori_vuln_feeds import MockEpssConnector, MockOsvConnector
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "epss.json"
            path.write_text(json.dumps({"data": [
                {"cve": "CVE-2026-12345", "epss": 0.5, "percentile": 0.9,
                 "date": "2026-12-25"}]}), encoding="utf-8")
            records = MockEpssConnector.from_file(path).fetch_records()
            self.assertEqual(records[0].epss_score, 0.5)
            with self.assertRaises(VulnFeedError):
                MockEpssConnector.from_file("https://exemplo.invalid/x.json")
        with self.assertRaises(VulnFeedError):
            parse_epss([{"cve": "CVE-2026-12345", "epss": 2}], strict=True)
        osv = MockOsvConnector({"id": "CVE-2026-12345", "affected": [{
            "package": {"ecosystem": "PyPI", "name": "exemplo-web"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "1.0"}, {"fixed": "2.4.1"}]}]}]}).fetch()
        pkg = osv.records[0].affected[0]
        self.assertEqual((pkg.ecosystem, pkg.fixed_versions),
                         ("pypi", ["2.4.1"]))
        self.assertIn(">=1.0", pkg.vulnerable_ranges[0])


if __name__ == "__main__":
    unittest.main()
