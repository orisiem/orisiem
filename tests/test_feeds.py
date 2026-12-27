"""Testes dos parsers de feed e do repositorio de vulnerabilidades (offline)."""
from __future__ import annotations

import unittest

from orisiem.errors import ConnectorError, ParseError
from orisiem.feeds import (
    parse_epss, parse_kev, parse_misp_attributes, parse_nvd, parse_osv,
    parse_stix_indicators,
)
from orisiem.net import check_public_https, fetch_text, is_internal_ip
from orisiem.vulns import VulnStore

KEV = (
    '{"title":"CISA","vulnerabilities":[{"cveID":"CVE-2026-0001",'
    '"vendorProject":"Acme","product":"Widget","vulnerabilityName":"RCE",'
    '"dateAdded":"2026-01-15","dueDate":"2026-02-05",'
    '"knownRansomwareCampaignUse":"Known","shortDescription":"desc"}]}'
)

EPSS = (
    "#model_version:v2025.03.14,score_date:2026-01-01T00:00:00+0000\n"
    "cve,epss,percentile\n"
    "CVE-2026-0001,0.42,0.97\n"
    "CVE-2026-0002,0.01,0.10\n"
)

NVD = (
    '{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001",'
    '"descriptions":[{"lang":"en","value":"desc nvd"}],'
    '"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,'
    '"baseSeverity":"CRITICAL"}}]},'
    '"published":"2026-01-01T00:00:00","lastModified":"2026-01-02T00:00:00"}}]}'
)

OSV = (
    '{"vulns":[{"id":"GHSA-xxxx","aliases":["CVE-2026-0001"],'
    '"summary":"pacote vulneravel",'
    '"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}],'
    '"affected":[{"ranges":[{"events":[{"introduced":"0"},'
    '{"fixed":"1.2.3"}]}]}]}]}'
)

MISP = (
    '{"Attribute":['
    '{"type":"ip-src","value":"203.0.113.9","to_ids":true,'
    '"Tag":[{"name":"tlp:amber"}]},'
    '{"type":"domain","value":"exemplo.invalid","to_ids":false},'
    '{"type":"sha256","value":"' + "a" * 64 + '"},'
    '{"type":"comment","value":"ignorar"}]}'
)

STIX = (
    '{"type":"bundle","objects":['
    '{"type":"indicator","pattern":"[ipv4-addr:value = \'203.0.113.9\']",'
    '"valid_until":"2026-12-31T00:00:00Z","confidence":80},'
    '{"type":"indicator","pattern":"[domain-name:value = \'exemplo.invalid\']"},'
    '{"type":"indicator","pattern":"[url:value = \'https://exemplo.invalid/x\']"},'
    '{"type":"indicator","pattern":"[file:hashes.\'SHA-256\' = \'aaaa\']"},'
    '{"type":"malware","name":"x"}]}'
)


class TestKev(unittest.TestCase):
    """Parser do catalogo CISA KEV."""

    def test_parse_kev(self):
        """Extrai CVE, produto, datas e marca de ransomware."""
        entries = parse_kev(KEV)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry.cve, "CVE-2026-0001")
        self.assertEqual(entry.vendor, "Acme")
        self.assertTrue(entry.ransomware)
        self.assertEqual(entry.due_date, "2026-02-05")

    def test_kev_invalido(self):
        """JSON malformado levanta ParseError."""
        with self.assertRaises(ParseError):
            parse_kev("{")


class TestEpss(unittest.TestCase):
    """Parser do CSV do FIRST EPSS."""

    def test_parse_epss(self):
        """Ignora comentarios e extrai score e percentil."""
        entries = parse_epss(EPSS)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].cve, "CVE-2026-0001")
        self.assertAlmostEqual(entries[0].score, 0.42)
        self.assertAlmostEqual(entries[0].percentile or 0, 0.97)

    def test_epss_vazio(self):
        """Texto so com comentarios devolve lista vazia."""
        self.assertEqual(parse_epss("# so comentario\n"), [])


class TestNvd(unittest.TestCase):
    """Parser do NVD 2.0."""

    def test_parse_nvd(self):
        """Extrai CVSS, severidade e descricao em ingles."""
        entries = parse_nvd(NVD)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertAlmostEqual(entry.cvss or 0, 9.8)
        self.assertEqual(entry.severity, "critical")
        self.assertEqual(entry.description, "desc nvd")

    def test_nvd_invalido(self):
        """JSON malformado levanta ParseError."""
        with self.assertRaises(ParseError):
            parse_nvd("{")

    def test_nvd_lista_vazia(self):
        """Sem vulnerabilidades devolve lista vazia, sem erro."""
        self.assertEqual(parse_nvd('{"vulnerabilities": []}'), [])

    def test_nvd_sem_cvss(self):
        """CVE sem metrica de CVSS mantem cvss None e severidade vazia."""
        entries = parse_nvd('{"vulnerabilities":[{"cve":{"id":"CVE-2026-0009"}}]}')
        self.assertEqual(len(entries), 1)
        self.assertIsNone(entries[0].cvss)
        self.assertEqual(entries[0].severity, "")


class TestOsv(unittest.TestCase):
    """Parser do OSV.dev."""

    def test_parse_osv(self):
        """Extrai id, aliases, severidade e versao corrigida."""
        entries = parse_osv(OSV)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry.osv_id, "GHSA-xxxx")
        self.assertIn("CVE-2026-0001", entry.aliases)
        self.assertEqual(entry.fixed, ("1.2.3",))
        self.assertTrue(entry.severity)

    def test_osv_objeto_unico(self):
        """Aceita tambem um unico advisory sem envelope."""
        entries = parse_osv('{"id":"OSV-1","summary":"x"}')
        self.assertEqual(entries[0].osv_id, "OSV-1")


class TestMisp(unittest.TestCase):
    """Conversao de atributos MISP em indicadores."""

    def test_parse_misp(self):
        """Mapeia tipos, TLP e confianca; tipo sem mapeamento e ignorado."""
        indicators = parse_misp_attributes(MISP)
        self.assertEqual(len(indicators), 3)
        self.assertEqual(indicators[0].kind, "ip")
        self.assertEqual(indicators[0].tlp, "AMBER")
        self.assertEqual(indicators[0].confidence, 80)
        self.assertEqual(indicators[1].kind, "domain")
        self.assertEqual(indicators[1].confidence, 50)
        self.assertEqual(indicators[2].kind, "hash")


class TestStix(unittest.TestCase):
    """Extracao de indicadores de bundle STIX 2.1."""

    def test_parse_stix(self):
        """Reconhece ip, dominio, url e hash; ignora objetos de outro tipo."""
        indicators = parse_stix_indicators(STIX)
        self.assertEqual(len(indicators), 4)
        self.assertEqual(indicators[0].kind, "ip")
        self.assertEqual(indicators[0].confidence, 80)
        self.assertIsNotNone(indicators[0].valid_until)
        self.assertEqual(indicators[1].kind, "domain")
        self.assertEqual(indicators[2].kind, "url")
        self.assertEqual(indicators[3].kind, "hash")


class TestRede(unittest.TestCase):
    """Validacao de destino e download."""

    def test_ip_interno(self):
        """Loopback e privados sao internos; publico nao e."""
        self.assertTrue(is_internal_ip("127.0.0.1"))
        self.assertTrue(is_internal_ip("10.0.0.5"))
        self.assertFalse(is_internal_ip("8.8.8.8"))

    def test_check_recusa_http(self):
        """URL sem https e recusada."""
        with self.assertRaises(ConnectorError):
            check_public_https("http://exemplo.invalid/feed")

    def test_check_recusa_destino_interno(self):
        """URL https para loopback e recusada."""
        with self.assertRaises(ConnectorError):
            check_public_https("https://127.0.0.1/feed")

    def test_check_recusa_localhost(self):
        """Host 'localhost' e recusado mesmo sem resolver DNS."""
        with self.assertRaises(ConnectorError):
            check_public_https("https://localhost/feed", resolve=False)

    def test_check_aceita_hostname_publico_sem_resolver(self):
        """Hostname publico e aceito quando a resolucao DNS nao e exigida."""
        check_public_https("https://exemplo.invalid/feed", resolve=False)

    def test_fetch_recusa_http_antes_da_rede(self):
        """fetch_text valida o esquema antes de qualquer conexao."""
        with self.assertRaises(ConnectorError):
            fetch_text("http://exemplo.invalid/feed")


class TestVulnStore(unittest.TestCase):
    """Consolidacao de fontes e priorizacao por exposicao."""

    def _store(self) -> VulnStore:
        store = VulnStore()
        store.add_kev(parse_kev(KEV))
        store.add_epss(parse_epss(EPSS))
        store.add_nvd(parse_nvd(NVD))
        return store

    def test_consolida_fontes(self):
        """get junta KEV, EPSS e NVD pelo CVE."""
        vuln = self._store().get("cve-2026-0001")
        self.assertIsNotNone(vuln)
        assert vuln is not None
        self.assertTrue(vuln.kev)
        self.assertTrue(vuln.ransomware)
        self.assertAlmostEqual(vuln.epss or 0, 0.42)
        self.assertAlmostEqual(vuln.cvss or 0, 9.8)

    def test_cve_desconhecido(self):
        """CVE fora das fontes devolve None."""
        self.assertIsNone(self._store().get("CVE-2099-9999"))

    def test_prioriza_kev_primeiro(self):
        """CVE em KEV fica acima de CVE sem KEV, mesmo com EPSS menor."""
        store = VulnStore()
        store.add_kev(parse_kev(KEV))
        store.add_epss(parse_epss(EPSS))
        ranked = store.prioritize(asset_criticality=80, exposure=70, limit=10)
        self.assertEqual(len(ranked), 2)
        self.assertEqual(ranked[0][0].cve, "CVE-2026-0001")
        self.assertGreater(ranked[0][1], ranked[1][1])

    def test_limit(self):
        """limit trunca a lista ordenada."""
        ranked = self._store().prioritize(limit=1)
        self.assertEqual(len(ranked), 1)

    def test_len(self):
        """len conta CVEs distintos entre as fontes."""
        self.assertEqual(len(self._store()), 2)


if __name__ == "__main__":
    unittest.main()
