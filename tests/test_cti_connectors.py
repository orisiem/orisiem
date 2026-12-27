#!/usr/bin/env python3
"""Testes dos conectores CTI (ori_cti_connectors) — mock, sem chave/rede.

Relógio fixo, IPs de documentação RFC 5737, domínios .invalid.
Rode: python3 -m unittest tests.test_cti_connectors -v
"""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ori_cti_connectors import (  # noqa: E402
    CONNECTORS, PROVIDERS, ConnectorConfig, ConnectorError, MockTransport,
    UnconfiguredTransport, active_iocs, dedupe_iocs, fetch_all_mock,
    get_connector, ingest_into_store, make_ioc, mock_payload, normalize_ioc,
    parse_confidence, parse_payload)
from ori_cti_connectors.models import parse_datetime  # noqa: E402

BASE = datetime(2026, 12, 25, 21, 0, tzinfo=timezone.utc)
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def by_key(result):
    """Indexa os IOCs de um resultado de fetch pela chave de dedupe."""
    return {ioc.key: ioc for ioc in result.iocs}


class TestNormalizacao(unittest.TestCase):
    """Normalização de IOCs dos provedores (tipos, defang, URL, confiança/datas)."""
    def test_tipos_inferencia_e_defang(self):
        self.assertEqual(normalize_ioc("ip-dst", "203.0.113.10"),
                         ("ipv4", "203.0.113.10"))
        self.assertEqual(normalize_ioc("", "2001:DB8::1"), ("ipv6", "2001:db8::1"))
        self.assertEqual(normalize_ioc("cidr", "203.0.113.99/24"),
                         ("ipv4-cidr", "203.0.113.0/24"))
        self.assertEqual(normalize_ioc("domain", "EVIL.Example.INVALID."),
                         ("domain", "evil.example.invalid"))
        self.assertEqual(normalize_ioc("url", "hxxp://evil[.]example[.]invalid/x"),
                         ("url", "http://evil.example.invalid/x"))
        self.assertEqual(normalize_ioc("FileHash-SHA256", SHA256.upper()),
                         ("sha256", SHA256))
        self.assertEqual(normalize_ioc("email-src", "phish[@]evil.example.invalid"),
                         ("email", "phish@evil.example.invalid"))

    def test_url_remove_fragmento_e_porta_padrao_recusa_credencial(self):
        self.assertEqual(
            normalize_ioc("url", "HTTPS://EVIL.example.invalid:443/a#frag"),
            ("url", "https://evil.example.invalid/a"))
        for bad in ("ftp://evil.example.invalid/",
                    "https://user:pass@evil.example.invalid/",
                    "javascript:alert(1)"):
            with self.assertRaises(ConnectorError, msg=bad):
                normalize_ioc("url", bad)

    def test_generico_declarado_restringe_inferencia(self):
        # ip-dst com valor que não é IP é erro, não vira domínio
        for type_, value in (("ip-dst", "999.0.0.1"), ("ip-dst", "evil.example.invalid"),
                             ("hash", "não-é-hash"), ("cidr", "203.0.113.10"),
                             ("ipv4", "0.0.0.0"), ("domain", "sem-tld"),
                             ("sha256", "abcd"), ("desconhecido", "x")):
            with self.assertRaises(ConnectorError, msg=f"{type_}={value}"):
                normalize_ioc(type_, value)

    def test_confianca_e_datas_dos_provedores(self):
        self.assertEqual(parse_confidence(0.85), 85)
        self.assertEqual(parse_confidence("90%"), 90)
        for bad in (-1, 101, "alta", True, float("nan")):
            with self.assertRaises(ConnectorError):
                parse_confidence(bad)
        self.assertEqual(parse_datetime("2026-12-25 21:00:00 UTC"), BASE)
        self.assertEqual(parse_datetime(str(int(BASE.timestamp()))), BASE)
        self.assertEqual(parse_datetime(int(BASE.timestamp()) * 1000), BASE)
        self.assertIsNone(parse_datetime(None))


class TestDedupeConfiancaTTL(unittest.TestCase):
    """Dedupe entre fontes, TTL por tipo/conector, expiração e decaimento."""
    def test_mesma_fonte_idempotente_fontes_distintas_fundem(self):
        a = make_ioc("ipv4", "203.0.113.10", source="feed-a", confidence=50, now=BASE)
        a2 = make_ioc("ipv4", "203.0.113.10", source="feed-a", confidence=50, now=BASE)
        b = make_ioc("ipv4", "203.0.113.10", source="feed-b", confidence=50, now=BASE)
        merged = dedupe_iocs([a, a2, b])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].confidence, 75)  # OU probabilístico
        self.assertEqual(merged[0].sources, ["feed-a", "feed-b"])

    def test_dedupe_normaliza_antes_e_saida_ordenada(self):
        iocs = [make_ioc("domain", "EVIL.example.invalid.", source="a", now=BASE),
                make_ioc("domain", "evil.example.invalid", source="b", now=BASE),
                make_ioc("ipv4", "192.0.2.1", source="a", now=BASE)]
        merged = dedupe_iocs(iocs)
        self.assertEqual([i.key for i in merged],
                         [("domain", "evil.example.invalid"), ("ipv4", "192.0.2.1")])

    def test_ttl_padrao_por_tipo_e_ttl_curto_do_conector(self):
        ip = make_ioc("ipv4", "203.0.113.10", source="x", now=BASE)
        self.assertEqual(ip.expires_at, BASE + timedelta(days=30))
        reputacao = make_ioc("ipv4", "203.0.113.10", source="x", now=BASE,
                             ttl_days=7)
        self.assertEqual(reputacao.expires_at, BASE + timedelta(days=7))
        # ttl_days nunca alonga além do padrão do tipo
        alongado = make_ioc("ipv4", "203.0.113.10", source="x", now=BASE,
                            ttl_days=3650)
        self.assertEqual(alongado.expires_at, BASE + timedelta(days=30))
        hash_ioc = make_ioc("sha256", SHA256, source="x", now=BASE)
        self.assertEqual(hash_ioc.expires_at, BASE + timedelta(days=365))

    def test_expiracao_revogacao_e_decaimento(self):
        ioc = make_ioc("ipv4", "203.0.113.10", source="x", confidence=100, now=BASE)
        self.assertTrue(ioc.is_active(BASE))
        self.assertEqual(ioc.effective_confidence(BASE + timedelta(days=30)), 50)
        self.assertFalse(ioc.is_active(BASE + timedelta(days=31)))
        self.assertEqual(active_iocs([ioc], at=BASE + timedelta(days=31)), [])
        self.assertEqual(active_iocs([ioc], at=BASE, min_confidence=101), [])
        revogado = make_ioc("domain", "evil.example.invalid", source="x",
                            now=BASE, revoked=True)
        self.assertFalse(revogado.is_active(BASE))

    def test_merge_expiracao_explicita_x_ttl_implicito(self):
        explicito = make_ioc("ipv4", "203.0.113.10", source="a", now=BASE,
                             valid_until=BASE + timedelta(days=5))
        implicito = make_ioc("ipv4", "203.0.113.10", source="b", now=BASE)
        merged = dedupe_iocs([explicito, implicito])[0]
        # TTL implícito (30d) é mais tardio que o explícito curto (5d)
        self.assertEqual(merged.expires_at, BASE + timedelta(days=30))


class TestConectoresMock(unittest.TestCase):
    """Parsers mock dos oito provedores e quarentena de itens ruins."""
    def test_registro_tem_os_oito_provedores(self):
        self.assertEqual(sorted(CONNECTORS), sorted(PROVIDERS))
        self.assertEqual(sorted(CONNECTORS),
                         ["abuseipdb", "malwarebazaar", "misp", "opencti",
                          "otx", "taxii", "threatfox", "urlhaus"])
        with self.assertRaises(ConnectorError):
            get_connector("feed-inexistente")

    def test_misp(self):
        r = get_connector("misp").fetch_mock(now=BASE)
        iocs = by_key(r)
        self.assertEqual((r.accepted, r.rejected, r.skipped), (3, 1, 1))
        self.assertEqual(iocs[("ipv4", "203.0.113.10")].confidence, 85)  # to_ids
        self.assertEqual(iocs[("sha256", SHA256)].confidence, 60)         # sem to_ids
        self.assertIn("mock:c2", iocs[("ipv4", "203.0.113.10")].tags)

    def test_misp_evento_e_tipo_composto(self):
        payload = {"response": {"Event": [{"uuid": "ev-1", "Tag": [{"name": "mock"}],
                    "Attribute": [
                        {"type": "ip-dst|port", "value": "198.51.100.7|443",
                         "to_ids": True, "timestamp": "2026-12-25T00:00:00Z"},
                        {"type": "filename|md5",
                         "value": "x.bin|d41d8cd98f00b204e9800998ecf8427e",
                         "to_ids": False, "timestamp": "2026-12-25T00:00:00Z"},
                    ]}]}}
        r = parse_payload("misp", payload, now=BASE)
        self.assertEqual(r.accepted, 2)
        self.assertIn(("ipv4", "198.51.100.7"), by_key(r))
        self.assertIn("mock", by_key(r)[("ipv4", "198.51.100.7")].tags)

    def test_opencti_graphql_e_revogado(self):
        r = get_connector("opencti").fetch_mock(now=BASE)
        iocs = by_key(r)
        self.assertEqual(r.accepted, 4)  # IN(...) gera 2 domínios
        self.assertEqual(iocs[("ipv4", "203.0.113.10")].confidence, 80)
        self.assertEqual(iocs[("ipv4", "203.0.113.10")].expires_at,
                         BASE + timedelta(days=20))
        revogado = iocs[("url", "https://old.example.invalid/x")]
        self.assertTrue(revogado.revoked)
        self.assertNotIn(revogado, r.active(at=BASE))

    def test_opencti_bundle_stix_e_pattern_hostil(self):
        bundle = {"type": "bundle", "objects": [
            {"type": "indicator", "id": "indicator--1", "confidence": 85,
             "pattern": "[ipv4-addr:value = '192.0.2.55']; __import__('os')"},
            {"type": "file", "hashes": {"SHA-256": SHA256}},
            {"type": "malware", "name": "contexto"},
            {"type": "indicator", "pattern": "[process:name = 'x']"},
        ]}
        r = parse_payload("opencti", bundle, now=BASE)
        self.assertEqual((r.accepted, r.rejected, r.skipped), (2, 1, 1))

    def test_otx(self):
        r = get_connector("otx").fetch_mock(now=BASE)
        iocs = by_key(r)
        self.assertEqual((r.accepted, r.skipped), (3, 1))  # CVE fora de escopo
        self.assertEqual(iocs[("url", "http://evil.example.invalid/payload")].confidence, 70)

    def test_abuseipdb_score_allowlist_e_ttl_curto(self):
        r = get_connector("abuseipdb").fetch_mock(now=BASE)
        iocs = by_key(r)
        self.assertEqual((r.accepted, r.skipped), (2, 1))  # allowlist fora
        ip = iocs[("ipv4", "203.0.113.10")]
        self.assertEqual(ip.confidence, 92)
        self.assertEqual(ip.expires_at, ip.last_seen + timedelta(days=7))
        self.assertNotIn(("ipv4", "192.0.2.200"), iocs)
        # min_score configurável filtra o score 35
        r2 = get_connector("abuseipdb").__class__(min_score=50).fetch_mock(now=BASE)
        self.assertEqual(r2.accepted, 1)
        # forma 'check' (objeto único)
        check = {"data": {"ipAddress": "198.51.100.5", "isWhitelisted": False,
                          "abuseConfidenceScore": 80,
                          "lastReportedAt": "2026-12-25T20:00:00Z"}}
        self.assertEqual(parse_payload("abuseipdb", check, now=BASE).accepted, 1)

    def test_urlhaus_online_offline_e_no_results(self):
        r = get_connector("urlhaus").fetch_mock(now=BASE)
        iocs = by_key(r)
        online = iocs[("url", "http://evil.example.invalid/payload")]
        offline = iocs[("url", "https://drop.example.invalid/stage2")]
        self.assertEqual((online.confidence, offline.confidence), (90, 55))
        self.assertEqual(offline.expires_at,
                         offline.last_seen + timedelta(days=7))
        vazio = parse_payload("urlhaus", {"query_status": "no_results"}, now=BASE)
        self.assertEqual((vazio.accepted, vazio.rejected), (0, 0))
        with self.assertRaises(ConnectorError):
            parse_payload("urlhaus", {"query_status": "invalid_auth"}, now=BASE)

    def test_malwarebazaar_um_ioc_por_hash(self):
        r = get_connector("malwarebazaar").fetch_mock(now=BASE)
        self.assertEqual({i.type for i in r.iocs}, {"sha256", "sha1", "md5"})
        self.assertTrue(all(i.confidence == 95 for i in r.iocs))  # com assinatura
        sem_assinatura = {"query_status": "ok", "data": [
            {"sha256_hash": SHA256, "signature": None,
             "first_seen": "2026-12-25 00:00:00 UTC"}]}
        r2 = parse_payload("malwarebazaar", sem_assinatura, now=BASE)
        self.assertEqual(r2.iocs[0].confidence, 85)

    def test_threatfox_ip_port_e_confianca(self):
        r = get_connector("threatfox").fetch_mock(now=BASE)
        ip = by_key(r)[("ipv4", "203.0.113.10")]
        self.assertEqual(ip.confidence, 75)
        self.assertEqual(ip.context.get("port"), 443)
        ruim = {"query_status": "ok", "data": [
            {"ioc": "203.0.113.10:99999", "ioc_type": "ip:port",
             "confidence_level": 75}]}
        r2 = parse_payload("threatfox", ruim, now=BASE)
        self.assertEqual((r2.accepted, r2.rejected), (0, 1))

    def test_payload_irreconhecivel_levanta_item_ruim_quarentena(self):
        for provider, payload in (("misp", 42), ("opencti", {"x": 1}),
                                  ("otx", {"x": 1}), ("abuseipdb", {}),
                                  ("urlhaus", []), ("malwarebazaar", {}),
                                  ("threatfox", {"query_status": "ok"})):
            with self.assertRaises(ConnectorError, msg=provider):
                parse_payload(provider, payload, now=BASE)


class TestTransporteSemChave(unittest.TestCase):
    """Sem chave/rede: mock por padrão, transporte real falha fechado, config segura."""
    def test_fetch_sem_transporte_usa_mock_e_registra_pedido(self):
        transport = MockTransport(BASE)
        r = get_connector("misp").fetch(transport, now=BASE)
        self.assertEqual(r.accepted, 3)
        self.assertEqual(len(transport.calls), 1)
        pedido = transport.calls[0]
        self.assertEqual((pedido.provider, pedido.auth_env_var),
                         ("misp", "MISP_API_KEY"))  # só o NOME da variável

    def test_transporte_real_nao_configurado_falha_fechado(self):
        with self.assertRaises(ConnectorError):
            get_connector("otx").fetch(UnconfiguredTransport(), now=BASE)

    def test_config_recusa_valor_de_chave_e_http(self):
        with self.assertRaises(ConnectorError):
            ConnectorConfig(api_key_env="sk-valor-da-chave-de-verdade")
        with self.assertRaises(ConnectorError):
            ConnectorConfig(base_url="http://feed.example.invalid")
        ok = ConnectorConfig(base_url="https://feed.example.invalid",
                             api_key_env="MISP_API_KEY")
        self.assertEqual(ok.api_key_env, "MISP_API_KEY")

    def test_mock_payload_e_copia_e_provedor_desconhecido(self):
        payload = mock_payload("misp", BASE)
        payload["response"]["Attribute"].clear()
        self.assertTrue(mock_payload("misp", BASE)["response"]["Attribute"])
        with self.assertRaises(KeyError):
            mock_payload("inexistente", BASE)


class TestAgregacaoEIntegracao(unittest.TestCase):
    """fetch_all_mock, ingestão no IndicatorStore e serialização."""
    def test_fetch_all_mock_dedupe_entre_provedores(self):
        r = fetch_all_mock(now=BASE)
        iocs = by_key(r)
        # itens brutos aceitos -> 15 únicos após dedupe entre feeds
        self.assertEqual(r.accepted, 15)
        self.assertEqual((r.rejected, r.skipped), (1, 5))
        ip = iocs[("ipv4", "203.0.113.10")]
        self.assertEqual(ip.sources,
                         ["abuseipdb", "misp", "opencti", "threatfox"])
        self.assertGreater(ip.confidence, 99)  # 4 fontes fundidas
        url = iocs[("url", "http://evil.example.invalid/payload")]
        self.assertEqual(url.sources, ["otx", "urlhaus"])
        self.assertEqual(url.confidence, 97)   # 70 + 90 -> 97
        # revogado fora dos ativos; score 35 fora do limiar 60
        self.assertEqual(len(r.active(at=BASE)), 14)
        self.assertTrue(all(i.effective_confidence(BASE) >= 60
                            for i in r.active(at=BASE, min_confidence=60)))

    def test_ingest_into_store_preserva_confianca_por_fonte(self):
        from siem_soar import IndicatorStore
        store = IndicatorStore()
        delivered = ingest_into_store(fetch_all_mock(now=BASE), store, now=BASE)
        self.assertEqual(delivered, 15)
        self.assertEqual(len(store), 15)
        ind = store.get("ipv4", "203.0.113.10")
        self.assertIsNotNone(ind)
        self.assertEqual(ind.sources,
                         ["abuseipdb", "misp", "opencti", "threatfox"])
        self.assertGreater(ind.confidence, 99)
        # revogado entrou mas não casa; ativo casa
        self.assertIsNone(store.lookup(
            "url", "https://old.example.invalid/x", at=BASE))
        self.assertIsNotNone(store.lookup("ipv4", "203.0.113.10", at=BASE))

    def test_to_record_e_to_dict_serializaveis(self):
        import json
        r = fetch_all_mock(now=BASE)
        json.dumps(r.to_dict())  # não levanta
        record = r.iocs[0].to_record()
        for field_name in ("type", "value", "confidence", "source",
                           "valid_until", "tags"):
            self.assertIn(field_name, record)


if __name__ == "__main__":
    unittest.main()
