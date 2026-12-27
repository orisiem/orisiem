import unittest
from datetime import datetime, timedelta, timezone

from ori_siem.enrichment import (
    AssetEnricher, EnrichmentPipeline, GeoEnricher, IdentityEnricher, IpIntelEnricher,
)
from ori_siem.models import EntityRef

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


class EnrichmentTests(unittest.TestCase):
    def test_supported_type_and_miss(self):
        enricher = AssetEnricher({"H-1": {"owner": "infra"}})
        self.assertIsNone(enricher.enrich(EntityRef("user", "u.maria"), NOW))
        self.assertIsNone(enricher.enrich(EntityRef("host", "H-404"), NOW))
        self.assertEqual(enricher.stats["misses"], 1)

    def test_cache_hit_and_ttl(self):
        enricher = AssetEnricher({"H-1": {"owner": "infra"}}, ttl_minutes=60)
        ref = EntityRef("host", "H-1")
        first = enricher.enrich(ref, NOW)
        second = enricher.enrich(ref, NOW + timedelta(minutes=30))
        self.assertIs(first, second)
        self.assertEqual(enricher.stats["cache_hits"], 1)
        later = enricher.enrich(ref, NOW + timedelta(minutes=61))
        self.assertIsNot(first, later)
        self.assertEqual(enricher.stats["stale"], 1)
        self.assertFalse(later.is_stale(later.generated_at + timedelta(minutes=30)))
        self.assertTrue(later.is_stale(later.generated_at + timedelta(minutes=61)))

    def test_pipeline_merges_providers(self):
        pipeline = EnrichmentPipeline([
            IpIntelEnricher({"203.0.113.45": {"reputation": "malicioso", "country": "NL"}}),
            GeoEnricher({"203.0.113.45": {"country": "NL", "city": "Amsterda"}}),
        ])
        record = pipeline.enrich(EntityRef("ip", "203.0.113.45"), NOW)
        self.assertEqual(record.provider, "ip+geo")
        self.assertEqual(record.fields["reputation"], "malicioso")
        self.assertEqual(record.fields["city"], "Amsterda")
        self.assertEqual(record.confidence, 0.5)

    def test_identity_enricher_flags(self):
        enricher = IdentityEnricher({"svc.backup": {"privileged": True, "mfa": False}})
        record = enricher.enrich(EntityRef("user", "svc.backup"), NOW)
        self.assertTrue(record.fields["privileged"])
        self.assertFalse(record.fields["mfa"])


if __name__ == "__main__":
    unittest.main()