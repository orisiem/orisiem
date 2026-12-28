"""Testes do resolver (achado -> correcao) e do planejador."""
import copy
import tempfile
import unittest

from ori_vulnfix.approvals import compute_plan_digest
from ori_vulnfix.models import FindingRef, GROUP_ORDER, PlanStatus
from ori_vulnfix.planner import (ACTION_APPLY, ACTION_RETEST, ACTION_SNAPSHOT,
                                 ACTION_VALIDATE, ACTION_VERIFY)
from ori_vulnfix.policy import PLAN_BLOCKED, PLAN_WAITING_WINDOW, MaintenanceWindow
from ori_vulnfix.resolver import (CONF_HIGH, CONF_LOW, CONF_MEDIUM, FixResolver,
                                  TARGET_CONFIG, TARGET_OS, TARGET_PACKAGE)
from tests.fixtures import (NOW, TENANT, TENANT_B, build_plan, finding_dict,
                            host_doc, make_policy, make_resolver, make_store)


class ResolverTests(unittest.TestCase):
    def setUp(self):
        self.resolver = make_resolver()

    def test_patch_option(self):
        res = self.resolver.resolve(FindingRef.from_scanner(finding_dict()))
        self.assertTrue(res.found)
        self.assertEqual(res.option.id, "FIX-EX-001")
        self.assertEqual(res.option.fixed_version, "2.4.51")
        self.assertEqual(res.option.package, "oriweb-server")
        self.assertEqual(res.option.kind, "patch")
        self.assertEqual(res.target["type"], TARGET_PACKAGE)
        self.assertEqual(res.target["to_version"], "2.4.51")
        self.assertEqual(res.confidence, CONF_HIGH)
        self.assertFalse(res.option.requires_reboot)
        self.assertEqual(res.evidence["origem"], "catalogo_local")
        self.assertTrue(res.evidence["example"])

    def test_kev_option_requires_reboot(self):
        finding = FindingRef.from_scanner(
            finding_dict(fid="fnd_ssh", product="orissh", version="8.9",
                         cves=["ORI-EX-0002"]))
        res = self.resolver.resolve(finding)
        self.assertTrue(res.found)
        self.assertEqual(res.option.id, "FIX-EX-002")
        self.assertTrue(res.option.requires_reboot)
        self.assertEqual(res.confidence, CONF_HIGH)
        self.assertTrue(res.risk["kev"])

    def test_os_update_option(self):
        finding = FindingRef.from_scanner(
            finding_dict(fid="fnd_os", product="orios", version="20.04",
                         cves=["ORI-EX-0003"]))
        res = self.resolver.resolve(finding)
        self.assertTrue(res.found)
        self.assertEqual(res.option.id, "FIX-EX-003")
        self.assertEqual(res.target["type"], TARGET_OS)
        self.assertEqual(res.target["to_version"], "24.04")
        self.assertEqual(res.confidence, CONF_MEDIUM)

    def test_config_option_tls(self):
        finding = FindingRef.from_scanner(
            finding_dict(fid="fnd_tls", product="oriweb", version="",
                         check_id="ORI-TLS-PROTOCOLO-LEGADO", cves=["ORI-EX-0004"]))
        res = self.resolver.resolve(finding)
        self.assertTrue(res.found)
        self.assertEqual(res.option.id, "FIX-EX-004")
        self.assertEqual(res.target["type"], TARGET_CONFIG)
        self.assertEqual(res.target["config_key"], "tls.min_version")
        self.assertEqual(res.target["config_value"], "TLSv1.2")

    def test_config_option_service(self):
        finding = FindingRef.from_scanner(
            finding_dict(fid="fnd_fw", product="oriadmin", version="",
                         check_id="ORI-CFG-PORTA-EXPOSTA", cves=[]))
        res = self.resolver.resolve(finding)
        self.assertTrue(res.found)
        self.assertEqual(res.option.id, "FIX-EX-005")
        self.assertEqual(res.target["config_key"], "firewall.allowlist")
        self.assertEqual(res.confidence, CONF_LOW)

    def test_no_patch_returns_mitigation_route(self):
        finding = FindingRef.from_scanner(
            finding_dict(fid="fnd_leg", product="orilegacy", version="1.0",
                         cves=["ORI-EX-0006"]))
        res = self.resolver.resolve(finding)
        self.assertFalse(res.found)
        self.assertEqual(res.reason, "sem_patch_publicado")
        acoes = [r["acao"] for r in res.mitigation["rotas"]]
        self.assertIn("restringir_rede", acoes)
        self.assertIn("aceitar_risco", acoes)

    def test_unknown_product_generic_mitigation(self):
        finding = FindingRef.from_scanner(
            finding_dict(fid="fnd_x", product="desconhecido", version="1.0", cves=[]))
        res = self.resolver.resolve(finding)
        self.assertFalse(res.found)
        self.assertEqual(res.reason, "sem_correcao_no_catalogo")
        self.assertTrue(res.mitigation["aceite_risco"])
        self.assertTrue(res.mitigation["rotas"])

    def test_rejects_target_not_above_installed(self):
        catalog = {"fixes": [{
            "id": "FIX-X", "product": "oriweb", "kind": "patch", "target": "package",
            "package": "oriweb-server", "intervals": [["2.0", "9.9"]],
            "fixed_version": "2.4.49", "cves": ["ORI-EX-0001"], "enabled": True}]}
        resolver = FixResolver(catalog)
        res = resolver.resolve(FindingRef.from_scanner(finding_dict(version="2.4.49")))
        self.assertFalse(res.found)
        self.assertEqual(res.rejected[0]["motivo"], "alvo_nao_superior_a_instalada")

    def test_rejects_entry_without_fixed_version(self):
        catalog = {"fixes": [{
            "id": "FIX-NO-VER", "product": "oriweb", "kind": "patch",
            "target": "package", "package": "oriweb-server",
            "intervals": [["2.0", "9.0"]], "fixed_version": "",
            "cves": ["ORI-EX-0001"], "enabled": True}]}
        resolver = FixResolver(catalog)
        res = resolver.resolve(FindingRef.from_scanner(finding_dict()))
        self.assertFalse(res.found)
        self.assertEqual(res.rejected[0]["motivo"], "sem_versao_alvo")

    def test_risk_order_kev_then_epss_then_cvss(self):
        intel = {"cves": {
            "CVE-A": {"cvss": 5.0, "epss": 0.05, "kev": True},
            "CVE-B": {"cvss": 9.8, "epss": 0.95, "kev": False},
            "CVE-C": {"cvss": 4.0, "epss": 0.50, "kev": False},
            "CVE-D": {"cvss": 9.8, "epss": 0.10, "kev": False},
            "CVE-E": {"cvss": 9.8, "epss": 0.20, "kev": False},
            "CVE-F": {"cvss": 5.0, "epss": 0.20, "kev": False}}}
        resolver = make_resolver(intel=intel)

        def order(cve):
            finding = FindingRef.from_scanner(finding_dict(cves=[cve]))
            return resolver.risk_for(finding)["order"]

        self.assertGreater(order("CVE-A"), order("CVE-B"))   # KEV vence
        self.assertGreater(order("CVE-C"), order("CVE-D"))   # EPSS vence CVSS
        self.assertGreater(order("CVE-E"), order("CVE-F"))   # CVSS desempata


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.store = make_store(tempfile.mkdtemp())
        self.resolver = make_resolver()

    def tearDown(self):
        self.store.close()

    def test_five_steps_per_host(self):
        plan = build_plan(self.store, [finding_dict()], [host_doc("10.0.0.5")],
                          resolver=self.resolver)
        self.assertEqual(plan["status"], PlanStatus.PENDING.value)
        steps = plan["steps"]
        self.assertEqual(len(steps), 5)
        self.assertEqual([s["action"] for s in steps],
                         [ACTION_VALIDATE, ACTION_SNAPSHOT, ACTION_APPLY,
                          ACTION_VERIFY, ACTION_RETEST])
        self.assertEqual([s["order"] for s in steps], [1, 2, 3, 4, 5])
        apply_step = steps[2]
        self.assertEqual(apply_step["package"], "oriweb-server")
        self.assertEqual(apply_step["from_version"], "2.4.49")
        self.assertEqual(apply_step["to_version"], "2.4.51")
        self.assertTrue(apply_step["snapshot_required"])
        self.assertEqual(steps[1]["rollback"]["acao"], "restaurar_snapshot")
        self.assertEqual(apply_step["rollback"]["acao"], "reverter_pacote")
        self.assertEqual(apply_step["impact"]["servico_afetado"], "http")
        self.assertFalse(apply_step["impact"]["reinicio"])
        self.assertEqual(apply_step["impact"]["tempo_estimado_min"], 4)
        self.assertTrue(plan["digest"])
        self.assertEqual(plan["risk"]["resumo"]["hosts"], 1)

    def test_reboot_impact_when_allowed(self):
        finding = finding_dict(fid="fnd_ssh", product="orissh", version="8.9",
                               cves=["ORI-EX-0002"])
        plan = build_plan(self.store, [finding], [host_doc("10.0.0.5")],
                          policy=make_policy(permitir_reboot=True),
                          resolver=self.resolver)
        self.assertEqual(plan["status"], PlanStatus.PENDING.value)
        apply_step = [s for s in plan["steps"] if s["action"] == ACTION_APPLY][0]
        self.assertTrue(apply_step["impact"]["reinicio"])
        self.assertTrue(apply_step["requires_reboot"])
        self.assertEqual(apply_step["rollback"]["versao"], "8.9")

    def test_digest_tracks_plan_content(self):
        plan = build_plan(self.store, [finding_dict()], [host_doc("10.0.0.5")],
                          resolver=self.resolver)
        self.assertEqual(compute_plan_digest(plan), plan["digest"])
        mutated = copy.deepcopy(plan)
        mutated["steps"][2]["to_version"] = "9.9.9"
        self.assertNotEqual(compute_plan_digest(mutated), plan["digest"])

    def test_groups_canary_pilot_production(self):
        hosts = [f"10.0.0.{i}" for i in range(1, 11)]
        inventory = [host_doc(h) for h in hosts]
        findings = [finding_dict(fid=f"fnd_{i}", host=h)
                    for i, h in enumerate(hosts, start=1)]
        plan = build_plan(self.store, findings, inventory, resolver=self.resolver)
        grupos = plan["risk"]["grupos"]
        canario = [h for h, g in grupos.items() if g == "canario"]
        piloto = [h for h, g in grupos.items() if g == "piloto"]
        producao = [h for h, g in grupos.items() if g == "producao"]
        self.assertEqual(len(canario), 1)
        self.assertEqual(len(piloto), 2)
        self.assertEqual(len(producao), 7)
        self.assertEqual(plan["steps"][0]["host"], canario[0])
        self.assertEqual(plan["steps"][0]["group"], "canario")
        ranks = [GROUP_ORDER[s["group"]] for s in plan["steps"]]
        self.assertEqual(ranks, sorted(ranks))

    def test_explicit_groups_respected(self):
        inventory = [host_doc("h1", group="producao"),
                     host_doc("h2", group="canario"),
                     host_doc("h3", group="piloto")]
        findings = [finding_dict(fid="f1", host="h1"),
                    finding_dict(fid="f2", host="h2"),
                    finding_dict(fid="f3", host="h3")]
        plan = build_plan(self.store, findings, inventory, resolver=self.resolver)
        self.assertEqual(plan["risk"]["grupos"],
                         {"h1": "producao", "h2": "canario", "h3": "piloto"})
        self.assertEqual(plan["steps"][0]["host"], "h2")
        self.assertEqual(plan["canary_host"], "h2")

    def test_outside_window_waits(self):
        window = MaintenanceWindow(weekdays=(0, 1, 2, 3, 4, 5, 6),
                                   start="22:00", end="23:00", tz="UTC")
        plan = build_plan(self.store, [finding_dict()], [host_doc("10.0.0.5")],
                          policy=make_policy(window=window),
                          resolver=self.resolver)
        self.assertEqual(plan["status"], PLAN_WAITING_WINDOW)
        self.assertFalse(plan["risk"]["na_janela"])
        self.assertEqual(plan["risk"]["proxima_janela"],
                         "2026-12-27T22:00:00+00:00")

    def test_inside_window_is_pending(self):
        import datetime as dt
        from ori_vulnfix.models import UTC
        window = MaintenanceWindow(weekdays=(0, 1, 2, 3, 4, 5, 6),
                                   start="22:00", end="23:00", tz="UTC")
        inside = dt.datetime(2026, 12, 27, 22, 30, tzinfo=UTC)
        plan = build_plan(self.store, [finding_dict()], [host_doc("10.0.0.5")],
                          policy=make_policy(window=window),
                          resolver=self.resolver, now=inside)
        self.assertEqual(plan["status"], PlanStatus.PENDING.value)
        self.assertTrue(plan["risk"]["na_janela"])

    def test_blocked_host_outside_inventory(self):
        plan = build_plan(self.store, [finding_dict(host="10.9.9.9")],
                          [host_doc("10.0.0.5")], resolver=self.resolver)
        self.assertEqual(plan["status"], PLAN_BLOCKED)
        tipos = {b["tipo"] for b in plan["risk"]["bloqueios"]}
        self.assertIn("host_fora_do_inventario", tipos)

    def test_blocked_without_snapshot(self):
        inventory = [host_doc("10.0.0.5", snapshot_supported=False)]
        plan = build_plan(self.store, [finding_dict()], inventory,
                          resolver=self.resolver)
        self.assertEqual(plan["status"], PLAN_BLOCKED)
        self.assertIn("sem_snapshot",
                      {b["tipo"] for b in plan["risk"]["bloqueios"]})

    def test_blocked_reboot_not_allowed(self):
        finding = finding_dict(fid="fnd_ssh", product="orissh", version="8.9",
                               cves=["ORI-EX-0002"])
        plan = build_plan(self.store, [finding], [host_doc("10.0.0.5")],
                          policy=make_policy(permitir_reboot=False),
                          resolver=self.resolver)
        self.assertEqual(plan["status"], PLAN_BLOCKED)
        self.assertIn("reinicio_nao_permitido",
                      {b["tipo"] for b in plan["risk"]["bloqueios"]})

    def test_blocked_disabled_host_and_tenant_mismatch(self):
        plan = build_plan(self.store, [finding_dict()],
                          [host_doc("10.0.0.5", enabled=False)],
                          resolver=self.resolver)
        self.assertIn("host_desabilitado",
                      {b["tipo"] for b in plan["risk"]["bloqueios"]})

        plan2 = build_plan(self.store, [finding_dict()],
                           [host_doc("10.0.0.5", tenant=TENANT_B)],
                           resolver=self.resolver)
        self.assertIn("tenant_divergente",
                      {b["tipo"] for b in plan2["risk"]["bloqueios"]})

    def test_blocked_multiple_tenants(self):
        inventory = [host_doc("10.0.0.5"), host_doc("10.0.0.6", tenant=TENANT_B)]
        findings = [finding_dict(fid="f1", host="10.0.0.5"),
                    finding_dict(fid="f2", host="10.0.0.6", tenant=TENANT_B)]
        plan = build_plan(self.store, findings, inventory, resolver=self.resolver)
        self.assertIn("tenant_multiplo",
                      {b["tipo"] for b in plan["risk"]["bloqueios"]})

    def test_no_correction_becomes_mitigation_warning(self):
        finding = finding_dict(fid="fnd_leg", product="orilegacy", version="1.0",
                               cves=["ORI-EX-0006"])
        plan = build_plan(self.store, [finding], [host_doc("10.0.0.5")],
                          resolver=self.resolver)
        self.assertEqual(plan["steps"], [])
        self.assertEqual(plan["status"], PlanStatus.DRAFT.value)
        self.assertEqual(plan["risk"]["avisos"][0]["tipo"], "sem_correcao")
        self.assertEqual(plan["risk"]["mitigacoes"][0]["motivo"],
                         "sem_patch_publicado")


if __name__ == "__main__":
    unittest.main()