"""Testes adversariais IAM/multi-tenant (frente IAM, meta 98%).

Matriz: toda coleção × cross-tenant (ler/listar/gravar), todo papel,
ABAC (rede/MFA/sensibilidade/conflito de marcas), break-glass, sessões
vinculadas, OIDC/SAML negativos, chaves (rotação/shredding),
offboarding (usuário/tenant), engine/casos/API-CLI/dashboard seletor.
Somente dados sintéticos.
"""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ori_api_cli.api import ApiError, OriApi
from ori_api_cli.cli import main as cli_main
from siem_soar import (AuthorizationError, CaseError, CaseManager, Engine,
                       Event, OidcClaimsAdapter, Principal, RoleAssignment,
                       SamlClaimsAdapter, SocPipeline, Tenant,
                       TenantEnvironment, TenantKeyring, TenantStore,
                       TenantUser, TenancyError, assignments_from_claims)
from siem_soar.rules import Rule
from siem_soar.tenancy import ROLE_PERMISSIONS, SessionManager

NOW = datetime(2026, 12, 25, 22, 30, tzinfo=timezone.utc)
A = TenantEnvironment("cliente-a", "prod")
A_OT = TenantEnvironment("cliente-a", "ot")
B = TenantEnvironment("cliente-b", "prod")
COLLECTIONS = ("events", "alerts", "cases", "cti", "vulns", "dashboards")
ROOT = Path(__file__).resolve().parents[1]


def make_store():
    """2 clientes (A prod+ot c/ allowlist; B prod sem MFA obrigatório)."""
    store = TenantStore(master_key=b"k" * 32)
    store.create_tenant(Tenant("cliente-a", "Cliente A", ("prod", "ot"),
                               allowed_networks=("10.0.0.0/24",)))
    store.create_tenant(Tenant("cliente-b", "Cliente B", ("prod",),
                               require_mfa=False))
    for uid in ("admin", "ta", "n1", "n2", "n3", "mgr", "cti", "aud",
                "cli", "svc", "multi"):
        store.add_user(TenantUser(uid, uid, mfa_enrolled=True))
    store.assign(RoleAssignment("admin", "platform_admin"))
    store.assign(RoleAssignment("ta", "tenant_admin", "cliente-a",
                                environments=("prod",)))
    store.assign(RoleAssignment("n1", "analyst_n1", "cliente-a"))
    store.assign(RoleAssignment("n2", "analyst_n2", "cliente-a"))
    store.assign(RoleAssignment("n3", "analyst_n3", "cliente-a"))
    store.assign(RoleAssignment("mgr", "soc_manager", "cliente-a"))
    store.assign(RoleAssignment("cti", "cti_analyst", "cliente-a",
                                environments=("prod",)))
    store.assign(RoleAssignment("aud", "auditor", "cliente-a"))
    store.assign(RoleAssignment("cli", "client_readonly", "cliente-b"))
    store.assign(RoleAssignment("svc", "ingest_service", "cliente-a",
                                environments=("prod",)))
    store.assign(RoleAssignment("multi", "analyst_n2", "cliente-a"))
    store.assign(RoleAssignment("multi", "analyst_n1", "cliente-b"))
    return store


def principal(store, uid, **kw):
    """Principal MFA + rede permitida por padrão (allowlist do tenant A)."""
    kw.setdefault("mfa_verified", True)
    kw.setdefault("network", "10.0.0.0/24")
    return store.principal(uid, **kw)


class CrossTenantMatrixTest(unittest.TestCase):
    """Toda coleção: quem é de A não lê/lista/grava em B e vice-versa."""

    def setUp(self):
        self.store = make_store()
        self.n2 = principal(self.store, "n2")
        self.cli = principal(self.store, "cli")
        for name in COLLECTIONS:
            if name == "dashboards":
                writer = principal(self.store, "mgr")
            elif name in ("cti", "vulns"):
                writer = principal(self.store, "n3")
            else:
                writer = self.n2
            self.store.put(writer, A, name, {"id": "x1", "segredo": "a"})

    def test_matrix_read_list_write_cross_tenant_denied(self):
        for name in COLLECTIONS:
            with self.subTest(collection=name):
                with self.assertRaises(AuthorizationError):
                    self.store.get(self.cli, A, name, "x1")
                with self.assertRaises(AuthorizationError):
                    self.store.list(self.cli, A, name)
                with self.assertRaises(AuthorizationError):
                    self.store.put(self.cli, A, name, {"id": "evil"})
                with self.assertRaises(AuthorizationError):
                    self.store.get(self.n2, B, name, "x1")
                with self.assertRaises(AuthorizationError):
                    self.store.list(self.n2, B, name)
                with self.assertRaises(AuthorizationError):
                    self.store.put(self.n2, B, name, {"id": "evil"})
                # mesmo id em B não enxerga o registro de A
                if name in ("alerts", "cases", "vulns", "dashboards"):
                    self.assertIsNone(self.store.get(self.cli, B, name, "x1"))

    def test_environment_isolation(self):
        cti = principal(self.store, "cti")
        self.assertEqual(len(self.store.list(cti, A, "cti")), 1)
        with self.assertRaises(AuthorizationError):
            self.store.list(cti, A_OT, "cti")
        # n2 cobre todos os ambientes de A, mas partição ot está vazia
        self.assertEqual(self.store.list(self.n2, A_OT, "alerts"), [])

    def test_multi_tenant_specialist_scoped_per_tenant(self):
        multi = principal(self.store, "multi")
        self.assertEqual(len(self.store.list(multi, A, "alerts")), 1)
        self.assertEqual(self.store.list(multi, B, "alerts"), [])
        # em B é N1: não grava; em A é N2: grava
        with self.assertRaises(AuthorizationError):
            self.store.put(multi, B, "alerts", {"id": "y"})
        self.store.put(multi, A, "alerts", {"id": "y"})
        self.assertEqual(self.store.tenants_visible_to(multi),
                         ["cliente-a", "cliente-b"])

    def test_conflicting_scope_marks_refused(self):
        for record in ({"id": "z", "tenant_id": "cliente-a",
                        "ori.tenant_id": "cliente-b"},
                       {"id": "z", "ori.tenant_id": "cliente-b"},
                       {"id": "z", "environment": "ot"},
                       {"id": "z", "ori.environment": "ot"}):
            with self.subTest(record=record):
                with self.assertRaises(AuthorizationError):
                    self.store.put(self.n2, A, "alerts", record)
                self.assertFalse(self.store.policy.authorize(
                    self.n2, "alerts:read", A, resource=record).allowed)

    def test_unknown_collection_and_permission_denied(self):
        with self.assertRaises(AuthorizationError):
            self.store.list(self.n2, A, "segredos")
        for perm in ("alerts:delete", "ALERTS:READ", "", "*", "tenant:*"):
            self.assertFalse(
                self.store.policy.authorize(self.n2, perm, A).allowed, perm)

    def test_silent_overwrite_refused_explicit_ok(self):
        with self.assertRaises(TenancyError):
            self.store.put(self.n2, A, "alerts", {"id": "x1", "segredo": "b"})
        self.store.put(self.n2, A, "alerts", {"id": "x1", "segredo": "b"},
                       overwrite=True)
        self.assertEqual(
            self.store.get(self.n2, A, "alerts", "x1")["segredo"], "b")


class RbacAbacTest(unittest.TestCase):
    """Papéis, rede, MFA, sensibilidade e escalação via assign."""

    def setUp(self):
        self.store = make_store()

    def test_platform_admin_no_data_any_collection(self):
        admin = principal(self.store, "admin")
        for name in COLLECTIONS:
            with self.assertRaises(AuthorizationError):
                self.store.list(admin, A, name)
        self.assertTrue(self.store.policy.authorize(
            admin, "tenant:create").allowed)
        self.assertFalse(self.store.policy.authorize(
            admin, "audit:read_tenant", A).allowed)

    def test_ingest_service_only_ingests(self):
        svc = principal(self.store, "svc")
        self.store.put(svc, A, "events", {"id": "e1"})
        for name in ("alerts", "cases", "cti"):
            with self.assertRaises(AuthorizationError):
                self.store.list(svc, A, name)
            with self.assertRaises(AuthorizationError):
                self.store.put(svc, A, name, {"id": "x"})

    def test_network_allowlist_empty_network_denied(self):
        for network in ("", "192.168.0.0/24"):
            p = principal(self.store, "n2", network=network)
            self.assertFalse(self.store.policy.authorize(
                p, "alerts:read", A).allowed, network)
        ok = principal(self.store, "n2", network="10.0.0.0/24")
        self.assertTrue(self.store.policy.authorize(
            ok, "alerts:read", A).allowed)

    def test_restricted_record_hidden_without_mfa(self):
        # tenant B não exige MFA: ABAC de sensibilidade é a barreira
        mgr_b = TenantStore(master_key=b"k" * 32)
        mgr_b.create_tenant(Tenant("cliente-b", "B", require_mfa=False))
        mgr_b.add_user(TenantUser("n2", "n2"))
        mgr_b.assign(RoleAssignment("n2", "analyst_n2", "cliente-b"))
        com_mfa = mgr_b.principal("n2", mfa_verified=True)
        sem_mfa = mgr_b.principal("n2", mfa_verified=False)
        mgr_b.put(com_mfa, B, "alerts",
                  {"id": "r1", "sensitivity": " Restricted ", "s": 1})
        mgr_b.put(com_mfa, B, "alerts", {"id": "ok", "s": 2})
        with self.assertRaises(AuthorizationError):
            mgr_b.get(sem_mfa, B, "alerts", "r1")
        self.assertEqual([r["id"] for r in mgr_b.list(sem_mfa, B, "alerts")],
                         ["ok"])
        self.assertEqual(mgr_b.get(com_mfa, B, "alerts", "r1")["s"], 1)

    def test_sensitive_actions_require_mfa(self):
        for uid, perm in (("n3", "soar:execute"), ("mgr", "soar:approve"),
                          ("ta", "keys:rotate"),
                          ("ta", "identity:manage_tenant")):
            p = principal(self.store, uid, mfa_verified=False)
            # tenant A exige MFA p/ tudo; usa decisão direta mesmo assim
            self.assertFalse(self.store.policy.authorize(
                p, perm, A).allowed, (uid, perm))

    def test_tenant_admin_cannot_escalate_via_assign(self):
        ta = principal(self.store, "ta")  # só prod
        attempts = [
            RoleAssignment("n1", "analyst_n3", "cliente-a",
                           environments=("ot",)),          # ambiente alheio
            RoleAssignment("n1", "analyst_n3", "cliente-a"),  # todos amb.
            RoleAssignment("n1", "tenant_admin", "cliente-a",
                           environments=("prod",)),        # papel admin
            RoleAssignment("ta", "analyst_n3", "cliente-a",
                           environments=("prod",)),        # si mesmo
            RoleAssignment("n1", "platform_admin"),        # global
            RoleAssignment("n1", "analyst_n2", "cliente-b"),  # outro tenant
        ]
        for attempt in attempts:
            with self.subTest(attempt=attempt):
                with self.assertRaises((AuthorizationError, TenancyError)):
                    self.store.assign(attempt, actor=ta)
        # concessão legítima dentro do escopo funciona
        self.store.assign(RoleAssignment("n1", "analyst_n2", "cliente-a",
                                         environments=("prod",)), actor=ta)

    def test_assign_unknown_env_and_duplicate_refused(self):
        with self.assertRaises(TenancyError):
            self.store.assign(RoleAssignment("n1", "analyst_n2", "cliente-b",
                                             environments=("ot",)))
        with self.assertRaises(TenancyError):
            self.store.assign(RoleAssignment("n2", "analyst_n2", "cliente-a"))

    def test_forged_assignments_do_not_grant(self):
        forged = Principal(
            user=self.store.users["cli"],
            assignments=(RoleAssignment("admin", "platform_admin"),
                         RoleAssignment("admin", "tenant_admin",
                                        "cliente-a")),
            mfa_verified=True, network="10.0.0.0/24")
        self.assertEqual(self.store.tenants_visible_to(forged), [])
        with self.assertRaises(AuthorizationError):
            self.store.list(forged, A, "alerts")

    def test_dashboard_counts_only_readable_collections(self):
        cli = principal(self.store, "cli")
        counts = self.store.dashboard_summary(cli, B)["counts"]
        self.assertEqual(sorted(counts),
                         ["alerts", "cases", "dashboards", "vulns"])
        n2 = principal(self.store, "n2")
        self.assertEqual(sorted(
            self.store.dashboard_summary(n2, A)["counts"]),
            sorted(COLLECTIONS))


class BreakGlassTest(unittest.TestCase):
    """Break-glass: MFA, aprovador, escopo, revogação, suspensão."""

    def setUp(self):
        self.store = make_store()
        self.admin = principal(self.store, "admin")

    def _grant(self, **kw):
        kw.setdefault("user_id", "admin")
        kw.setdefault("tenant_id", "cliente-a")
        kw.setdefault("permissions", ["alerts:read"])
        kw.setdefault("reason", "incidente grave no cliente A")
        kw.setdefault("approved_by", "mgr")
        kw.setdefault("now", NOW)
        return self.store.policy.create_break_glass(**kw)

    def test_invalid_grants_refused(self):
        for kw in ({"approved_by": " "}, {"approved_by": "admin"},
                   {"user_id": ""}, {"tenant_id": "nao-existe"},
                   {"environments": ()}, {"environments": ("homolog",)},
                   {"reason": "curto"}, {"minutes": 0}, {"minutes": 9999},
                   {"permissions": ["tenant:create"]},
                   {"permissions": []}):
            with self.subTest(kw=kw):
                with self.assertRaises(TenancyError):
                    self._grant(**kw)

    def test_break_glass_requires_mfa_and_purpose(self):
        self._grant()
        sem_mfa = principal(self.store, "admin", mfa_verified=False)
        self.assertFalse(self.store.policy.authorize(
            sem_mfa, "alerts:read", A, purpose="incidente",
            now=NOW).allowed)
        self.assertFalse(self.store.policy.authorize(
            self.admin, "alerts:read", A, purpose="", now=NOW).allowed)
        self.assertTrue(self.store.policy.authorize(
            self.admin, "alerts:read", A, purpose="incidente",
            now=NOW).allowed)
        # escopo exato: outro ambiente/tenant/permissão não
        self.assertFalse(self.store.policy.authorize(
            self.admin, "alerts:read", A_OT, purpose="incidente",
            now=NOW).allowed)
        self.assertFalse(self.store.policy.authorize(
            self.admin, "alerts:read", B, purpose="incidente",
            now=NOW).allowed)

    def test_revoke_and_disable_kill_break_glass(self):
        grant = self._grant()
        self.assertTrue(self.store.policy.revoke_break_glass(grant.grant_id))
        self.assertFalse(self.store.policy.authorize(
            self.admin, "alerts:read", A, purpose="incidente",
            now=NOW).allowed)
        self._grant()
        self.store.disable_user("admin", now=NOW)
        self.assertEqual(self.store.policy.break_glass, {})

    def test_suspend_tenant_blocks_and_revokes(self):
        self._grant()
        n2 = principal(self.store, "n2")
        self.store.set_tenant_status("cliente-a", "suspended",
                                     actor=self.admin)
        self.assertEqual(self.store.policy.break_glass, {})
        with self.assertRaises(AuthorizationError):
            self.store.list(n2, A, "alerts")
        # auditoria do cliente continua legível (auditor do tenant)
        aud = principal(self.store, "aud")
        self.assertTrue(self.store.policy.authorize(
            aud, "audit:read_tenant", A).allowed)
        self.store.set_tenant_status("cliente-a", "active", actor=self.admin)
        self.assertEqual(self.store.list(n2, A, "alerts"), [])


class SessionOffboardingTest(unittest.TestCase):
    """Sessões vinculadas, revogação e offboarding por tenant/usuário."""

    def setUp(self):
        self.store = make_store()

    def test_session_bound_principal_uses_session_facts(self):
        token, _ = self.store.sessions.issue(
            "n2", mfa_verified=False, network="10.0.0.0/24", now=NOW)
        p = self.store.principal_from_session(token, now=NOW)
        self.assertFalse(p.mfa_verified)  # MFA vem da sessão, não do objeto
        with self.assertRaises(AuthorizationError):
            self.store.list(p, A, "alerts", now=NOW)
        # adulterar o objeto não eleva: _effective relê a sessão
        p.mfa_verified = True
        with self.assertRaises(AuthorizationError):
            self.store.list(p, A, "alerts", now=NOW)

    def test_revoked_or_forged_session_denied(self):
        token, session = self.store.sessions.issue(
            "n2", mfa_verified=True, network="10.0.0.0/24", now=NOW)
        p = self.store.principal_from_session(token, now=NOW)
        self.assertEqual(self.store.list(p, A, "alerts", now=NOW), [])
        self.store.sessions.revoke(token, now=NOW)
        with self.assertRaises(AuthorizationError):
            self.store.list(p, A, "alerts", now=NOW)
        forged = principal(self.store, "n2", session_id="ses-forjada")
        with self.assertRaises(AuthorizationError):
            self.store.list(forged, A, "alerts", now=NOW)
        self.assertTrue(session.session_id.startswith("ses-"))

    def test_session_network_binding_and_ttl(self):
        with self.assertRaises(TenancyError):
            SessionManager(ttl_minutes=0)
        token, _ = self.store.sessions.issue(
            "n2", network="10.0.0.0/24", now=NOW)
        with self.assertRaises(AuthorizationError):
            self.store.sessions.validate(
                token, now=NOW, expected_network="203.0.113.0/24")
        with self.assertRaises(AuthorizationError):
            self.store.sessions.validate(
                token, now=NOW + timedelta(hours=9))
        with self.assertRaises(AuthorizationError):
            self.store.sessions.validate(12345, now=NOW)  # tipo errado

    def test_offboard_from_one_tenant_keeps_other(self):
        multi = principal(self.store, "multi")
        result = self.store.offboard_from_tenant("multi", "cliente-a")
        self.assertEqual(result["assignments"], 1)
        multi = principal(self.store, "multi")
        with self.assertRaises(AuthorizationError):
            self.store.list(multi, A, "alerts")
        self.assertEqual(self.store.list(multi, B, "alerts"), [])

    def test_revoke_assignment_actor_scope(self):
        ta = principal(self.store, "ta")
        with self.assertRaises(AuthorizationError):
            self.store.revoke_assignment("cli", tenant_id="cliente-b",
                                         actor=ta)
        # ta só cobre prod, tenant A tem prod+ot: revogação global negada
        with self.assertRaises(AuthorizationError):
            self.store.revoke_assignment("n1", tenant_id="cliente-a",
                                         actor=ta)
        admin = principal(self.store, "admin")
        self.assertEqual(self.store.revoke_assignment(
            "n1", tenant_id="cliente-a", actor=admin), 1)

    def test_disable_enable_user(self):
        token, _ = self.store.sessions.issue("n2", now=NOW)
        self.assertEqual(self.store.disable_user("n2", now=NOW), 1)
        n2 = principal(self.store, "n2")
        self.assertEqual(self.store.tenants_visible_to(n2), [])
        with self.assertRaises(AuthorizationError):
            self.store.principal_from_session(token, now=NOW)
        self.store.enable_user("n2")
        self.assertEqual(self.store.tenants_visible_to(
            principal(self.store, "n2")), ["cliente-a"])
        with self.assertRaises(AuthorizationError):  # sessão não volta
            self.store.sessions.validate(token, now=NOW)


class FederationTest(unittest.TestCase):
    """OIDC/SAML negativos e mapa grupo->papel com allowlist."""

    def test_oidc_negatives(self):
        adapter = OidcClaimsAdapter(issuer="https://idp.example.invalid",
                                    audience="ori-siem")
        base = {"iss": "https://idp.example.invalid", "aud": "ori-siem",
                "sub": "n2", "exp": (NOW + timedelta(hours=1)).timestamp()}
        for raw in ({**base, "sub": ""}, {**base, "sub": "  "},
                    {**base, "aud": ["outro"]}, {**base, "aud": []},
                    {**base, "exp": (NOW - timedelta(minutes=1)).timestamp()},
                    {**base, "nbf": (NOW + timedelta(hours=1)).timestamp()},
                    {**base, "exp": True}, {**base, "groups": 42}):
            with self.subTest(raw=raw):
                with self.assertRaises(AuthorizationError):
                    adapter.to_claims(raw, now=NOW)
        claims = adapter.to_claims(
            {**base, "groups": "soc-n2", "amr": "mfa"}, now=NOW)
        self.assertEqual(claims.groups, ("soc-n2",))  # não vira chars
        self.assertTrue(claims.mfa_verified)

    def test_saml_negatives(self):
        adapter = SamlClaimsAdapter(issuer="idp", audience="ori-siem-sp")
        base = {"issuer": "idp", "audience": "ori-siem-sp", "name_id": "n2",
                "not_on_or_after": NOW + timedelta(minutes=5)}
        for raw in ({**base, "name_id": ""},
                    {**base, "audience": ["outro"]},
                    {**base, "not_before": NOW + timedelta(hours=1)},
                    {**base, "not_on_or_after": "lixo"},
                    {**base, "groups": {"a": 1}}):
            with self.subTest(raw=raw):
                with self.assertRaises(AuthorizationError):
                    adapter.to_claims(raw, now=NOW)
        claims = adapter.to_claims({**base, "groups": "soc-n2",
                                    "audience": ["ori-siem-sp"]}, now=NOW)
        self.assertEqual(claims.groups, ("soc-n2",))

    def test_group_role_map_allowlist(self):
        adapter = OidcClaimsAdapter(issuer="i", audience="a")
        claims = adapter.to_claims(
            {"iss": "i", "aud": "a", "sub": "n2",
             "groups": ["soc-n2", "grupo-desconhecido", "soc-n2"],
             "exp": (NOW + timedelta(hours=1)).timestamp()}, now=NOW)
        got = assignments_from_claims(
            claims, "cliente-a", {"soc-n2": "analyst_n2"})
        self.assertEqual([a.role for a in got], ["analyst_n2"])
        self.assertEqual(got[0].tenant_id, "cliente-a")
        with self.assertRaises(TenancyError):
            assignments_from_claims(claims, "cliente-a",
                                    {"soc-n2": "platform_admin"})


class KeyringTest(unittest.TestCase):
    """Chaves por tenant: rotação, shredding, adulteração."""

    def test_rotation_keeps_old_seal_and_signature(self):
        ring = TenantKeyring(b"k" * 32)
        sealed = ring.seal("cliente-a", b"segredo")
        sig = ring.sign("cliente-a", b"registro")
        self.assertEqual(ring.rotate("cliente-a"), 2)
        self.assertEqual(ring.unseal("cliente-a", sealed), b"segredo")
        self.assertTrue(ring.verify("cliente-a", b"registro", sig))
        sealed2 = ring.seal("cliente-a", b"novo")
        self.assertEqual(ring.unseal("cliente-a", sealed2), b"novo")
        with self.assertRaises(AuthorizationError):
            ring.unseal("cliente-b", sealed2)

    def test_forget_tenant_crypto_shredding(self):
        ring = TenantKeyring(b"k" * 32)
        sealed = ring.seal("cliente-a", b"segredo")
        sig = ring.sign("cliente-a", b"registro")
        ring.forget_tenant("cliente-a")
        with self.assertRaises(AuthorizationError):
            ring.unseal("cliente-a", sealed)
        self.assertFalse(ring.verify("cliente-a", b"registro", sig))
        # tenant recriado ganha chave nova, selo antigo continua morto
        ring.seal("cliente-a", b"outro")
        with self.assertRaises(AuthorizationError):
            ring.unseal("cliente-a", sealed)

    def test_tamper_and_bad_inputs(self):
        ring = TenantKeyring(b"k" * 32)
        sealed = ring.seal("cliente-a", b"segredo-sintetico")
        raw = bytearray(__import__("base64").urlsafe_b64decode(sealed))
        raw[-1] ^= 1
        import base64
        with self.assertRaises(AuthorizationError):
            ring.unseal("cliente-a", base64.urlsafe_b64encode(bytes(raw)).decode())
        self.assertFalse(ring.verify("cliente-a", b"x", None))
        with self.assertRaises(TenancyError):
            TenantKeyring("chave-em-texto-com-mais-de-32-caracteres!!")
        with self.assertRaises(TenancyError):
            ring.seal("all", b"x")

    def test_rotate_tenant_key_requires_permission_mfa(self):
        store = make_store()
        ta = principal(store, "ta")
        self.assertEqual(store.rotate_tenant_key(ta, A), 2)
        n2 = principal(store, "n2")
        with self.assertRaises(AuthorizationError):
            store.rotate_tenant_key(n2, A)
        ta_sem_mfa = principal(store, "ta", mfa_verified=False)
        with self.assertRaises(AuthorizationError):
            store.rotate_tenant_key(ta_sem_mfa, A)


class TenantLifecycleTest(unittest.TestCase):
    """Export LGPD, offboarding com/sem purge, auditoria escopada."""

    def setUp(self):
        self.store = make_store()
        n2 = principal(self.store, "n2")
        self.store.put(n2, A, "alerts", {"id": "1", "segredo": "a"})
        cli_writer = principal(self.store, "multi")  # N1 em B não grava
        with self.assertRaises(AuthorizationError):
            self.store.put(cli_writer, B, "alerts", {"id": "1"})

    def test_export_only_tenant_auditor_with_mfa(self):
        aud = principal(self.store, "aud")  # cobre todos os ambientes
        exported = self.store.export_tenant_data(aud, "cliente-a")
        self.assertEqual(
            exported["data"]["prod"]["alerts"][0]["segredo"], "a")
        self.assertTrue(all(e["tenant_id"] == "cliente-a"
                            for e in exported["audit"]))
        admin = principal(self.store, "admin")
        with self.assertRaises(AuthorizationError):
            self.store.export_tenant_data(admin, "cliente-a")
        aud_sem_mfa = principal(self.store, "aud", mfa_verified=False)
        with self.assertRaises(AuthorizationError):
            self.store.export_tenant_data(aud_sem_mfa, "cliente-a")
        ta = principal(self.store, "ta")  # só prod, falta ot
        with self.assertRaises(AuthorizationError):
            self.store.export_tenant_data(ta, "cliente-a")

    def test_offboard_without_purge_keeps_export(self):
        admin = principal(self.store, "admin")
        result = self.store.offboard_tenant("cliente-a", actor=admin)
        self.assertFalse(result["purged"])
        self.assertEqual(result["counts"]["prod"]["alerts"], 1)
        n2 = principal(self.store, "n2")
        with self.assertRaises(AuthorizationError):
            self.store.list(n2, A, "alerts")
        aud = principal(self.store, "aud")
        self.assertEqual(len(self.store.export_tenant_data(
            aud, "cliente-a")["data"]["prod"]["alerts"]), 1)

    def test_offboard_purge_shreds_data_and_key(self):
        sealed = self.store.keyring.seal("cliente-a", b"segredo")
        admin = principal(self.store, "admin")
        result = self.store.offboard_tenant("cliente-a", actor=admin,
                                            purge=True)
        self.assertTrue(result["purged"])
        self.assertGreater(result["assignments_removed"], 0)
        with self.assertRaises(AuthorizationError):
            self.store.keyring.unseal("cliente-a", sealed)
        aud = principal(self.store, "aud")
        # atribuições do tenant foram retiradas: nem auditor exporta
        with self.assertRaises(AuthorizationError):
            self.store.export_tenant_data(aud, "cliente-a")
        self.assertNotIn("cliente-a", self.store.tenants_visible_to(aud))

    def test_audit_normalizes_scope_and_chain(self):
        self.store.audit.record(actor="x", action="manual",
                                tenant_id="Cliente-A")
        entries = self.store.audit.for_tenant("cliente-a")
        self.assertTrue(any(e["action"] == "manual" for e in entries))
        self.assertTrue(self.store.audit.verify_chain())
        with self.assertRaises(TenancyError):
            self.store.audit.record(actor="", action="x", tenant_id=None)


class EngineCasesApiTest(unittest.TestCase):
    """Superfícies: Engine, casos/SOC, API/CLI CTI, dashboard seletor."""

    def _rule(self):
        return Rule.from_dict({
            "id": "T-1", "title": "Falha", "level": "high", "alert": True,
            "detection": {"selection": {"event.action": "login_failed"},
                          "condition": "selection"}})

    def test_engine_rejects_bad_tenant_and_foreign_marks(self):
        for tid in ("all", "global", "../cliente-b", "a", "cliente a"):
            with self.subTest(tid=tid):
                with self.assertRaises(ValueError):
                    Engine([self._rule()], tenant_id=tid)
        engine = Engine([self._rule()], tenant_id="Cliente-A")
        self.assertEqual(engine.tenant_id, "cliente-a")  # normalizado
        for fields in ({"tenant_id": "cliente-b"},
                       {"ori.tenant_id": "cliente-b"},
                       {"environment": "ot"},
                       {"ori.environment": "ot"}):
            event = Event.from_dict({"event.action": "login_failed",
                                     **fields})
            with self.assertRaises(ValueError):
                engine.process(event)
        self.assertEqual(engine.stats["refused_cross_tenant"], 4)
        self.assertEqual(engine.stats["events"], 0)

    def test_cases_require_tenant_fail_closed(self):
        cases = CaseManager(require_tenant=True)
        case, _ = cases.open_case({"id": "a1", "severity": "high",
                                   "tenant_id": "cliente-a"})
        with self.assertRaises(CaseError):
            cases.get(case.id)
        with self.assertRaises(CaseError):
            cases.list()
        with self.assertRaises(CaseError):
            cases.metrics()
        with self.assertRaises(CaseError):
            cases.get(case.id, tenant_id="cliente-b")
        self.assertEqual(cases.get(case.id, tenant_id="cliente-a").id, case.id)
        with self.assertRaises(CaseError):
            cases.open_case({"id": "a2", "tenant_id": "cliente-a",
                             "ori.tenant_id": "cliente-b"})
        with self.assertRaises(CaseError):
            cases.open_case({"id": "a3"})

    def test_soc_pipeline_tenant_bound(self):
        engine = Engine([self._rule()], tenant_id="cliente-a")
        soc = SocPipeline(engine)
        self.assertTrue(soc.cases.require_tenant)
        out = soc.process(Event.from_dict({"event.action": "login_failed"}))
        self.assertEqual(len(out["cases"]), 1)
        case_id = out["cases"][0]["case_id"]
        self.assertEqual(
            soc.cases.get(case_id, tenant_id="cliente-a").tenant_id,
            "cliente-a")
        with self.assertRaises(CaseError):
            soc.cases.get(case_id, tenant_id="cliente-b")

    def test_ori_api_tenant_binding(self):
        api = OriApi(tenant_id="cliente-a")
        with self.assertRaises(ApiError):
            api.enriquecer_alerta({"severity": "high",
                                   "tenant_id": "cliente-b"})
        with self.assertRaises(ApiError):
            api.enriquecer_alerta({"severity": "high", "context": {
                "ori.tenant_id": "cliente-b"}})
        out = api.enriquecer_alerta({"severity": "high", "id": "a1"})
        self.assertEqual(out["tenant_id"], "cliente-a")
        self.assertEqual(out["ori"]["tenant_id"], "cliente-a")
        with self.assertRaises(ApiError):
            api.importar_texto(
                '{"type":"ipv4","value":"192.0.2.9",'
                '"tenant_id":"cliente-b"}')
        with self.assertRaises(ApiError):
            OriApi(tenant_id="all")
        self.assertEqual(api.listar_feeds()["tenant_id"], "cliente-a")

    def test_cli_tenant_flag_refuses_foreign_alert(self):
        import io
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "alerta.json"
            path.write_text(json.dumps(
                {"severity": "high", "tenant_id": "cliente-b"}))
            code = cli_main(["enriquecer-alerta", str(path),
                             "--tenant", "cliente-a"],
                            stdout=io.StringIO(), stderr=io.StringIO())
            self.assertEqual(code, 2)
            code = cli_main(["enriquecer-alerta", str(path),
                             "--tenant", "cliente-b"],
                            stdout=io.StringIO(), stderr=io.StringIO())
            self.assertEqual(code, 0)

    def test_dashboard_selector_fail_closed_static(self):
        js = (ROOT / "frontend" / "dashboard" / "app.js").read_text(
            encoding="utf-8")
        # id desconhecido não cai no padrão; break-glass por contexto;
        # metadado de tenant sem designação oculto; troca limpa seleção
        self.assertIn("Fail-closed: id desconhecido", js)
        self.assertIn("breakGlassByContext[contextKey()]", js)
        self.assertNotIn("breakGlassByTenant", js)
        self.assertIn("metadados ocultos", js)
        self.assertIn("state.selected.clear()", js)
        self.assertIn("roleCanAccessTenant(currentRole(), target.id)", js)

    def test_role_matrix_sanity(self):
        # nenhum papel de tenant tem permissão de plataforma e vice-versa
        platform = ROLE_PERMISSIONS["platform_admin"]
        self.assertFalse(any(p.split(":")[0] in
                             ("events", "alerts", "cases", "cti", "vulns",
                              "dashboards", "soar") for p in platform))
        for role, perms in ROLE_PERMISSIONS.items():
            if role != "platform_admin":
                self.assertNotIn("identity:manage", perms, role)
                self.assertNotIn("tenant:create", perms, role)
        self.assertEqual(ROLE_PERMISSIONS["ingest_service"],
                         frozenset({"events:ingest"}))
        for role in ("auditor", "client_readonly"):
            self.assertFalse(any(p.endswith(":write")
                                 for p in ROLE_PERMISSIONS[role]), role)


class ValidationBranchesTest(unittest.TestCase):
    """Construções inválidas e ramos de negação restantes (cobertura)."""

    def test_invalid_constructions(self):
        bad = [
            lambda: Tenant("cliente-x", "X", ()),
            lambda: Tenant("cliente-x", "X", ("prod", "prod")),
            lambda: Tenant("cliente-x", "X", status="apagado"),
            lambda: Tenant("cliente-x", "X", retention_days=0),
            lambda: Tenant("cliente-x", "  "),
            lambda: Tenant("cliente-x", "X", allowed_networks=("",)),
            lambda: TenantUser(" ", "Sem id"),
            lambda: TenantUser("u1", "U", status="sumido"),
            lambda: RoleAssignment("", "analyst_n2", "cliente-a"),
            lambda: RoleAssignment("u1", "superuser", "cliente-a"),
            lambda: RoleAssignment("u1", "analyst_n2", "cliente-a",
                                   expires_at="amanhã"),
        ]
        for build in bad:
            with self.assertRaises(TenancyError):
                build()
        self.assertEqual(TenantEnvironment("cliente-a", "ot").key,
                         "cliente-a/ot")

    def test_authorize_unknown_tenant_env_and_sensitive_mfa(self):
        store = make_store()
        n2 = principal(store, "n2")
        self.assertFalse(store.policy.authorize(
            n2, "alerts:read",
            TenantEnvironment("cliente-z", "prod")).allowed)
        self.assertFalse(store.policy.authorize(
            n2, "alerts:read",
            TenantEnvironment("cliente-a", "homolog")).allowed)
        # tenant B sem MFA obrigatório: ação sensível ainda exige MFA
        store.assign(RoleAssignment("n3", "analyst_n3", "cliente-b"))
        n3_sem = principal(store, "n3", mfa_verified=False)
        decision = store.policy.authorize(n3_sem, "soar:execute", B)
        self.assertFalse(decision.allowed)
        self.assertIn("MFA", decision.reasons[0])
        admin = principal(store, "admin")
        decision = store.policy.authorize(admin, "alerts:read", B)
        self.assertIn("platform_admin", decision.reasons[0])

    def test_break_glass_mfa_in_tenant_without_mfa_requirement(self):
        store = make_store()
        store.policy.create_break_glass(
            user_id="admin", tenant_id="cliente-b",
            permissions=["alerts:read"], reason="incidente grave no B",
            approved_by="mgr", now=NOW)
        sem_mfa = principal(store, "admin", mfa_verified=False)
        decision = store.policy.authorize(
            sem_mfa, "alerts:read", B, purpose="incidente", now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("break-glass exige MFA", decision.reasons[0])

    def test_session_and_federation_invalid_inputs(self):
        store = make_store()
        with self.assertRaises(TenancyError):
            store.sessions.issue("  ", now=NOW)
        self.assertFalse(store.sessions.revoke("", now=NOW))
        token, _ = store.sessions.issue("n2", now=NOW)
        self.assertTrue(store.sessions.revoke(token, now=NOW))
        self.assertFalse(store.sessions.revoke(token, now=NOW))
        oidc = OidcClaimsAdapter(issuer="i", audience="a")
        base = {"iss": "i", "aud": "a", "sub": "n2",
                "exp": (NOW + timedelta(hours=1)).timestamp()}
        for raw in ({**base, "exp": "não-é-numero"},
                    {**base, "nbf": "não-é-numero"}):
            with self.assertRaises(AuthorizationError):
                oidc.to_claims(raw, now=NOW)
        saml = SamlClaimsAdapter(issuer="idp", audience="sp")
        sbase = {"issuer": "idp", "audience": "sp", "name_id": "n2",
                 "not_on_or_after": NOW + timedelta(minutes=5)}
        for raw in ({**sbase, "issuer": "outro"},
                    {**sbase, "not_on_or_after": NOW - timedelta(minutes=1)},
                    {**sbase, "not_before": "lixo"},
                    {**sbase, "not_before": (NOW - timedelta(minutes=1))
                     .isoformat()}):
            if "not_before" in raw and raw["not_before"] != "lixo":
                continue  # válido, coberto abaixo
            with self.assertRaises(AuthorizationError):
                saml.to_claims(raw, now=NOW)
        ok = saml.to_claims({**sbase, "not_before":
                             (NOW - timedelta(minutes=1)).isoformat()},
                            now=NOW)
        self.assertEqual(ok.subject, "n2")
        from siem_soar.tenancy import FederatedClaims
        with self.assertRaises(TenancyError):
            assignments_from_claims(FederatedClaims(subject=" "),
                                    "cliente-a", {})

    def test_keyring_and_audit_invalid_inputs(self):
        ring = TenantKeyring(b"k" * 32)
        with self.assertRaises(TenancyError):
            ring.unseal("cliente-a", "!!!não-base64!!!")
        with self.assertRaises(TenancyError):
            ring.unseal("cliente-a", "aGVsbG8=")  # curto demais
        self.assertFalse(ring.verify("cliente-novo", b"x", "00" * 32))
        ring.sign("cliente-a", b"registro")
        self.assertFalse(ring.verify("cliente-a", b"registro", "00" * 32))
        store = make_store()
        store.audit.entries[0]["seq"] = 99
        self.assertFalse(store.audit.verify_chain())

    def test_store_unknown_entities_and_actor_paths(self):
        store = make_store()
        admin = principal(store, "admin")
        n2 = principal(store, "n2")
        with self.assertRaises(AuthorizationError):
            store.create_tenant(Tenant("cliente-c", "C"), actor=n2)
        store.create_tenant(Tenant("cliente-c", "C"), actor=admin)
        with self.assertRaises(TenancyError):
            store.create_tenant(Tenant("cliente-c", "C2"))
        with self.assertRaises(TenancyError):
            store.add_user(TenantUser("n2", "dup"))
        with self.assertRaises(TenancyError):
            store.assign(RoleAssignment("fantasma", "analyst_n2",
                                        "cliente-a"))
        with self.assertRaises(TenancyError):
            store.assign(RoleAssignment("n1", "analyst_n2", "cliente-z"))
        with self.assertRaises(TenancyError):
            store.principal("fantasma")
        with self.assertRaises(TenancyError):
            store.disable_user("fantasma")
        with self.assertRaises(AuthorizationError):
            store.disable_user("n1", actor=n2)
        with self.assertRaises(TenancyError):
            store.enable_user("fantasma")
        with self.assertRaises(AuthorizationError):
            store.enable_user("n1", actor=n2)
        with self.assertRaises(AuthorizationError):
            store.revoke_assignment("n1", actor=n2)  # global sem manage
        ta = principal(store, "ta")
        with self.assertRaises(TenancyError):
            store.revoke_assignment("n1", tenant_id="cliente-z", actor=ta)
        for call in (lambda: store.set_tenant_status("cliente-z", "active"),
                     lambda: store.export_tenant_data(admin, "cliente-z"),
                     lambda: store.offboard_tenant("cliente-z")):
            with self.assertRaises(TenancyError):
                call()
        with self.assertRaises(TenancyError):
            store._partition(A, "colecao-x")
        with self.assertRaises(TenancyError):
            store._partition(TenantEnvironment("cliente-a", "homolog"),
                             "alerts")
        with self.assertRaises(AuthorizationError):
            TenantStore.stamp({"tenant_id": "cliente-b"}, A)

    def test_session_of_unknown_or_disabled_user(self):
        store = make_store()
        token, session = store.sessions.issue("fantasma", now=NOW)
        with self.assertRaises(AuthorizationError):
            store.principal_from_session(token, now=NOW)
        ghost = Principal(user=TenantUser("fantasma", "F"),
                          session_id=session.session_id)
        with self.assertRaises(AuthorizationError):
            store.list(ghost, A, "alerts", now=NOW)


if __name__ == "__main__":
    unittest.main()
