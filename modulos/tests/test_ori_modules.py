"""Testes automatizados do pacote ORI MÓDULOS (ORI SIEM Modular).

Executar na raiz do repositório:
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from ori_modules import (
    ConflictError,
    DependencyCycleError,
    InstallError,
    ManifestError,
    MissingDependencyError,
    PackageError,
    RegistryError,
    UnknownModuleError,
    build_package,
    build_registry,
    get_module,
    install_from_package,
    install_full,
    list_modules,
    load_state,
    verify_package,
)
from ori_modules.cli import main as cli_main
from ori_modules.graph import find_cycle
from ori_modules.installer import _safe_extract
from ori_modules.manifest import ModuleManifest
from ori_modules.packaging import canonical_json, sha256_hex, slugify
from ori_modules.profiles import PROFILES, get_profile, list_profiles
from ori_modules.registry import REGISTRY, registry_has_cycle
from ori_modules.resolver import resolve, validate_selection


# ---------------------------------------------------------------- helpers
def make_manifest(module_id, **extra):
    base = dict(
        id=module_id,
        name=module_id.upper(),
        description=f"módulo sintético {module_id}",
        version="1.0.0",
        category="operacao",
        size_mb=10.0,
        tier="opcional",
    )
    base.update(extra)
    return ModuleManifest(**base)


def make_registry(specs):
    manifestos = []
    for module_id, spec in specs.items():
        manifestos.append(
            make_manifest(
                module_id,
                requires=tuple(spec.get("requires", ())),
                optional_requires=tuple(spec.get("optional", ())),
                conflicts=tuple(spec.get("conflicts", ())),
                tier=spec.get("tier", "opcional"),
                size_mb=spec.get("size_mb", 10.0),
            )
        )
    return build_registry(manifestos)


FIXED_TS = datetime(2026, 12, 27, 9, 0, 0, tzinfo=timezone.utc).isoformat()


# ---------------------------------------------------------------- manifesto
class TestManifest(unittest.TestCase):
    def test_manifesto_valido(self):
        m = make_manifest("exemplo")
        self.assertEqual(m.id, "exemplo")
        self.assertTrue(m.is_core is False)

    def test_id_invalido(self):
        with self.assertRaises(ManifestError):
            make_manifest("Módulo Ruim")

    def test_versao_invalida(self):
        with self.assertRaises(ManifestError):
            make_manifest("exemplo", version="1.0")

    def test_categoria_invalida(self):
        with self.assertRaises(ManifestError):
            make_manifest("exemplo", category="inexistente")

    def test_tier_invalido(self):
        with self.assertRaises(ManifestError):
            make_manifest("exemplo", tier="premium")

    def test_auto_referencia_proibida(self):
        with self.assertRaises(ManifestError):
            make_manifest("exemplo", requires=("exemplo",))

    def test_duplicatas_proibidas(self):
        with self.assertRaises(ManifestError):
            make_manifest("exemplo", requires=("outro", "outro"))

    def test_requires_e_optional_disjuntos(self):
        with self.assertRaises(ManifestError):
            make_manifest("exemplo", requires=("outro",), optional_requires=("outro",))

    def test_tamanho_negativo(self):
        with self.assertRaises(ManifestError):
            make_manifest("exemplo", size_mb=-1.0)

    def test_roundtrip_dict(self):
        original = make_manifest("exemplo", requires=("nucleo",), tags=("x",))
        reconstruido = ModuleManifest.from_dict(original.to_dict())
        self.assertEqual(original, reconstruido)

    def test_from_dict_sem_obrigatorios(self):
        with self.assertRaises(ManifestError):
            ModuleManifest.from_dict({"id": "x"})


# ---------------------------------------------------------------- registro
class TestRegistry(unittest.TestCase):
    def test_catalogo_com_22_modulos(self):
        self.assertEqual(len(REGISTRY), 27)  # 27 modulos (rodada 4, 2026-12-27)

    def test_modulos_reais_presentes(self):
        esperados = {
            "nucleo", "iam-multitenant", "cti", "regras-deteccao", "console-dashboards",
            "relatorios", "rca", "discover-oriql", "risco-entidade", "observabilidade",
            "camadas-dados", "agente-ori", "feeds-cti", "vuln-scanner", "vuln-fix",
            "drp-takedown", "dfir", "exportacao", "nuvem-escala", "descoberta-deploy",
            "auto-update", "automacao-n8n",
            # rodada 4 (2026-12-27): 5 modulos novos validados
            "cti-pro", "grc", "integracao", "ruleops", "atualizacoes",
        }
        self.assertEqual(set(REGISTRY), esperados)

    def test_dependencias_reais_exigidas(self):
        self.assertEqual(set(REGISTRY["vuln-fix"].requires), {"vuln-scanner", "agente-ori"})
        self.assertEqual(set(REGISTRY["drp-takedown"].requires), {"cti", "discover-oriql"})
        self.assertIn("nucleo", REGISTRY["dfir"].requires)
        self.assertEqual(set(REGISTRY["feeds-cti"].requires), {"cti"})
        self.assertEqual(REGISTRY["vuln-scanner"].requires, ("nucleo", "agente-ori"))

    def test_nucleo_e_modulo_obrigatorio(self):
        # Ajuste da Cyber em 2026-12-27: a redação original exigia 'nucleo'
        # nas dependências DIRETAS de todo módulo, o que contradiz
        # test_dependencias_reais_exigidas (igualdade exata dos conjuntos de
        # feeds-cti, vuln-fix e drp-takedown, sem 'nucleo' direto). A garantia
        # real do instalador é o FECHAMENTO: resolvendo qualquer módulo, o
        # núcleo sempre entra no conjunto final instalado.
        from ori_modules.resolver import resolve
        self.assertEqual(REGISTRY["nucleo"].tier, "core")
        for m in REGISTRY.values():
            if m.id != "nucleo":
                fechamento = resolve([m.id]).order
                self.assertIn("nucleo", fechamento,
                              f"{m.id} deveria trazer o nucleo no fechamento")

    def test_registro_sem_ciclo_global(self):
        self.assertFalse(registry_has_cycle())

    def test_registro_sem_conflitos_nao_simetricos(self):
        for m in REGISTRY.values():
            for c in m.conflicts:
                self.assertIn(m.id, REGISTRY[c].conflicts)

    def test_registro_duplicado_rejeitado(self):
        with self.assertRaises(RegistryError):
            build_registry([make_manifest("a"), make_manifest("a")])

    def test_registro_dependencia_inexistente(self):
        with self.assertRaises(RegistryError):
            build_registry([make_manifest("a", requires=("fantasma",), tier="core")])

    def test_registro_conflito_assimetrico(self):
        with self.assertRaises(RegistryError):
            build_registry(
                [
                    make_manifest("a", conflicts=("b",), tier="core"),
                    make_manifest("b"),
                ]
            )

    def test_registro_sem_nucleo(self):
        with self.assertRaises(RegistryError):
            build_registry([make_manifest("a")])

    def test_list_modules_filtros(self):
        self.assertEqual(len(list_modules()), 27)  # 27 modulos (rodada 4, 2026-12-27)
        self.assertTrue(all(m.category == "dados" for m in list_modules(category="dados")))
        self.assertTrue(all(m.tier == "core" for m in list_modules(tier="core")))

    def test_get_module_desconhecido_sugere(self):
        with self.assertRaises(UnknownModuleError) as ctx:
            get_module("vuln-scaner")
        self.assertIn("vuln-scanner", ctx.exception.suggestions.get("vuln-scaner", []))


# ---------------------------------------------------------------- resolvedor
class TestResolver(unittest.TestCase):
    def test_fechamento_automatico(self):
        r = resolve(["dfir"])
        self.assertEqual(set(r.order), {"dfir", "nucleo", "camadas-dados"})
        self.assertIn("nucleo", r.auto_included)
        self.assertIn("camadas-dados", r.auto_included)

    def test_ordem_dependencia_antes_do_dependente(self):
        r = resolve(["dfir"])
        self.assertLess(r.order.index("nucleo"), r.order.index("camadas-dados"))
        self.assertLess(r.order.index("camadas-dados"), r.order.index("dfir"))

    def test_fechamento_profundo_vuln_fix(self):
        r = resolve(["vuln-fix"])
        self.assertEqual(
            set(r.order), {"vuln-fix", "vuln-scanner", "agente-ori", "nucleo"}
        )

    def test_fechamento_dependente_de_dependente(self):
        r = resolve(["drp-takedown"])
        self.assertEqual(
            set(r.order),
            {"drp-takedown", "cti", "discover-oriql", "nucleo", "camadas-dados"},
        )

    def test_strict_bloqueia_dependencia_ausente(self):
        with self.assertRaises(MissingDependencyError) as ctx:
            resolve(["vuln-fix"], auto_include=False)
        faltando = ctx.exception.missing
        self.assertIn("vuln-scanner", faltando)
        self.assertIn("agente-ori", faltando)
        self.assertIn("vuln-fix", faltando["vuln-scanner"])

    def test_strict_aceita_selecao_completa(self):
        r = resolve(["vuln-fix", "vuln-scanner", "agente-ori", "nucleo"], auto_include=False)
        self.assertEqual(r.totals["modules"], 4)

    def test_modulo_desconhecido(self):
        with self.assertRaises(UnknownModuleError) as ctx:
            resolve(["modulo-que-nao-existe"])
        self.assertIn("modulo-que-nao-existe", str(ctx.exception))

    def test_selecao_vazia(self):
        with self.assertRaises(Exception):
            resolve([])

    def test_selecao_duplicada_normalizada(self):
        r = resolve(["dfir", "dfir", " DFIR "])
        self.assertEqual(r.totals["modules"], 3)
        self.assertEqual(r.selection, ("dfir",))

    def test_conflito_bloqueia(self):
        reg = make_registry({
            "base": {"tier": "core"},
            "alfa": {"requires": ("base",), "conflicts": ("beta",)},
            "beta": {"requires": ("base",), "conflicts": ("alfa",)},
        })
        with self.assertRaises(ConflictError) as ctx:
            resolve(["alfa", "beta"], registry=reg)
        self.assertIn(("alfa", "beta"), ctx.exception.pairs)

    def test_conflito_por_dependencia_automatica(self):
        reg = make_registry({
            "base": {"tier": "core"},
            "alfa": {"requires": ("base",), "conflicts": ("beta",)},
            "beta": {"requires": ("base",), "conflicts": ("alfa",)},
            "gama": {"requires": ("beta",)},
        })
        with self.assertRaises(ConflictError):
            resolve(["alfa", "gama"], registry=reg)

    def test_conflito_individual_permitido(self):
        reg = make_registry({
            "base": {"tier": "core"},
            "alfa": {"requires": ("base",), "conflicts": ("beta",)},
            "beta": {"requires": ("base",), "conflicts": ("alfa",)},
        })
        r = resolve(["alfa"], registry=reg)
        self.assertEqual(set(r.order), {"base", "alfa"})

    def test_ciclo_detectado_com_caminho(self):
        reg = make_registry({
            "raiz": {"tier": "core"},
            "a": {"requires": ("b", "raiz")},
            "b": {"requires": ("c",)},
            "c": {"requires": ("a",)},
        })
        with self.assertRaises(DependencyCycleError) as ctx:
            resolve(["a"], registry=reg)
        ciclo = ctx.exception.cycle
        self.assertEqual(ciclo[0], ciclo[-1])
        self.assertEqual(set(ciclo[:-1]), {"a", "b", "c"})

    def test_ciclo_autoreferencia_indireta(self):
        reg = make_registry({
            "raiz": {"tier": "core"},
            "x": {"requires": ("raiz", "y")},
            "y": {"requires": ("x",)},
        })
        with self.assertRaises(DependencyCycleError):
            resolve(["x"], registry=reg)

    def test_ordem_topologica_valida_em_todo_o_catalogo(self):
        r = resolve(list(REGISTRY))
        posicao = {m: i for i, m in enumerate(r.order)}
        self.assertEqual(len(r.order), len(REGISTRY))
        for m in r.modules:
            for dep in m.requires:
                self.assertLess(posicao[dep], posicao[m.id], f"{dep} deveria vir antes de {m.id}")

    def test_ordem_deterministica_independente_da_entrada(self):
        a = resolve(["agente-ori", "dfir", "cti"]).order
        b = resolve(["cti", "dfir", "agente-ori"]).order
        self.assertEqual(a, b)

    def test_ordem_estavel_entre_chamadas(self):
        self.assertEqual(resolve(["soc-completo"] if "soc-completo" in REGISTRY else ["cti"]).order,
                         resolve(["cti"]).order)

    def test_nucleo_primeiro_na_ordem(self):
        r = resolve(list(REGISTRY))
        self.assertEqual(r.order[0], "nucleo")

    def test_aviso_de_nucleo_ausente(self):
        r = resolve(["nucleo"])
        self.assertTrue(any("iam-multitenant" in w for w in r.warnings))
        self.assertTrue(any("camadas-dados" in w for w in r.warnings))

    def test_recomendacao_de_opcionais(self):
        r = resolve(["agente-ori"])
        recomenda = {m for m, _ in r.recommended}
        self.assertIn("observabilidade", recomenda)

    def test_validate_selection_ok(self):
        res = validate_selection(["dfir"])
        self.assertTrue(res["ok"])
        self.assertIsNone(res["type"])

    def test_validate_selection_invalida_nao_levanta(self):
        res = validate_selection(["modulo-x"])
        self.assertFalse(res["ok"])
        self.assertEqual(res["type"], "UnknownModuleError")

    def test_totais_coerentes(self):
        r = resolve(["vuln-fix"])
        self.assertEqual(r.totals["modules"], len(r.order))
        self.assertAlmostEqual(
            r.totals["size_mb"], sum(m.size_mb for m in r.modules), places=2
        )


# ---------------------------------------------------------------- perfis
class TestProfiles(unittest.TestCase):
    def test_cinco_perfis(self):
        self.assertEqual(
            set(PROFILES), {"essencial", "soc-completo", "completo", "forense", "vulnerabilidades"}
        )

    def test_todos_os_perfis_resolvem(self):
        for perfil in list_profiles():
            r = resolve(perfil.modules)
            self.assertGreaterEqual(r.totals["modules"], len(perfil.modules))

    def test_completo_instala_todos(self):
        r = resolve(get_profile("completo").modules)
        self.assertEqual(set(r.order), set(REGISTRY))

    def test_essencial_e_subconjunto_soc(self):
        essencial = set(resolve(get_profile("essencial").modules).order)
        soc = set(resolve(get_profile("soc-completo").modules).order)
        self.assertTrue(essencial.issubset(soc))

    def test_soc_e_subconjunto_completo(self):
        soc = set(resolve(get_profile("soc-completo").modules).order)
        completo = set(resolve(get_profile("completo").modules).order)
        self.assertTrue(soc.issubset(completo))

    def test_forense_inclui_dfir(self):
        r = resolve(get_profile("forense").modules)
        self.assertIn("dfir", r.order)

    def test_vulnerabilidades_inclui_vuln_fix(self):
        r = resolve(get_profile("vulnerabilidades").modules)
        self.assertIn("vuln-fix", r.order)
        self.assertIn("vuln-scanner", r.order)

    def test_perfil_desconhecido(self):
        with self.assertRaises(Exception):
            get_profile("inexistente")

    def test_perfis_em_ordem_de_listagem(self):
        ids = [p.id for p in list_profiles()]
        self.assertEqual(ids[0], "essencial")


# ---------------------------------------------------------------- pacote cliente
class TestPackage(unittest.TestCase):
    def _pkg(self, **extra):
        base = dict(
            client_name="Nuclear Serviços Especiais",
            profile="vulnerabilidades",
            generated_at=FIXED_TS,
        )
        base.update(extra)
        return build_package(**base)

    def test_descritor_bem_formado(self):
        pkg = self._pkg()
        self.assertEqual(pkg["schema"], "ori.siem.package/1")
        self.assertEqual(pkg["client"]["slug"], "nuclear-servicos-especiais")
        self.assertEqual(pkg["profile"], "vulnerabilidades")
        self.assertEqual(pkg["install_order"], [m["id"] for m in pkg["modules"]])
        self.assertEqual(pkg["totals"]["modules"], len(pkg["modules"]))
        self.assertEqual(len(pkg["hash"]["value"]), 64)

    def test_hash_deterministico(self):
        self.assertEqual(self._pkg()["hash"]["value"], self._pkg()["hash"]["value"])

    def test_hash_muda_com_conteudo(self):
        a = self._pkg()["hash"]["value"]
        b = self._pkg(client_name="Dianox").hash if False else build_package(
            client_name="Dianox", profile="vulnerabilidades", generated_at=FIXED_TS
        )["hash"]["value"]
        self.assertNotEqual(a, b)

    def test_ordem_topologica_no_descritor(self):
        pkg = self._pkg()
        pos = {m["id"]: i for i, m in enumerate(pkg["modules"])}
        for m in pkg["modules"]:
            for dep in m["requires"]:
                self.assertLess(pos[dep], pos[m["id"]])

    def test_descritor_valido_sem_erros(self):
        questoes = verify_package(self._pkg())
        self.assertEqual([q for q in questoes if q["severity"] == "erro"], [])

    def test_adulteracao_detectada(self):
        pkg = self._pkg()
        pkg["modules"][0]["size_mb"] = 9999.0
        questoes = verify_package(pkg)
        self.assertTrue(any(q["code"] == "E_HASH" for q in questoes))

    def test_ordem_invertida_detectada(self):
        pkg = self._pkg()
        pkg["modules"] = list(reversed(pkg["modules"]))
        pkg.pop("hash")
        pkg["hash"] = {
            "algorithm": "sha256",
            "covers": "canonical json of this descriptor without the 'hash' field",
            "value": sha256_hex(canonical_json(pkg)),
        }
        questoes = verify_package(pkg)
        self.assertTrue(any(q["code"] == "E_ORDEM_DEPENDENCIA" for q in questoes))

    def test_modulo_extra_nao_resolvido(self):
        pkg = build_package(
            client_name="Dianox",
            selection=["observabilidade"],
            generated_at=FIXED_TS,
        )
        self.assertEqual(pkg["profile"], "custom")
        self.assertEqual(set(pkg["install_order"]), {"nucleo", "observabilidade"})

    def test_cliente_sem_nome_rejeitado(self):
        with self.assertRaises(PackageError):
            build_package(client_name="  ", profile="essencial")

    def test_sem_perfil_e_sem_modulos_rejeitado(self):
        with self.assertRaises(PackageError):
            build_package(client_name="Dianox")

    def test_slugify(self):
        self.assertEqual(slugify("Polikar / Logística 2026"), "polikar-logistica-2026")
        self.assertEqual(slugify("!!!"), "cliente")


# ---------------------------------------------------------------- instalador
class TestInstaller(unittest.TestCase):
    def _pkg(self):
        return build_package(
            client_name="Nuclear",
            profile="essencial",
            generated_at=FIXED_TS,
        )

    def test_dry_run_nao_escreve_nada(self):
        with tempfile.TemporaryDirectory() as tmp:
            rel = install_from_package(self._pkg(), tmp, dry_run=True)
            self.assertTrue(rel.ok)
            self.assertEqual(rel.installed[0]["status"], "simulado")
            self.assertFalse((Path(tmp) / "ori-install-state.json").exists())
            self.assertFalse((Path(tmp) / "modules").exists())

    def test_instalacao_seletiva_grava_estado(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = self._pkg()
            rel = install_from_package(pkg, tmp)
            self.assertTrue(rel.ok)
            estado = load_state(tmp)
            self.assertEqual(set(estado["modules"]), set(pkg["install_order"]))
            self.assertEqual(estado["last_install"]["mode"], "selective")
            self.assertEqual(estado["last_install"]["package_hash"], pkg["hash"]["value"])
            for mid in pkg["install_order"]:
                self.assertTrue((Path(tmp) / "modules" / mid / "module.json").is_file())

    def test_instalacao_idempotente(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = self._pkg()
            install_from_package(pkg, tmp)
            rel2 = install_from_package(pkg, tmp)
            self.assertEqual(rel2.installed, [])
            self.assertEqual(len(rel2.skipped), len(pkg["install_order"]))

    def test_force_reinstala(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = self._pkg()
            install_from_package(pkg, tmp)
            rel = install_from_package(pkg, tmp, force=True)
            self.assertEqual(len(rel.installed), len(pkg["install_order"]))

    def test_descritor_adulterado_rejeitado(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = self._pkg()
            pkg["modules"][0]["version"] = "9.9.9"
            with self.assertRaises(PackageError):
                install_from_package(pkg, tmp)
            self.assertIsNone(load_state(tmp))

    def test_instalacao_completa(self):
        with tempfile.TemporaryDirectory() as tmp:
            rel = install_full(tmp)
            self.assertTrue(rel.ok)
            self.assertEqual(rel.mode, "full")
            self.assertEqual(len(rel.installed), len(REGISTRY))
            estado = load_state(tmp)
            self.assertEqual(set(estado["modules"]), set(REGISTRY))

    def test_payload_valido_e_extraido(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "instalacao"
            payloads = Path(tmp) / "payloads"
            payloads.mkdir()
            pacote = Path(tmp) / "nucleo.tar.gz"
            with tarfile.open(pacote, "w:gz") as tar:
                info = tarfile.TarInfo("ARCHIVED.txt")
                dados = b"conteudo do modulo"
                info.size = len(dados)
                tar.addfile(info, io.BytesIO(dados))
            pacote.rename(payloads / "nucleo.tar.gz")
            rel = install_from_package(
                build_package("Dianox", selection=["nucleo"], generated_at=FIXED_TS),
                raiz,
                payload_dir=payloads,
            )
            status = {i["id"]: i["status"] for i in rel.installed}
            self.assertEqual(status["nucleo"], "installed")
            self.assertTrue((raiz / "modules" / "nucleo" / "ARCHIVED.txt").is_file())

    def test_payload_com_travessia_rejeitado(self):
        with tempfile.TemporaryDirectory() as tmp:
            pacote = Path(tmp) / "malicioso.tar.gz"
            with tarfile.open(pacote, "w:gz") as tar:
                info = tarfile.TarInfo("../evil.txt")
                dados = b"x"
                info.size = len(dados)
                tar.addfile(info, io.BytesIO(dados))
            with self.assertRaises(InstallError):
                _safe_extract(pacote, Path(tmp) / "destino")
            self.assertFalse((Path(tmp) / "evil.txt").exists())

    def test_payload_com_link_rejeitado(self):
        with tempfile.TemporaryDirectory() as tmp:
            pacote = Path(tmp) / "link.tar.gz"
            with tarfile.open(pacote, "w:gz") as tar:
                info = tarfile.TarInfo("atalho")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            with self.assertRaises(InstallError):
                _safe_extract(pacote, Path(tmp) / "destino")


# ---------------------------------------------------------------- CLI
class TestCLI(unittest.TestCase):
    def _run(self, argv):
        saida, erro = io.StringIO(), io.StringIO()
        with redirect_stdout(saida), redirect_stderr(erro):
            codigo = cli_main(argv)
        return codigo, saida.getvalue(), erro.getvalue()

    def test_list(self):
        codigo, saida, _ = self._run(["list"])
        self.assertEqual(codigo, 0)
        self.assertIn("vuln-fix", saida)
        self.assertIn("Total: 27", saida)  # 27 modulos (rodada 4, 2026-12-27)

    def test_profiles(self):
        codigo, saida, _ = self._run(["profiles"])
        self.assertEqual(codigo, 0)
        self.assertIn("soc-completo", saida)

    def test_plan_por_perfil(self):
        codigo, saida, _ = self._run(["plan", "--profile", "essencial"])
        self.assertEqual(codigo, 0)
        self.assertIn("Ordem de instalação", saida)

    def test_validate_invalido_retorna_2(self):
        codigo, _, erro = self._run(["validate", "--modules", "nao-existe"])
        self.assertEqual(codigo, 2)
        self.assertIn("SELEÇÃO INVÁLIDA", erro)

    def test_validate_strict_retorna_2(self):
        codigo, _, erro = self._run(["validate", "--modules", "vuln-fix", "--no-auto-include"])
        self.assertEqual(codigo, 2)
        self.assertIn("MissingDependencyError", erro)

    def test_package_e_install_ponta_a_ponta(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "pacote.json"
            codigo, saida, _ = self._run(
                ["package", "--client", "Nuclear", "--profile", "vulnerabilidades",
                 "--out", str(destino)]
            )
            self.assertEqual(codigo, 0)
            self.assertTrue(destino.is_file())
            raiz = Path(tmp) / "raiz"
            codigo, saida, _ = self._run(["install", "--package", str(destino), "--root", str(raiz)])
            self.assertEqual(codigo, 0)
            self.assertIn("Instalação (selective", saida)
            self.assertTrue((raiz / "ori-install-state.json").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)