"""Testes automatizados dos instaladores do ORI SIEM (v2.16.0).

Executar na raiz do repositório:
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import io
import json
import socket
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from ori_modules import build_package, verify_package
from ori_modules.errors import ConflictError, InstallError, MissingDependencyError, OriModulesError
from ori_modules.installers import common, full, linux, selective, silent, windows, wizard
from ori_modules.installers.common import (
    InstallCancelled, InstallPaths, InstallRequest, JobStore, run_install, uninstall,
)
from ori_modules.installers.wizard import WizardApp, WizardServer
from ori_modules.preflight import (
    Check, check_disk, check_port, current_os, is_admin, run_preflight,
)
from ori_modules.registry import REGISTRY, build_registry
from ori_modules.manifest import ModuleManifest
from ori_modules.resolver import resolve


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    porta = sock.getsockname()[1]
    sock.close()
    return porta


def _req(tmp, mode="selective", **extra) -> InstallRequest:
    base = dict(mode=mode, root=Path(tmp), port=free_port(), service=False)
    base.update(extra)
    return InstallRequest(**base)


# ------------------------------------------------------------------ preflight
class TestPreflight(unittest.TestCase):
    def test_porta_livre(self):
        self.assertEqual(check_port(free_port()).status, "ok")

    def test_porta_ocupada(self):
        sock = socket.socket()
        sock.bind(("0.0.0.0", 0))
        sock.listen(1)
        try:
            porta = sock.getsockname()[1]
            check = check_port(porta)
            self.assertEqual(check.status, "fail")
            self.assertTrue(check.blocking)
        finally:
            sock.close()

    def test_porta_invalida(self):
        self.assertEqual(check_port(0).status, "fail")
        self.assertEqual(check_port(70000).status, "fail")

    def test_disco_suficiente(self):
        self.assertEqual(check_disk("/tmp", 1).status in ("ok", "warn"), True)

    def test_disco_insuficiente(self):
        check = check_disk("/tmp", 10 ** 9)
        self.assertEqual(check.status, "fail")
        self.assertTrue(check.blocking)

    def test_preflight_do_sistema_atual(self):
        rel = run_preflight("/tmp", free_port(), service=False)
        self.assertTrue(rel.ok)
        self.assertIn("checks", rel.as_dict())
        self.assertEqual(rel.as_dict()["os_name"], current_os())

    def test_preflight_dict(self):
        rel = run_preflight("/tmp", free_port(), service=False)
        dados = rel.as_dict()
        for chave in ("ok", "os_name", "os_version", "python_version", "hostname", "checks", "blockers"):
            self.assertIn(chave, dados)

    def test_is_admin_e_bool(self):
        self.assertIsInstance(is_admin(), bool)


# ------------------------------------------------------------------ linux
class TestLinux(unittest.TestCase):
    def _paths(self, tmp):
        return InstallPaths(Path(tmp))

    def test_unidade_systemd(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = InstallRequest(mode="full", root=Path(tmp), port=8443)
            texto = linux.build_unit_text(self._paths(tmp), req)
            self.assertIn("[Unit]", texto)
            self.assertIn("[Service]", texto)
            self.assertIn("ExecStart=" + str(Path(tmp) / "app" / "ori-siem-service.sh"), texto)
            self.assertIn("Environment=ORI_PORT=8443", texto)
            self.assertIn("WantedBy=multi-user.target", texto)
            self.assertIn("User=ori", texto)

    def test_unidade_sem_usuario(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = InstallRequest(mode="full", root=Path(tmp), port=9000)
            texto = linux.build_unit_text(self._paths(tmp), req, "ori", user_exists=False)
            self.assertNotIn("User=", texto)
            self.assertIn("Environment=ORI_PORT=9000", texto)

    def test_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = InstallRequest(mode="full", root=Path(tmp), port=8443)
            texto = linux.build_launcher_text(self._paths(tmp), req)
            self.assertTrue(texto.startswith("#!/usr/bin/env bash"))
            self.assertIn("exec", texto)
            self.assertIn("ori_service", texto)

    def test_hook_idempotente(self):
        with tempfile.TemporaryDirectory() as tmp:
            install_sh = Path(tmp) / "install.sh"
            install_sh.write_text("#!/usr/bin/env bash\necho original\n", encoding="utf-8")
            snippet = linux.build_install_sh_snippet(tmp, 8443, profile="essencial")
            linux.ensure_install_sh_hook(install_sh, snippet)
            primeira = install_sh.read_text(encoding="utf-8")
            linux.ensure_install_sh_hook(install_sh, snippet)
            segunda = install_sh.read_text(encoding="utf-8")
            self.assertEqual(primeira, segunda)
            self.assertEqual(segunda.count(linux.HOOK_BEGIN), 1)
            self.assertIn("echo original", segunda)
            self.assertIn("ori_modules.installers.silent", segunda)

    def test_hook_atualiza_bloco(self):
        with tempfile.TemporaryDirectory() as tmp:
            install_sh = Path(tmp) / "install.sh"
            install_sh.write_text("#!/usr/bin/env bash\necho original\n", encoding="utf-8")
            linux.ensure_install_sh_hook(install_sh, linux.build_install_sh_snippet(tmp, 8443))
            linux.ensure_install_sh_hook(install_sh, linux.build_install_sh_snippet(tmp, 9443, profile="soc-completo"))
            texto = install_sh.read_text(encoding="utf-8")
            self.assertEqual(texto.count(linux.HOOK_BEGIN), 1)
            self.assertIn("--port 9443", texto)
            self.assertIn("--profile soc-completo", texto)

    def test_detect_install_sh(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(linux.detect_install_sh(tmp))
            (Path(tmp) / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            self.assertEqual(linux.detect_install_sh(tmp), Path(tmp) / "install.sh")

    @unittest.skipUnless(current_os() == "linux", "específico de Linux")
    def test_install_service_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = InstallRequest(mode="full", root=Path(tmp), port=8443)
            res = linux.install_service(self._paths(tmp), req, dry_run=True)
            self.assertEqual(res["status"], "simulated")
            self.assertIn("systemctl daemon-reload", res["commands"])


# ------------------------------------------------------------------ windows
class TestWindows(unittest.TestCase):
    def test_host_compila(self):
        fonte = windows.service_host_source()
        compile(fonte, "win_service_host.py", "exec")
        self.assertIn("StartServiceCtrlDispatcherW", fonte)
        self.assertIn("RegisterServiceCtrlHandlerW", fonte)
        self.assertIn("SetServiceStatus", fonte)

    def test_launcher_cmd(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = InstallRequest(mode="full", root=Path(tmp), port=8443)
            texto = windows.build_launcher_cmd(InstallPaths(Path(tmp)), req, r"C:\Python311\python.exe")
            self.assertIn("ORI_ROOT", texto)
            self.assertIn("ORI_PORT=8443", texto)
            self.assertIn("ori_service", texto)

    def test_install_service_ps1(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = InstallRequest(mode="full", root=Path(tmp), port=8443)
            texto = windows.build_install_service_ps1(InstallPaths(Path(tmp)), req, r"C:\Python311\python.exe")
            self.assertIn("New-Service", texto)
            self.assertIn("ORISiem", texto)
            self.assertIn("ori-service-host.py", texto)
            self.assertIn("Start-Service", texto)
            self.assertIn("sc.exe delete", texto)
            self.assertIn("C:\\Python311\\python.exe", texto)

    def test_uninstall_ps1(self):
        with tempfile.TemporaryDirectory() as tmp:
            texto = windows.build_uninstall_ps1(InstallPaths(Path(tmp)))
            self.assertIn("Stop-Service", texto)
            self.assertIn("sc.exe delete", texto)
            self.assertIn("-Purge", texto)
            self.assertIn("data", texto)
            self.assertIn("ORI SIEM.lnk", texto)

    def test_uninstall_cmd(self):
        texto = windows.build_uninstall_cmd()
        self.assertIn("powershell.exe", texto)
        self.assertIn("uninstall.ps1", texto)

    def test_shortcut_ps1(self):
        with tempfile.TemporaryDirectory() as tmp:
            texto = windows.build_shortcut_ps1(InstallPaths(Path(tmp)))
            self.assertIn("WScript.Shell", texto)
            self.assertIn("ORI SIEM.lnk", texto)
            self.assertIn("uninstall.cmd", texto)
            self.assertIn("Desinstalar ORI SIEM.lnk", texto)

    def test_install_service_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = InstallRequest(mode="full", root=Path(tmp), port=8443)
            res = windows.install_service(InstallPaths(Path(tmp)), req, dry_run=True)
            self.assertEqual(res["status"], "simulated")
            nomes = [Path(p).name for p in res["files"]]
            self.assertIn("ori-service-host.py", nomes)
            self.assertIn("ori-siem.cmd", nomes)
            self.assertIn("install-service.ps1", nomes)
            self.assertIn("uninstall.ps1", nomes)
            self.assertIn("uninstall.cmd", nomes)


# ------------------------------------------------------------------ pipeline
class TestPipeline(unittest.TestCase):
    def test_full_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            res = run_install(_req(tmp, mode="full", root=raiz, dry_run=True))
            self.assertTrue(res.ok)
            self.assertFalse(raiz.exists())
            ids = [s["id"] for s in res.steps]
            self.assertEqual(ids[0], "resolve")
            self.assertIn("modules", ids)
            self.assertIn("finish", ids)

    def test_full_real(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            res = run_install(_req(tmp, mode="full", root=raiz))
            self.assertTrue(res.ok)
            estado = json.loads((raiz / "ori-install-state.json").read_text(encoding="utf-8"))
            self.assertEqual(set(estado["modules"]), set(REGISTRY))
            self.assertEqual(estado["last_install"]["mode"], "full")
            config = json.loads((raiz / "config" / "ori-siem.json").read_text(encoding="utf-8"))
            self.assertEqual(len(config["install_order"]), 22)
            self.assertEqual(config["port"], res.port)
            for pasta in ("modules", "app", "config", "data", "logs"):
                self.assertTrue((raiz / pasta).is_dir(), pasta)

    def test_selective_por_perfil(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            esperado = set(resolve(list(REGISTRY) if False else
                                   [m for m in __import__("ori_modules").profiles.get_profile("essencial").modules]).order)
            res = run_install(_req(tmp, mode="selective", root=raiz, profile="essencial"))
            self.assertTrue(res.ok)
            estado = json.loads((raiz / "ori-install-state.json").read_text(encoding="utf-8"))
            self.assertEqual(set(estado["modules"]), esperado)

    def test_selective_por_modulos(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            res = run_install(_req(tmp, mode="selective", root=raiz, modules=("dfir",)))
            self.assertTrue(res.ok)
            estado = json.loads((raiz / "ori-install-state.json").read_text(encoding="utf-8"))
            self.assertEqual(set(estado["modules"]), {"dfir", "nucleo", "camadas-dados"})

    def test_selective_por_pacote(self):
        with tempfile.TemporaryDirectory() as tmp:
            pacote = build_package("Nuclear", profile="vulnerabilidades")
            raiz = Path(tmp) / "ori"
            res = run_install(_req(tmp, mode="selective", root=raiz, package=pacote))
            self.assertTrue(res.ok)
            estado = json.loads((raiz / "ori-install-state.json").read_text(encoding="utf-8"))
            self.assertEqual(set(estado["modules"]), set(pacote["install_order"]))
            self.assertEqual(estado["last_install"]["package_hash"], pacote["hash"]["value"])

    def test_selecao_invalida_nao_cria_nada(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            with self.assertRaises(Exception):
                run_install(_req(tmp, mode="selective", root=raiz, modules=("nao-existe",)))
            self.assertFalse(raiz.exists())

    def test_strict_bloqueia_dependencia(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            with self.assertRaises(MissingDependencyError):
                run_install(_req(tmp, mode="selective", root=raiz, modules=("vuln-fix",), strict=True))
            self.assertFalse(raiz.exists())

    def test_eventos_emitidos(self):
        with tempfile.TemporaryDirectory() as tmp:
            eventos = []
            res = run_install(_req(tmp, mode="full", root=Path(tmp) / "ori"),
                              on_event=lambda e, p: eventos.append((e, p)))
            self.assertTrue(res.ok)
            nomes = [e for e, _ in eventos]
            self.assertEqual(nomes.count("module_start"), 22)
            self.assertEqual(nomes.count("module_done"), 22)
            self.assertIn("step", nomes)

    def test_uninstall_preserva_dados(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            run_install(_req(tmp, mode="full", root=raiz))
            dado = raiz / "data" / "clientes.json"
            dado.write_text("{}", encoding="utf-8")
            res = uninstall(raiz, service=False)
            self.assertTrue(res["ok"])
            self.assertFalse((raiz / "modules").exists())
            self.assertFalse((raiz / "app").exists())
            self.assertFalse((raiz / "ori-install-state.json").exists())
            self.assertTrue(dado.is_file())
            self.assertTrue((raiz / "config" / "ori-siem.json").is_file())
            self.assertTrue((raiz / "logs").is_dir())

    def test_uninstall_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            run_install(_req(tmp, mode="selective", root=raiz, profile="essencial"))
            res = uninstall(raiz, purge=True, service=False)
            self.assertTrue(res["ok"])
            self.assertFalse(raiz.exists())

    def test_uninstall_raiz_inexistente(self):
        with self.assertRaises(InstallError):
            uninstall("/tmp/nao-existe-ori-xyz", service=False)

    def test_jobstore(self):
        store = JobStore()
        job = store.create("install", "Teste", {"x": 1})
        store.add_step(job["id"], "s1", "Passo", "ok", "detalhe")
        store.add_step(job["id"], "s1", "Passo", "ok", "detalhe novo")
        store.log(job["id"], "linha")
        self.assertTrue(store.cancel(job["id"]))
        self.assertTrue(store.is_cancelled(job["id"]))
        store.finish(job["id"], ok=True, result={"a": 1})
        snap = store.snapshot(job["id"])
        self.assertEqual(snap["status"], "ok")
        self.assertEqual(len(snap["steps"]), 1)
        self.assertEqual(snap["steps"][0]["detail"], "detalhe novo")
        self.assertEqual(len(snap["log"]), 1)


# ------------------------------------------------------------------ wizard (lógica)
class TestWizardApp(unittest.TestCase):
    def _app(self, **kw):
        return WizardApp(token="tok-teste", **kw)

    def test_info(self):
        info = self._app().info()
        for chave in ("version", "os_name", "python_version", "hostname",
                      "default_root", "default_port", "can_service", "service_name"):
            self.assertIn(chave, info)

    def test_modulos_e_perfis(self):
        app = self._app()
        dados = app.modules_payload()
        self.assertEqual(len(dados["modules"]), 22)
        self.assertIn("categorias" if False else "categories", dados)
        self.assertEqual(len(app.profiles_payload()["profiles"]), 5)

    def test_resolve_ok(self):
        app = self._app()
        res = app.resolve_payload({"modules": ["vuln-fix"]})
        self.assertTrue(res["ok"])
        self.assertEqual(set(res["result"]["install_order"]),
                         {"vuln-fix", "vuln-scanner", "agente-ori", "nucleo"})

    def test_resolve_perfil(self):
        res = self._app().resolve_payload({"profile": "forense"})
        self.assertTrue(res["ok"])
        self.assertIn("dfir", res["result"]["install_order"])

    def test_resolve_desconhecido(self):
        res = self._app().resolve_payload({"modules": ["nao-existe"]})
        self.assertFalse(res["ok"])
        self.assertEqual(res["type"], "UnknownModuleError")

    def test_resolve_strict_faltando(self):
        res = self._app().resolve_payload({"modules": ["vuln-fix"], "auto_include": False})
        self.assertFalse(res["ok"])
        self.assertEqual(res["type"], "MissingDependencyError")

    def test_resolve_conflito_com_registro_custom(self):
        def m(mid, **extra):
            base = dict(id=mid, name=mid, description="x", version="1.0.0",
                        category="operacao", size_mb=1.0, tier="opcional")
            base.update(extra)
            return ModuleManifest(**base)
        reg = build_registry([
            m("base", tier="core"),
            m("alfa", requires=("base",), conflicts=("beta",)),
            m("beta", requires=("base",), conflicts=("alfa",)),
        ])
        res = self._app(registry=reg).resolve_payload({"modules": ["alfa", "beta"]})
        self.assertFalse(res["ok"])
        self.assertEqual(res["type"], "ConflictError")

    def test_package_ok(self):
        res = self._app().package_payload({"client": "Nuclear", "profile": "vulnerabilidades"})
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["package"]["hash"]["value"]), 64)
        self.assertEqual([q for q in verify_package(res["package"]) if q["severity"] == "erro"], [])

    def test_package_sem_selecao(self):
        res = self._app().package_payload({"client": "Nuclear"})
        self.assertFalse(res["ok"])

    def test_instalar_vazio_rejeitado(self):
        res = self._app().start_install({"mode": "selective"})
        self.assertFalse(res["ok"])

    def test_instalar_selecao_invalida_rejeitada(self):
        res = self._app().start_install({"mode": "selective", "modules": ["xyz"]})
        self.assertFalse(res["ok"])

    def test_instalar_e_consultar_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._app()
            inicio = app.start_install({
                "mode": "full", "root": str(Path(tmp) / "ori"), "port": free_port(),
                "service": False, "dry_run": True,
            })
            self.assertTrue(inicio["ok"])
            prazo = time.time() + 20
            job = None
            while time.time() < prazo:
                job = app.job_payload(inicio["job_id"])
                if job["status"] != "running":
                    break
                time.sleep(0.05)
            self.assertIsNotNone(job)
            self.assertEqual(job["status"], "ok")
            self.assertTrue(job["result"]["ok"])
            self.assertTrue(any(s["id"] == "modules" for s in job["steps"]))


# ------------------------------------------------------------------ wizard (HTTP)
class TestWizardHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = WizardApp(token="tok-http")
        cls.server = WizardServer(cls.app, "127.0.0.1", 0).start()
        cls.base = f"http://127.0.0.1:{cls.server.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def _get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post(self, path, body, token="tok-http"):
        dados = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=dados, method="POST")
        req.add_header("Content-Type", "application/json")
        if token is not None:
            req.add_header("X-ORI-Token", token)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_home_com_token(self):
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("ORI SIEM", html)
        self.assertIn('content="tok-http"', html)
        for tela in ("s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"):
            self.assertIn('id="' + tela + '"', html)

    def test_assets(self):
        self.assertEqual(self._get("/assets/app.css")[0], 200)
        self.assertEqual(self._get("/assets/app.js")[0], 200)

    def test_api_info_e_health(self):
        status, corpo = self._get("/api/info")
        self.assertEqual(status, 200)
        self.assertIn("default_root", json.loads(corpo))
        self.assertTrue(json.loads(self._get("/api/health")[1])["ok"])

    def test_post_sem_token_403(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post("/api/resolve", {"modules": ["dfir"]}, token=None)
        self.assertEqual(ctx.exception.code, 403)

    def test_post_token_errado_403(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post("/api/resolve", {"modules": ["dfir"]}, token="errado")
        self.assertEqual(ctx.exception.code, 403)

    def test_post_resolve_ok(self):
        status, data = self._post("/api/resolve", {"modules": ["vuln-fix"]})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertIn("nucleo", data["result"]["install_order"])

    def test_rota_inexistente_404(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/api/nao-existe")
        self.assertEqual(ctx.exception.code, 404)

    def test_json_invalido_400(self):
        req = urllib.request.Request(self.base + "/api/resolve", data=b"nao-e-json", method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("X-ORI-Token", "tok-http")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(ctx.exception.code, 400)


# ------------------------------------------------------------------ CLI silencioso
class TestSilentCLI(unittest.TestCase):
    def _run(self, argv):
        saida, erro = io.StringIO(), io.StringIO()
        with redirect_stdout(saida), redirect_stderr(erro):
            codigo = silent.main(argv)
        return codigo, saida.getvalue(), erro.getvalue()

    def test_preflight_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            codigo, saida, _ = self._run(["preflight", "--root", tmp, "--port", str(free_port()), "--no-service", "--json"])
            self.assertEqual(codigo, 0)
            self.assertTrue(json.loads(saida)["ok"])

    def test_install_full_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            codigo, saida, _ = self._run(["install", "--mode", "full", "--root", str(raiz),
                                          "--port", str(free_port()), "--no-service", "--yes", "--json"])
            self.assertEqual(codigo, 0)
            dados = json.loads(saida)
            self.assertTrue(dados["ok"])
            self.assertEqual(dados["mode"], "full")

    def test_install_selective_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            codigo, saida, _ = self._run(["install", "--mode", "selective", "--profile", "essencial",
                                          "--root", str(raiz), "--port", str(free_port()),
                                          "--no-service", "--yes", "--json"])
            self.assertEqual(codigo, 0)
            self.assertTrue(json.loads(saida)["ok"])

    def test_install_selecao_invalida_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            codigo, saida, _ = self._run(["install", "--mode", "selective", "--modules", "nao-existe",
                                          "--root", str(raiz), "--port", str(free_port()),
                                          "--no-service", "--yes", "--json"])
            self.assertEqual(codigo, 2)
            self.assertFalse(json.loads(saida)["ok"])

    def test_plan(self):
        codigo, saida, _ = self._run(["plan", "--profile", "essencial", "--json"])
        self.assertEqual(codigo, 0)
        self.assertIn("install_order", json.loads(saida))

    def test_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "pacote.json"
            codigo, saida, _ = self._run(["package", "--client", "Nuclear", "--profile", "vulnerabilidades",
                                          "--out", str(destino), "--json"])
            self.assertEqual(codigo, 0)
            self.assertTrue(destino.is_file())
            self.assertEqual(json.loads(saida)["client"]["slug"], "nuclear")

    def test_status_e_uninstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            self._run(["install", "--mode", "selective", "--profile", "essencial", "--root", str(raiz),
                       "--port", str(free_port()), "--no-service", "--yes", "--json"])
            codigo, saida, _ = self._run(["status", "--root", str(raiz), "--json"])
            self.assertEqual(codigo, 0)
            self.assertIn("modules", json.loads(saida))
            codigo, _, _ = self._run(["uninstall", "--root", str(raiz), "--no-service", "--json"])
            self.assertEqual(codigo, 0)
            self.assertFalse((raiz / "modules").exists())
            self.assertTrue((raiz / "data").is_dir())


# ------------------------------------------------------------------ instaladores full/selective
class TestInstallersEntrypoints(unittest.TestCase):
    def test_full_main(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "ori"
            saida = io.StringIO()
            with redirect_stdout(saida):
                codigo = full.main(["--root", str(raiz), "--port", str(free_port()),
                                    "--no-service", "--yes", "--json"])
            self.assertEqual(codigo, 0)
            self.assertTrue(json.loads(saida.getvalue())["ok"])

    def test_selective_main_exige_selecao(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                selective.main(["--root", "/tmp/x"])

    def test_selective_main_por_pacote(self):
        with tempfile.TemporaryDirectory() as tmp:
            pacote = build_package("Dianox", selection=["dfir"])
            arq = Path(tmp) / "dianox.json"
            arq.write_text(json.dumps(pacote), encoding="utf-8")
            raiz = Path(tmp) / "ori"
            saida = io.StringIO()
            with redirect_stdout(saida):
                codigo = selective.main(["--package", str(arq), "--root", str(raiz),
                                         "--port", str(free_port()), "--no-service", "--yes", "--json"])
            self.assertEqual(codigo, 0)
            self.assertEqual(set(json.loads(saida.getvalue())["module_report"]["installed"][i]["id"]
                                 for i in range(len(pacote["install_order"]))),
                             set(pacote["install_order"]))


# ------------------------------------------------------------------ UI estática
class TestWizardUI(unittest.TestCase):
    def test_html_tem_telas_e_placeholder(self):
        from ori_modules.installers import wizard_ui
        self.assertIn("__TOKEN__", wizard_ui.HTML)
        for tela in ("s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"):
            self.assertIn('id="' + tela + '"', wizard_ui.HTML)

    def test_js_tem_chamadas_essenciais(self):
        from ori_modules.installers import wizard_ui
        for rota in ("/api/info", "/api/resolve", "/api/install", "/api/package",
                     "/api/jobs/", "/api/preflight", "/api/shutdown"):
            self.assertIn(rota, wizard_ui.JS)
        self.assertIn("X-ORI-Token", wizard_ui.JS)


if __name__ == "__main__":
    unittest.main(verbosity=2)