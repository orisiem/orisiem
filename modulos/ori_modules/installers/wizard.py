"""(a) Assistente gráfico local do instalador do ORI SIEM — Python stdlib.

Servidor HTTP em 127.0.0.1 que serve o wizard (HTML/CSS/JS embutidos) e a API JSON.
Todos os POST exigem o token da sessão no cabeçalho X-ORI-Token.
"""
from __future__ import annotations

import argparse
import json
import platform
import secrets
import socket
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .. import __version__
from ..errors import OriModulesError
from ..manifest import CATEGORIES
from ..packaging import build_package, verify_package
from ..preflight import current_os, is_admin, os_release_text, run_preflight
from ..profiles import get_profile, list_profiles
from ..registry import REGISTRY
from ..resolver import resolve
from . import wizard_ui
from .common import (
    SERVICE_NAME,
    WINDOWS_SERVICE_NAME,
    InstallCancelled,
    InstallRequest,
    JobStore,
    default_root as default_root_path,
    run_install,
    uninstall,
)


class WizardApp:
    """Lógica do assistente, independente do transporte HTTP (testável)."""

    def __init__(self, default_root=None, default_port: int = 8443, registry=None, token=None):
        self.registry = registry or REGISTRY
        self.default_root = str(default_root) if default_root else str(default_root_path())
        self.default_port = int(default_port)
        self.token = token or secrets.token_urlsafe(24)
        self.jobs = JobStore()

    # ---------------------------- consultas ---------------------------- #
    def info(self) -> dict:
        return {
            "version": __version__,
            "os_name": current_os(),
            "os_version": os_release_text(),
            "python_version": platform.python_version(),
            "hostname": socket.gethostname(),
            "default_root": self.default_root,
            "default_port": self.default_port,
            "can_service": is_admin(),
            "is_admin": is_admin(),
            "service_name": WINDOWS_SERVICE_NAME if current_os() == "windows" else SERVICE_NAME,
            "module_count": len(self.registry),
        }

    def modules_payload(self) -> dict:
        modulos = [m.to_dict() for m in sorted(self.registry.values(), key=lambda m: m.id)]
        return {"modules": modulos, "categories": list(CATEGORIES)}

    def profiles_payload(self) -> dict:
        return {"profiles": [p.as_dict() for p in list_profiles()]}

    # ---------------------------- validações ---------------------------- #
    def preflight_payload(self, body: dict) -> dict:
        root = str(body.get("root") or self.default_root)
        try:
            port = int(body.get("port") or self.default_port)
        except (TypeError, ValueError):
            return {"ok": False, "checks": [{"id": "port", "title": "Porta", "status": "fail",
                                             "detail": "porta inválida", "blocking": True}],
                    "blockers": [{"id": "port"}]}
        modulos = body.get("modules") or []
        required = sum(self.registry[m].size_mb for m in modulos if m in self.registry) + 256.0
        relatorio = run_preflight(root, port, required_mb=required, service=bool(body.get("service", True)))
        return relatorio.as_dict()

    def resolve_payload(self, body: dict) -> dict:
        try:
            selecao = list(body.get("modules") or body.get("selection") or ())
            perfil = body.get("profile")
            if perfil:
                selecao = list(get_profile(perfil).modules) + selecao
            resultado = resolve(selecao, registry=self.registry,
                                auto_include=bool(body.get("auto_include", True)))
        except OriModulesError as exc:
            return {"ok": False, "type": type(exc).__name__, "message": str(exc)}
        return {"ok": True, "result": resultado.as_dict()}

    def package_payload(self, body: dict) -> dict:
        cliente = str(body.get("client") or "").strip() or "cliente"
        try:
            pacote = build_package(
                client_name=cliente,
                selection=list(body.get("modules") or ()),
                profile=body.get("profile"),
                registry=self.registry,
                auto_include=bool(body.get("auto_include", True)),
            )
        except OriModulesError as exc:
            return {"ok": False, "type": type(exc).__name__, "message": str(exc)}
        return {"ok": True, "package": pacote}

    # ---------------------------- execução ---------------------------- #
    def start_install(self, body: dict) -> dict:
        mode = str(body.get("mode") or "selective")
        if mode not in ("full", "selective"):
            return {"ok": False, "message": f"modo inválido: {mode!r}"}
        root = str(body.get("root") or self.default_root)
        try:
            port = int(body.get("port") or self.default_port)
        except (TypeError, ValueError):
            return {"ok": False, "message": "porta inválida"}
        profile = body.get("profile") or None
        modules = list(body.get("modules") or ())
        if mode == "selective" and not profile and not modules:
            return {"ok": False, "message": "selecione ao menos um módulo ou um perfil"}
        if mode == "selective":
            try:
                selecao = list(get_profile(profile).modules) + modules if profile else modules
                resolve(selecao, registry=self.registry, auto_include=True)
            except OriModulesError as exc:
                return {"ok": False, "type": type(exc).__name__, "message": str(exc)}

        payload_dir = body.get("payload_dir") or None
        request = InstallRequest(
            mode=mode,
            root=Path(root),
            port=port,
            service=bool(body.get("service", True)),
            dry_run=bool(body.get("dry_run", False)),
            force=bool(body.get("force", False)),
            payload_dir=Path(payload_dir) if payload_dir else None,
            profile=profile,
            modules=tuple(modules),
            client=body.get("client") or None,
        )
        job = self.jobs.create("install", "Instalação completa" if mode == "full" else "Instalação personalizada",
                               {"mode": mode, "root": root, "port": port})
        threading.Thread(target=self._run_install_job, args=(job["id"], request), daemon=True).start()
        return {"ok": True, "job_id": job["id"]}

    def start_uninstall(self, body: dict) -> dict:
        root = str(body.get("root") or self.default_root)
        purge = bool(body.get("purge", False))
        dry_run = bool(body.get("dry_run", False))
        job = self.jobs.create("uninstall", "Desinstalação", {"root": root, "purge": purge})
        threading.Thread(target=self._run_uninstall_job, args=(job["id"], root, purge, dry_run), daemon=True).start()
        return {"ok": True, "job_id": job["id"]}

    def job_payload(self, job_id: str) -> Optional[dict]:
        return self.jobs.snapshot(job_id)

    # ------------------------- threads de trabalho ------------------------- #
    def _run_install_job(self, job_id: str, request: InstallRequest) -> None:
        def on_event(event: str, payload: dict) -> None:
            if self.jobs.is_cancelled(job_id):
                raise InstallCancelled("instalação cancelada pelo usuário")
            if event == "step":
                self.jobs.add_step(job_id, payload["id"], payload["title"], payload["status"], payload.get("detail", ""))
            elif event == "module_start":
                self.jobs.log(job_id, f"instalando {payload['id']} ({payload['index']}/{payload['total']})")
            elif event == "module_done":
                self.jobs.log(job_id, f"  ok {payload['id']} [{payload['status']}]")
            elif event == "module_skipped":
                self.jobs.log(job_id, f"  = {payload['id']} já instalado")
            elif event == "module_failed":
                self.jobs.log(job_id, f"  ! {payload['id']}: {payload['error']}")
        try:
            resultado = run_install(request, on_event=on_event)
        except InstallCancelled as exc:
            self.jobs.log(job_id, str(exc))
            self.jobs.finish(job_id, ok=False, error=str(exc), cancelled=True)
            return
        except OriModulesError as exc:
            self.jobs.log(job_id, f"ERRO: {exc}")
            self.jobs.finish(job_id, ok=False, error=str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            self.jobs.log(job_id, f"ERRO inesperado: {exc}")
            self.jobs.finish(job_id, ok=False, error=f"erro inesperado: {exc}")
            return
        self.jobs.finish(job_id, ok=resultado.ok, result=resultado.as_dict(),
                         error=None if resultado.ok else "instalação com falha")

    def _run_uninstall_job(self, job_id: str, root: str, purge: bool, dry_run: bool) -> None:
        try:
            resultado = uninstall(root, purge=purge, service=True, dry_run=dry_run)
        except OriModulesError as exc:
            self.jobs.log(job_id, f"ERRO: {exc}")
            self.jobs.finish(job_id, ok=False, error=str(exc))
            return
        for passo in resultado["steps"]:
            self.jobs.add_step(job_id, passo["id"], passo["title"], passo.get("status", ""), passo.get("detail", ""))
        self.jobs.finish(job_id, ok=resultado["ok"], result=resultado,
                         error=None if resultado["ok"] else "desinstalação com falha")


# --------------------------------------------------------------------------- #
#  Transporte HTTP
# --------------------------------------------------------------------------- #
class _Handler(BaseHTTPRequestHandler):
    server_version = "OriWizard/1.0"

    def log_message(self, fmt, *args):  # silencia log padrão
        pass

    @property
    def app(self) -> WizardApp:
        return self.server.app

    def _send(self, status: int, body, content_type: str = "application/json; charset=utf-8") -> None:
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False))

    def do_GET(self) -> None:
        caminho = urlparse(self.path).path
        try:
            if caminho == "/":
                html = (wizard_ui.HTML
                        .replace("__TOKEN__", self.app.token)
                        .replace("__VERSION__", __version__))
                self._send(200, html, "text/html; charset=utf-8")
            elif caminho == "/assets/app.css":
                self._send(200, wizard_ui.CSS, "text/css; charset=utf-8")
            elif caminho == "/assets/app.js":
                self._send(200, wizard_ui.JS, "application/javascript; charset=utf-8")
            elif caminho == "/api/info":
                self._json(200, self.app.info())
            elif caminho == "/api/modules":
                self._json(200, self.app.modules_payload())
            elif caminho == "/api/profiles":
                self._json(200, self.app.profiles_payload())
            elif caminho == "/api/health":
                self._json(200, {"ok": True, "version": __version__})
            elif caminho.startswith("/api/jobs/"):
                resto = caminho[len("/api/jobs/"):].split("/")
                job = self.app.job_payload(resto[0])
                if job is None:
                    self._json(404, {"ok": False, "message": "trabalho não encontrado"})
                    return
                if len(resto) > 1 and resto[1] == "log":
                    self._send(200, "\n".join(job["log"]), "text/plain; charset=utf-8")
                else:
                    self._json(200, job)
            else:
                self._json(404, {"ok": False, "message": "rota não encontrada"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"ok": False, "message": f"erro interno: {exc}"})

    def do_POST(self) -> None:
        caminho = urlparse(self.path).path
        try:
            tamanho = int(self.headers.get("Content-Length") or 0)
            if tamanho > 1024 * 1024:
                self._json(413, {"ok": False, "message": "corpo da requisição grande demais"})
                return
            bruto = self.rfile.read(tamanho) if tamanho else b"{}"
            try:
                corpo = json.loads(bruto.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                self._json(400, {"ok": False, "message": "JSON inválido"})
                return
            if not isinstance(corpo, dict):
                self._json(400, {"ok": False, "message": "corpo deve ser um objeto JSON"})
                return
            if self.headers.get("X-ORI-Token") != self.app.token:
                self._json(403, {"ok": False, "message": "token ausente ou inválido"})
                return
            if caminho == "/api/preflight":
                self._json(200, self.app.preflight_payload(corpo))
            elif caminho in ("/api/resolve", "/api/plan"):
                self._json(200, self.app.resolve_payload(corpo))
            elif caminho == "/api/package":
                self._json(200, self.app.package_payload(corpo))
            elif caminho == "/api/install":
                self._json(200, self.app.start_install(corpo))
            elif caminho == "/api/uninstall":
                self._json(200, self.app.start_uninstall(corpo))
            elif caminho.startswith("/api/jobs/") and caminho.endswith("/cancel"):
                job_id = caminho[len("/api/jobs/"):-len("/cancel")]
                self._json(200, {"ok": self.app.jobs.cancel(job_id)})
            elif caminho == "/api/shutdown":
                self._json(200, {"ok": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            else:
                self._json(404, {"ok": False, "message": "rota não encontrada"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"ok": False, "message": f"erro interno: {exc}"})


class WizardServer:
    def __init__(self, app: WizardApp, host: str = "127.0.0.1", port: int = 8088):
        self.app = app
        self.httpd = ThreadingHTTPServer((host, port), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.app = app
        self.host, self.port = self.httpd.server_address[0], self.httpd.server_address[1]
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "WizardServer":
        self._thread = threading.Thread(target=self.httpd.serve_forever,
                                        kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        try:
            self.httpd.shutdown()
        finally:
            self.httpd.server_close()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def serve_forever(self) -> None:
        self.httpd.serve_forever()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="ori-install-wizard",
        description="Assistente gráfico local de instalação do ORI SIEM (abre no navegador do servidor).",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8088, help="porta do assistente no navegador")
    parser.add_argument("--root", default=None, help="pasta de instalação sugerida")
    parser.add_argument("--install-port", type=int, default=8443, help="porta sugerida do ORI SIEM")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--allow-remote", action="store_true")
    args = parser.parse_args(argv)

    loopback = args.host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not args.allow_remote:
        print("ERRO: o assistente só aceita endereços locais por padrão; use --allow-remote para expor na rede.",
              file=sys.stderr)
        return 2
    app = WizardApp(default_root=args.root, default_port=args.install_port)
    try:
        server = WizardServer(app, args.host, args.port)
    except OSError as exc:
        print(f"ERRO: não foi possível abrir o assistente em {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2
    print("ORI SIEM — Assistente de instalação")
    print(f"Abra no navegador do servidor: {server.url}")
    print("Encerre com Ctrl+C ou pelo botão 'Encerrar assistente'.")
    if not args.no_browser:
        try:
            webbrowser.open(server.url)
        except Exception:  # noqa: BLE001
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())