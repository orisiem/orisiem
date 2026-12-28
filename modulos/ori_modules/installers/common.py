"""Núcleo comum dos instaladores do ORI SIEM (Linux e Windows, stdlib)."""
from __future__ import annotations

import json
import os
import shutil
import sys
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .. import installer
from ..errors import InstallError, OriModulesError
from ..packaging import verify_package
from ..preflight import (
    DEFAULT_PORT,
    SERVICE_USER,
    current_os,
    is_admin,
    run_preflight,
)
from ..profiles import get_profile
from ..registry import REGISTRY
from ..resolver import resolve

SERVICE_NAME = "ori-siem"
WINDOWS_SERVICE_NAME = "ORISiem"
SERVICE_DISPLAY = "ORI SIEM"
SERVICE_DESCRIPTION = "ORI SIEM — plataforma de segurança (SIEM)"


class InstallCancelled(InstallError):
    """Instalação cancelada pelo usuário (assistente gráfico)."""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def default_root(platform_name: Optional[str] = None) -> Path:
    if (platform_name or current_os()) == "windows":
        base = os.environ.get("ProgramFiles") or r"C:\Program Files"
        return Path(base) / "ORI SIEM"
    return Path("/opt/ori-siem")


@dataclass(frozen=True)
class InstallPaths:
    root: Path

    @property
    def modules_dir(self) -> Path:
        return self.root / "modules"

    @property
    def app_dir(self) -> Path:
        return self.root / "app"

    @property
    def config_dir(self) -> Path:
        return self.root / "config"

    @property
    def data_dir(self) -> Path:
        return self.root / "data"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def state_file(self) -> Path:
        return self.root / "ori-install-state.json"

    @property
    def config_file(self) -> Path:
        return self.root / "config" / "ori-siem.json"


@dataclass
class InstallRequest:
    mode: str                       # "full" | "selective"
    root: Path
    port: int = DEFAULT_PORT
    service: bool = True
    dry_run: bool = False
    force: bool = False
    payload_dir: Optional[Path] = None
    profile: Optional[str] = None
    modules: Tuple[str, ...] = ()
    package: Optional[dict] = None
    client: Optional[str] = None
    strict: bool = False
    service_user: str = SERVICE_USER
    service_exec: Optional[str] = None
    service_python: Optional[str] = None
    platform: Optional[str] = None  # override para testes


@dataclass
class PipelineResult:
    ok: bool
    mode: str
    root: str
    port: int
    dry_run: bool
    service: dict
    steps: List[dict] = field(default_factory=list)
    module_report: dict = field(default_factory=dict)
    config_path: str = ""
    state_path: str = ""
    messages: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "ok": self.ok, "mode": self.mode, "root": self.root, "port": self.port,
            "dry_run": self.dry_run, "service": dict(self.service),
            "steps": [dict(s) for s in self.steps],
            "module_report": dict(self.module_report),
            "config_path": self.config_path, "state_path": self.state_path,
            "messages": list(self.messages),
        }


# --------------------------------------------------------------------------- #
#  Pipeline de instalação (usado pelos três instaladores)
# --------------------------------------------------------------------------- #
def run_install(request: InstallRequest, on_event: Optional[Callable[[str, dict], None]] = None) -> PipelineResult:
    emit = on_event or (lambda event, payload: None)
    platform_name = request.platform or current_os()
    paths = InstallPaths(Path(request.root))
    steps: List[dict] = []
    messages: List[str] = []

    def step(step_id: str, title: str, status: str, detail: str = "") -> None:
        registro = {"id": step_id, "title": title, "status": status, "detail": detail}
        steps.append(registro)
        emit("step", registro)

    # 1. resolução — nenhuma escrita antes de validar a seleção
    try:
        profile = request.profile or "custom"
        if request.mode == "full":
            resolution = resolve(list(REGISTRY), auto_include=True)
            order = list(resolution.order)
            profile = "completo"
        elif request.mode == "selective":
            if request.package is not None:
                erros = [q for q in verify_package(request.package) if q["severity"] == "erro"]
                if erros:
                    raise InstallError(
                        "descritor rejeitado: "
                        + "; ".join(f"[{q['code']}] {q['message']}" for q in erros)
                    )
                order = list(request.package["install_order"])
                if profile == "custom":
                    profile = request.package.get("profile", "custom")
            else:
                selecao = list(request.modules or ())
                if request.profile:
                    selecao = list(get_profile(request.profile).modules) + selecao
                resolution = resolve(selecao, auto_include=not request.strict)
                order = list(resolution.order)
        else:
            raise InstallError(f"modo de instalação desconhecido: {request.mode!r}")
    except OriModulesError as exc:
        step("resolve", "Resolução dos módulos", "fail", str(exc))
        raise
    step("resolve", "Resolução dos módulos", "ok", f"{len(order)} módulo(s) em ordem topológica")

    # 2. pré-verificações
    required_mb = round(sum(REGISTRY[m].size_mb for m in order) + 256.0, 1)
    relatorio = run_preflight(paths.root, request.port, required_mb=required_mb,
                              service=request.service, platform_name=platform_name)
    if relatorio.blockers:
        detalhe = "; ".join(f"{c.title}: {c.detail}" for c in relatorio.blockers)
        step("preflight", "Pré-verificações", "fail", detalhe)
        raise InstallError("pré-verificação bloqueante falhou: " + detalhe)
    avisos = [c for c in relatorio.checks if c.status == "warn"]
    step("preflight", "Pré-verificações", "warn" if avisos else "ok",
         "; ".join(f"{c.title}: {c.detail}" for c in avisos) if avisos else "requisitos atendidos")

    # 3. diretórios
    if request.dry_run:
        step("directories", "Diretórios de instalação", "skip", f"simulação — seriam criados em {paths.root}")
    else:
        for pasta in (paths.root, paths.modules_dir, paths.app_dir, paths.config_dir,
                      paths.data_dir, paths.logs_dir):
            pasta.mkdir(parents=True, exist_ok=True)
        step("directories", "Diretórios de instalação", "ok", str(paths.root))

    # 4. módulos (com progresso)
    def on_install_event(evento, payload):
        if evento in ("module_start", "module_done", "module_skipped", "module_failed"):
            emit(evento, payload)

    if request.mode == "full":
        rel = installer.install_order(
            order, paths.root, payload_dir=request.payload_dir, dry_run=request.dry_run,
            force=request.force, mode="full", client=request.client, profile="completo",
            on_event=on_install_event,
        )
    elif request.package is not None:
        rel = installer.install_order(
            order, paths.root, payload_dir=request.payload_dir, dry_run=request.dry_run,
            force=request.force, mode="selective", client=request.package["client"]["name"],
            profile=profile, package_hash=request.package["hash"]["value"],
            on_event=on_install_event,
        )
    else:
        rel = installer.install_order(
            order, paths.root, payload_dir=request.payload_dir, dry_run=request.dry_run,
            force=request.force, mode="selective", client=request.client, profile=profile,
            on_event=on_install_event,
        )

    if not rel.ok:
        detalhe = "; ".join(f"{f['id']}: {f['error']}" for f in rel.failed) or "falha na instalação dos módulos"
        step("modules", "Instalação dos módulos", "fail", detalhe)
        return PipelineResult(
            ok=False, mode=request.mode, root=str(paths.root), port=request.port,
            dry_run=request.dry_run,
            service={"requested": bool(request.service), "registered": False,
                     "status": "skipped", "detail": "não executado"},
            steps=steps, module_report=rel.as_dict(), config_path=str(paths.config_file),
            state_path=str(paths.state_file), messages=[detalhe],
        )
    step("modules", "Instalação dos módulos", "ok",
         f"{len(rel.installed)} instalado(s), {len(rel.skipped)} já presente(s)")

    # 5. configuração
    config = {
        "schema": "ori.siem.config/1",
        "service_name": WINDOWS_SERVICE_NAME if platform_name == "windows" else SERVICE_NAME,
        "root": str(paths.root),
        "port": int(request.port),
        "mode": request.mode,
        "profile": profile,
        "client": request.client,
        "installed_at": now_iso(),
        "install_order": list(order),
        "modules": [{"id": m, "version": REGISTRY[m].version} for m in order],
    }
    if request.dry_run:
        step("config", "Configuração", "skip", f"simulação — seria gravada em {paths.config_file}")
    else:
        paths.config_file.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        step("config", "Configuração", "ok", str(paths.config_file))

    # 6. serviço
    service_info = {"requested": bool(request.service), "registered": False,
                    "status": "skipped", "detail": "registro de serviço não solicitado"}
    if request.service:
        if request.dry_run:
            service_info = {"requested": True, "registered": False,
                            "status": "simulated", "detail": "registro do serviço simulado"}
        elif platform_name == "linux":
            from . import linux as linux_module
            service_info = linux_module.install_service(paths, request)
        elif platform_name == "windows":
            from . import windows as windows_module
            service_info = windows_module.install_service(paths, request)
        else:
            service_info = {"requested": True, "registered": False,
                            "status": "unsupported", "detail": f"plataforma não suportada: {platform_name}"}
        status_servico = service_info.get("status")
        status_step = "ok" if status_servico in ("registered", "simulated") else (
            "fail" if status_servico == "failed" else "warn")
        step("service", "Registro do serviço", status_step, service_info.get("detail", ""))
        if status_servico in ("denied", "unsupported"):
            messages.append("Serviço não registrado: " + service_info.get("detail", ""))
    else:
        step("service", "Registro do serviço", "skip", "não solicitado")

    ok = bool(rel.ok) and service_info.get("status") != "failed"
    if ok:
        step("finish", "Conclusão", "ok", f"{len(order)} módulo(s) em {paths.root}")
    else:
        step("finish", "Conclusão", "fail", "falha ao registrar o serviço")
        messages.append("Falha ao registrar o serviço: " + str(service_info.get("detail", "")))

    return PipelineResult(
        ok=ok, mode=request.mode, root=str(paths.root), port=request.port,
        dry_run=request.dry_run, service=service_info, steps=steps,
        module_report=rel.as_dict(), config_path=str(paths.config_file),
        state_path=str(paths.state_file), messages=messages,
    )


# --------------------------------------------------------------------------- #
#  Desinstalação (preserva dados por padrão)
# --------------------------------------------------------------------------- #
def uninstall(root, purge: bool = False, service: bool = True, dry_run: bool = False,
              platform_name: Optional[str] = None) -> dict:
    paths = InstallPaths(Path(root))
    plat = platform_name or current_os()
    resultado = {"ok": True, "root": str(paths.root), "purge": bool(purge),
                 "steps": [], "preserved": []}

    if not paths.root.exists():
        raise InstallError(f"pasta de instalação não encontrada: {paths.root}")

    if service:
        if plat == "linux":
            from . import linux as mod
            svc = mod.uninstall_service(dry_run=dry_run)
        elif plat == "windows":
            from . import windows as mod
            svc = mod.uninstall_service(paths, dry_run=dry_run)
        else:
            svc = {"status": "unsupported", "detail": f"plataforma não suportada: {plat}"}
        resultado["steps"].append({"id": "service", "title": "Remoção do serviço",
                                   "status": svc.get("status", ""), "detail": svc.get("detail", "")})
        if svc.get("status") == "denied":
            resultado["ok"] = False

    if dry_run:
        resultado["steps"].append({"id": "files", "title": "Remoção de arquivos",
                                   "status": "simulated", "detail": "simulação: nada foi removido"})
        return resultado

    if purge:
        shutil.rmtree(paths.root)
        resultado["steps"].append({"id": "files", "title": "Remoção de arquivos",
                                   "status": "ok", "detail": f"pasta removida: {paths.root}"})
        return resultado

    for pasta in (paths.modules_dir, paths.app_dir):
        if pasta.exists():
            shutil.rmtree(pasta)
    for arquivo in (paths.state_file, paths.root / "uninstall.ps1", paths.root / "uninstall.cmd"):
        if arquivo.exists():
            arquivo.unlink()
    resultado["preserved"] = [str(p) for p in (paths.data_dir, paths.config_dir, paths.logs_dir) if p.exists()]
    resultado["steps"].append({"id": "files", "title": "Remoção de arquivos",
                               "status": "ok", "detail": "programa removido; dados preservados"})
    return resultado


# --------------------------------------------------------------------------- #
#  Jobs (progresso assíncrono do assistente gráfico)
# --------------------------------------------------------------------------- #
class JobStore:
    MAX_LOG = 4000

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._jobs: Dict[str, dict] = {}

    def create(self, kind: str, title: str, summary: Optional[dict] = None) -> dict:
        with self._lock:
            job_id = uuid.uuid4().hex[:12]
            self._jobs[job_id] = {
                "id": job_id, "kind": kind, "title": title,
                "summary": dict(summary or {}), "status": "running",
                "created_at": now_iso(), "finished_at": None,
                "steps": [], "log": [], "result": None, "error": None,
                "cancelled": False, "_cancel": False,
            }
            return self.snapshot(job_id)

    def snapshot(self, job_id: str) -> Optional[dict]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            copia = {k: v for k, v in job.items() if not k.startswith("_")}
            copia["steps"] = [dict(s) for s in job["steps"]]
            copia["log"] = list(job["log"])
            return copia

    def add_step(self, job_id: str, step_id: str, title: str, status: str, detail: str = "") -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            for existente in job["steps"]:
                if existente["id"] == step_id:
                    existente.update({"title": title, "status": status, "detail": detail})
                    return
            job["steps"].append({"id": step_id, "title": title, "status": status, "detail": detail})

    def log(self, job_id: str, line: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job["log"].append(f"{now_iso()} {line}")
            if len(job["log"]) > self.MAX_LOG:
                del job["log"][: len(job["log"]) - self.MAX_LOG]

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] != "running":
                return False
            job["_cancel"] = True
            return True

    def is_cancelled(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            return bool(job and job.get("_cancel"))

    def finish(self, job_id: str, ok: bool, result: Optional[dict] = None,
               error: Optional[str] = None, cancelled: bool = False) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job["finished_at"] = now_iso()
            job["result"] = result
            job["error"] = error
            job["cancelled"] = bool(cancelled)
            job["status"] = "cancelled" if cancelled else ("ok" if ok else "failed")


# --------------------------------------------------------------------------- #
#  Apoio à CLI (compartilhado por full.py, selective.py e silent.py)
# --------------------------------------------------------------------------- #
def split_modules(valores) -> list:
    saida = []
    for valor in valores or ():
        saida.extend(parte.strip() for parte in str(valor).split(",") if parte.strip())
    return saida


def add_install_arguments(parser, with_selection: bool = True) -> None:
    parser.add_argument("--root", default=None, help="pasta de instalação")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="porta do ORI SIEM")
    parser.add_argument("--payload-dir", default=None, help="pasta com <modulo>.tar.gz")
    parser.add_argument("--no-service", action="store_true", help="não registrar serviço")
    parser.add_argument("--service-user", default=SERVICE_USER, help="usuário do serviço (Linux)")
    parser.add_argument("--service-exec", default=None, help="executável do serviço (Linux)")
    parser.add_argument("--dry-run", action="store_true", help="simula sem gravar nada")
    parser.add_argument("--force", action="store_true", help="reinstala mesmo na versão atual")
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    parser.add_argument("--yes", action="store_true", help="modo não interativo (silencioso)")
    if with_selection:
        parser.add_argument("--profile", default=None, help="perfil pronto")
        parser.add_argument("--modules", nargs="*", default=None, help="módulos (ids ou lista com vírgulas)")
        parser.add_argument("--package", default=None, help="descritor JSON do pacote do cliente")
        parser.add_argument("--client", default=None, help="nome do cliente")
        parser.add_argument("--strict", action="store_true", help="bloqueia dependências ausentes")


def load_package_file(caminho) -> dict:
    try:
        dados = json.loads(Path(caminho).read_text(encoding="utf-8"))
    except OSError as exc:
        raise InstallError(f"não foi possível ler o descritor: {caminho} ({exc})") from exc
    except json.JSONDecodeError as exc:
        raise InstallError(f"descritor inválido (JSON): {exc}") from exc
    if not isinstance(dados, dict):
        raise InstallError("descritor inválido: esperado objeto JSON")
    return dados


def request_from_args(args, mode: str) -> InstallRequest:
    raiz = Path(args.root) if args.root else default_root()
    pacote = load_package_file(args.package) if getattr(args, "package", None) else None
    return InstallRequest(
        mode=mode,
        root=raiz,
        port=int(args.port),
        service=not args.no_service,
        dry_run=bool(args.dry_run),
        force=bool(args.force),
        payload_dir=Path(args.payload_dir) if getattr(args, "payload_dir", None) else None,
        profile=getattr(args, "profile", None),
        modules=tuple(split_modules(getattr(args, "modules", None))),
        package=pacote,
        client=getattr(args, "client", None) or (pacote["client"]["name"] if pacote else None),
        strict=bool(getattr(args, "strict", False)),
        service_user=getattr(args, "service_user", SERVICE_USER),
        service_exec=getattr(args, "service_exec", None),
    )


def run_cli(args, mode: str) -> int:
    """Executa o pipeline em modo texto/JSON. Exit: 0 ok | 2 seleção/pré-verificação | 3 falha."""
    try:
        request = request_from_args(args, mode)
    except OriModulesError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2

    def on_event(event, payload):
        if args.json:
            return
        if event == "step":
            print(f"[{payload['status']:<9}] {payload['title']}: {payload.get('detail', '')}")
        elif event == "module_done":
            print(f"  + {payload['id']} [{payload['status']}]")
        elif event == "module_skipped":
            print(f"  = {payload['id']} (já instalado)")
        elif event == "module_failed":
            print(f"  ! {payload['id']}: {payload['error']}")

    try:
        resultado = run_install(request, on_event=on_event)
    except OriModulesError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"ERRO: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(resultado.as_dict(), indent=2, ensure_ascii=False))
    else:
        print("Instalação concluída." if resultado.ok else "Instalação com falha.")
        for mensagem in resultado.messages:
            print(f"AVISO: {mensagem}")
    return 0 if resultado.ok else 3