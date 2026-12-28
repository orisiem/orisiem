"""(b) Pré-verificações de instalação do ORI SIEM (Linux e Windows, stdlib)."""
from __future__ import annotations

import os
import platform
import shutil
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

MIN_DISK_MB = 1024
MIN_PYTHON = (3, 10)
DEFAULT_PORT = 8443
SERVICE_USER = "ori"
SUPPORTED_OS = ("linux", "windows")


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    status: str          # ok | warn | fail | skip
    detail: str
    blocking: bool = False

    def as_dict(self) -> dict:
        return {
            "id": self.id, "title": self.title, "status": self.status,
            "detail": self.detail, "blocking": self.blocking,
        }


@dataclass
class PreflightReport:
    os_name: str
    os_version: str
    python_version: str
    hostname: str
    checks: List[Check]

    @property
    def ok(self) -> bool:
        return not any(c.blocking and c.status == "fail" for c in self.checks)

    @property
    def blockers(self) -> List[Check]:
        return [c for c in self.checks if c.blocking and c.status == "fail"]

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "python_version": self.python_version,
            "hostname": self.hostname,
            "checks": [c.as_dict() for c in self.checks],
            "blockers": [c.as_dict() for c in self.blockers],
        }


def current_os() -> str:
    sistema = platform.system().lower()
    if sistema.startswith("linux"):
        return "linux"
    if sistema.startswith("windows"):
        return "windows"
    return sistema or "desconhecido"


def os_release_text() -> str:
    if current_os() == "linux":
        caminho = Path("/etc/os-release")
        if caminho.is_file():
            for linha in caminho.read_text(encoding="utf-8", errors="replace").splitlines():
                if linha.startswith("PRETTY_NAME="):
                    return linha.split("=", 1)[1].strip().strip('"')
    return platform.platform()


def is_admin() -> bool:
    if current_os() == "windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except AttributeError:
        return False


def _existing_ancestor(caminho: Path) -> Path:
    atual = caminho
    while not atual.exists() and atual.parent != atual:
        atual = atual.parent
    return atual


def check_os(platform_name: Optional[str] = None) -> Check:
    plat = platform_name or current_os()
    if plat in SUPPORTED_OS:
        return Check("os", "Sistema operacional", "ok", f"{plat} — {os_release_text() if plat == current_os() else plat}")
    return Check("os", "Sistema operacional", "fail",
                 f"sistema não suportado: {plat} (suportados: Linux e Windows Server)", blocking=True)


def check_python() -> Check:
    versao = sys.version_info
    texto = platform.python_version()
    if (versao.major, versao.minor) >= MIN_PYTHON:
        return Check("python", "Python", "ok", f"Python {texto}")
    return Check("python", "Python", "fail",
                 f"Python {texto} é inferior ao mínimo {MIN_PYTHON[0]}.{MIN_PYTHON[1]}", blocking=True)


def check_privileges(service: bool = True) -> Check:
    if is_admin():
        return Check("privileges", "Privilégios", "ok", "executando com privilégios de administrador/root")
    if service:
        return Check("privileges", "Privilégios", "warn",
                     "sem privilégios de administrador/root: o registro do serviço pode falhar; "
                     "execute como root (Linux) ou Administrador (Windows) para registrar o serviço")
    return Check("privileges", "Privilégios", "warn",
                 "sem privilégios de administrador/root: a escrita em pastas do sistema pode falhar")


def check_disk(root, required_mb: float = 0.0) -> Check:
    base = _existing_ancestor(Path(root))
    try:
        uso = shutil.disk_usage(str(base))
    except OSError as exc:
        return Check("disk", "Espaço em disco", "warn", f"não foi possível medir {base}: {exc}")
    livre_mb = uso.free / (1024 * 1024)
    minimo = max(float(required_mb), float(MIN_DISK_MB))
    detalhe = f"{livre_mb:,.0f} MB livres em {base}; necessário ~{minimo:,.0f} MB".replace(",", ".")
    if livre_mb < minimo:
        return Check("disk", "Espaço em disco", "fail", detalhe, blocking=True)
    if livre_mb < minimo * 1.5:
        return Check("disk", "Espaço em disco", "warn", detalhe)
    return Check("disk", "Espaço em disco", "ok", detalhe)


def check_port(port, host: str = "") -> Check:
    try:
        numero = int(port)
    except (TypeError, ValueError):
        return Check("port", "Porta", "fail", f"porta inválida: {port!r}", blocking=True)
    if not 1 <= numero <= 65535:
        return Check("port", "Porta", "fail", f"porta fora do intervalo 1–65535: {numero}", blocking=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host or "0.0.0.0", numero))
    except OSError as exc:
        return Check("port", "Porta", "fail",
                     f"porta {numero} ocupada ou sem permissão de uso: {exc}", blocking=True)
    finally:
        sock.close()
    return Check("port", "Porta", "ok", f"porta {numero} livre")


def check_writable(root) -> Check:
    base = _existing_ancestor(Path(root))
    if os.access(str(base), os.W_OK):
        return Check("writable", "Pasta de instalação", "ok", f"{base} gravável")
    return Check("writable", "Pasta de instalação", "fail",
                 f"sem permissão de escrita em {base}", blocking=True)


def check_systemd() -> Check:
    if shutil.which("systemctl") and Path("/run/systemd/system").is_dir():
        return Check("systemd", "systemd", "ok", "systemd disponível")
    return Check("systemd", "systemd", "warn",
                 "systemd não detectado: o serviço não será registrado automaticamente")


def check_windows_tools() -> Check:
    faltando = [nome for nome in ("sc.exe", "powershell.exe") if not shutil.which(nome)]
    if not faltando:
        return Check("win_tools", "Ferramentas do Windows", "ok", "sc.exe e powershell.exe disponíveis")
    return Check("win_tools", "Ferramentas do Windows", "warn",
                 "ferramenta(s) ausente(s): " + ", ".join(faltando))


def run_preflight(root, port=DEFAULT_PORT, required_mb: float = 0.0,
                  service: bool = True, platform_name: Optional[str] = None) -> PreflightReport:
    plat = platform_name or current_os()
    checks = [
        check_os(plat),
        check_python(),
        check_privileges(service=service),
        check_disk(root, required_mb),
        check_port(port),
        check_writable(root),
    ]
    if plat == "linux":
        checks.append(check_systemd())
    elif plat == "windows":
        checks.append(check_windows_tools())
    return PreflightReport(
        os_name=plat,
        os_version=os_release_text() if plat == current_os() else f"{plat} (simulado)",
        python_version=platform.python_version(),
        hostname=socket.gethostname(),
        checks=checks,
    )