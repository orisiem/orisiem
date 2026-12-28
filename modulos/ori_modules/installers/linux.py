"""(c) Integração Linux: unidade systemd, launcher, hook no install.sh, desinstalação."""
from __future__ import annotations

import shlex
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from ..preflight import is_admin
from .common import (
    SERVICE_DISPLAY,
    SERVICE_NAME,
    SERVICE_USER,
    InstallPaths,
    InstallRequest,
)

SYSTEMD_DIR = "/etc/systemd/system"
HOOK_BEGIN = "# >>> ori-modules installer hook >>>"
HOOK_END = "# <<< ori-modules installer hook <<<"


def _run(comando: List[str]) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(comando, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return proc.returncode == 0, ((proc.stdout or "") + (proc.stderr or ""))


def _user_exists(usuario: str) -> bool:
    ok, _ = _run(["id", "-u", usuario])
    return ok


def _create_user(usuario: str) -> bool:
    ok, _ = _run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", usuario])
    return ok


def build_unit_text(paths: InstallPaths, request: InstallRequest,
                    service_user: Optional[str] = None, user_exists: bool = True) -> str:
    root = str(paths.root)
    usuario = service_user or request.service_user or SERVICE_USER
    linhas = [
        "[Unit]",
        f"Description={SERVICE_DISPLAY} — servidor ORI SIEM",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
    ]
    if user_exists:
        linhas += [f"User={usuario}", f"Group={usuario}"]
    linhas += [
        f"WorkingDirectory={root}",
        f"Environment=ORI_ROOT={root}",
        f"Environment=ORI_PORT={int(request.port)}",
        f"ExecStart={paths.app_dir / 'ori-siem-service.sh'}",
        "Restart=on-failure",
        "RestartSec=5",
        "LimitNOFILE=65536",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(linhas)


def build_launcher_text(paths: InstallPaths, request: InstallRequest) -> str:
    root = str(paths.root)
    linhas = [
        "#!/usr/bin/env bash",
        "# Gerado pelo ORI MÓDULOS — launcher do serviço ORI SIEM.",
        "set -euo pipefail",
        f'ROOT="${{ORI_ROOT:-{root}}}"',
        f'PORT="${{ORI_PORT:-{int(request.port)}}}"',
        'export ORI_ROOT="$ROOT"',
        'export ORI_PORT="$PORT"',
        'cd "$ROOT"',
    ]
    if request.service_exec:
        alvo = shlex.quote(str(request.service_exec))
        linhas.append(f'if [ -x {alvo} ]; then exec {alvo}; fi')
    linhas += [
        'if [ -x "$ROOT/app/ori-siem" ]; then exec "$ROOT/app/ori-siem"; fi',
        'if [ -f "$ROOT/app/ori-siem-service.py" ]; then exec "${ORI_PYTHON:-python3}" "$ROOT/app/ori-siem-service.py"; fi',
        'exec "${ORI_PYTHON:-python3}" -m ori_service',
        "",
    ]
    return "\n".join(linhas)


def install_service(paths: InstallPaths, request: InstallRequest, dry_run: bool = False) -> dict:
    unit_path = Path(SYSTEMD_DIR) / f"{SERVICE_NAME}.service"
    launcher_path = paths.app_dir / "ori-siem-service.sh"
    comandos = ["systemctl daemon-reload", f"systemctl enable --now {SERVICE_NAME}.service"]

    if dry_run:
        return {"registered": False, "status": "simulated",
                "detail": "systemd: " + "; ".join(comandos),
                "unit": str(unit_path), "launcher": str(launcher_path), "commands": comandos}
    if not is_admin():
        return {"registered": False, "status": "denied",
                "detail": "requer root para gravar a unidade systemd e registrar o serviço",
                "unit": str(unit_path)}
    if not shutil.which("systemctl"):
        return {"registered": False, "status": "unsupported",
                "detail": "systemctl não encontrado: systemd ausente neste sistema",
                "unit": str(unit_path)}

    usuario = request.service_user or SERVICE_USER
    usuario_existe = _user_exists(usuario)
    if not usuario_existe:
        _create_user(usuario)
        usuario_existe = _user_exists(usuario)

    launcher_path.parent.mkdir(parents=True, exist_ok=True)
    launcher_path.write_text(build_launcher_text(paths, request), encoding="utf-8")
    launcher_path.chmod(0o755)

    unit_path.parent.mkdir(parents=True, exist_ok=True)
    unit_path.write_text(build_unit_text(paths, request, usuario, usuario_existe), encoding="utf-8")

    ok1, saida1 = _run(["systemctl", "daemon-reload"])
    ok2, saida2 = _run(["systemctl", "enable", "--now", f"{SERVICE_NAME}.service"])
    registrado = ok1 and ok2
    estado = service_status()
    detalhe = ("unidade systemd registrada e iniciada" if registrado
               else f"falha ao registrar: {(saida1 or saida2).strip()[:300]}")
    if registrado and not usuario_existe:
        detalhe += " (usuário de serviço não pôde ser criado; unidade sem User=)"
    return {"registered": registrado, "status": "registered" if registrado else "failed",
            "detail": detalhe, "unit": str(unit_path), "launcher": str(launcher_path),
            "active": estado.get("active")}


def service_status(service_name: str = SERVICE_NAME) -> dict:
    ok, saida = _run(["systemctl", "is-active", f"{service_name}.service"])
    estado = saida.strip().splitlines()[0] if saida.strip() else "unknown"
    return {"active": estado, "ok": ok}


def uninstall_service(service_name: str = SERVICE_NAME, dry_run: bool = False) -> dict:
    unit_path = Path(SYSTEMD_DIR) / f"{service_name}.service"
    comandos = [f"systemctl disable --now {service_name}.service", "systemctl daemon-reload"]
    if dry_run:
        return {"status": "simulated", "detail": "systemd: " + "; ".join(comandos),
                "unit": str(unit_path), "commands": comandos}
    if not is_admin():
        return {"status": "denied", "detail": "requer root para remover o serviço systemd",
                "unit": str(unit_path)}
    if not shutil.which("systemctl"):
        return {"status": "unsupported", "detail": "systemctl não encontrado", "unit": str(unit_path)}
    _run(["systemctl", "disable", "--now", f"{service_name}.service"])
    if unit_path.exists():
        unit_path.unlink()
    _run(["systemctl", "daemon-reload"])
    return {"status": "removed", "detail": f"serviço {service_name} removido", "unit": str(unit_path)}


# ------------------------------ hook no install.sh ------------------------------ #
def detect_install_sh(root) -> Optional[Path]:
    for candidato in (Path(root) / "install.sh", Path(root) / "deploy" / "install.sh",
                      Path(root) / "scripts" / "install.sh"):
        if candidato.is_file():
            return candidato
    return None


def build_install_sh_snippet(root, port, profile: str = "essencial", mode: str = "selective",
                             modules=None) -> str:
    modulos = ""
    if modules:
        modulos = " --modules " + " ".join(shlex.quote(str(m)) for m in modules)
    perfil = f" --profile {shlex.quote(profile)}" if profile else ""
    return "\n".join([
        HOOK_BEGIN,
        "# Bloco gerado pelo ORI MÓDULOS — instalação modular do ORI SIEM.",
        "# Preserva a instalação completa do install.sh: instala/atualiza apenas",
        "# os módulos do pacote selecionado, em ordem topológica.",
        'ORI_MODULES_PYTHON="${ORI_MODULES_PYTHON:-python3}"',
        'if "$ORI_MODULES_PYTHON" -c "import ori_modules" >/dev/null 2>&1; then',
        f'  "$ORI_MODULES_PYTHON" -m ori_modules.installers.silent install --mode {mode}{perfil}{modulos} \\',
        f'    --root {shlex.quote(str(root))} --port {int(port)} --yes || \\',
        '    echo "[ori] instalação modular falhou (código $?)" >&2',
        "else",
        '  echo "[ori] pacote ori_modules não encontrado; etapa modular ignorada" >&2',
        "fi",
        HOOK_END,
    ]) + "\n"


def ensure_install_sh_hook(install_sh, snippet: str) -> dict:
    """Anexa ou atualiza (idempotente) o bloco modular dentro do install.sh existente."""
    caminho = Path(install_sh)
    texto = caminho.read_text(encoding="utf-8") if caminho.is_file() else "#!/usr/bin/env bash\n"
    bloco = snippet if snippet.endswith("\n") else snippet + "\n"
    inicio = texto.find(HOOK_BEGIN)
    fim = texto.find(HOOK_END)
    if inicio != -1 and fim != -1 and fim > inicio:
        resto = texto[fim + len(HOOK_END):].lstrip("\n")
        texto = texto[:inicio] + bloco + resto
        acao = "updated"
    else:
        if texto and not texto.endswith("\n"):
            texto += "\n"
        texto += "\n" + bloco
        acao = "appended"
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(texto, encoding="utf-8")
    try:
        caminho.chmod(caminho.stat().st_mode | 0o111)
    except OSError:
        pass
    return {"path": str(caminho), "action": acao}