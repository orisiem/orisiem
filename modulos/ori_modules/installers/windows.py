"""(d) Windows Server: PowerShell nativo, Serviço do Windows, atalhos e desinstalador."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Optional, Tuple

from ..preflight import is_admin
from .common import (
    SERVICE_DESCRIPTION,
    SERVICE_DISPLAY,
    WINDOWS_SERVICE_NAME,
    InstallPaths,
    InstallRequest,
)

WIN_SERVICE_NAME = WINDOWS_SERVICE_NAME


def service_host_source() -> str:
    return Path(__file__).with_name("win_service_host.py").read_text(encoding="utf-8")


def _powershell(script: Path) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
            capture_output=True, text=True, timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return proc.returncode == 0, ((proc.stdout or "") + (proc.stderr or ""))


def build_launcher_cmd(paths: InstallPaths, request: InstallRequest,
                       python_exe: Optional[str] = None) -> str:
    root = str(paths.root)
    py = python_exe or sys.executable
    linhas = [
        "@echo off",
        "setlocal",
        f'set "ORI_ROOT={root}"',
        f'set "ORI_PORT={int(request.port)}"',
        r'if exist "%ORI_ROOT%\app\ori-siem.exe" (',
        r'  "%ORI_ROOT%\app\ori-siem.exe"',
        "  exit /b %ERRORLEVEL%",
        ")",
        r'if exist "%ORI_ROOT%\app\ori-siem-service.py" (',
        f'  "{py}" "%ORI_ROOT%\\app\\ori-siem-service.py"',
        "  exit /b %ERRORLEVEL%",
        ")",
        f'"{py}" -m ori_service',
        "exit /b %ERRORLEVEL%",
        "",
    ]
    return "\r\n".join(linhas)


def build_install_service_ps1(paths: InstallPaths, request: InstallRequest, python_exe: str) -> str:
    root = str(paths.root)
    host_script = str(paths.app_dir / "ori-service-host.py")
    log_file = str(paths.logs_dir / "service.log")
    launcher = str(paths.app_dir / "ori-siem.cmd")
    bin_path = f'"{python_exe}" "{host_script}" --root "{root}" --log "{log_file}" -- "{launcher}"'
    return "\r\n".join([
        "# Gerado pelo ORI MÓDULOS — registro do Serviço do Windows do ORI SIEM.",
        "$ErrorActionPreference = 'Stop'",
        f"$serviceName = '{WIN_SERVICE_NAME}'",
        f"$binPath = '{bin_path}'",
        "$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue",
        "if ($existing) {",
        "  if ($existing.Status -ne 'Stopped') { Stop-Service -Name $serviceName -Force }",
        "  & sc.exe delete $serviceName | Out-Null",
        "  Start-Sleep -Seconds 2",
        "}",
        "New-Service -Name $serviceName -BinaryPathName $binPath -DisplayName 'ORI SIEM' `",
        f"  -Description '{SERVICE_DESCRIPTION}' -StartupType Automatic | Out-Null",
        "Start-Service -Name $serviceName",
        "$svc = Get-Service -Name $serviceName",
        "Write-Output ('service=' + $svc.Status)",
        "",
    ])


def build_uninstall_ps1(paths: InstallPaths) -> str:
    root = str(paths.root)
    return "\r\n".join([
        "# Gerado pelo ORI MÓDULOS — desinstalador do ORI SIEM (Windows).",
        "# Uso: powershell -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1 [-Purge]",
        "#   sem parametro: remove programa e servico, preservando data/, config/ e logs/",
        "#   -Purge: remove tambem a pasta de instalacao inteira (inclui dados)",
        "param([switch]$Purge)",
        "$ErrorActionPreference = 'Continue'",
        f"$serviceName = '{WIN_SERVICE_NAME}'",
        f"$root = '{root}'",
        "$svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue",
        "if ($svc) {",
        "  if ($svc.Status -ne 'Stopped') { Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue }",
        "  & sc.exe delete $serviceName | Out-Null",
        "  Start-Sleep -Seconds 2",
        "}",
        "foreach ($item in @('modules', 'app')) {",
        "  $alvo = Join-Path $root $item",
        "  if (Test-Path $alvo) { Remove-Item -Recurse -Force $alvo -ErrorAction SilentlyContinue }",
        "}",
        "Remove-Item -Force (Join-Path $root 'ori-install-state.json') -ErrorAction SilentlyContinue",
        "$atalhos = @(",
        "  (Join-Path $env:ProgramData 'Microsoft\\Windows\\Start Menu\\Programs\\ORI SIEM.lnk'),",
        "  (Join-Path $env:ProgramData 'Microsoft\\Windows\\Start Menu\\Programs\\Desinstalar ORI SIEM.lnk'),",
        "  (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'ORI SIEM.lnk')",
        ")",
        "foreach ($lnk in $atalhos) { if ($lnk -and (Test-Path $lnk)) { Remove-Item -Force $lnk -ErrorAction SilentlyContinue } }",
        "if ($Purge) {",
        "  Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue",
        "  Write-Output 'purge=done'",
        "} else {",
        "  Write-Output ('preserved=' + (Join-Path $root 'data'))",
        "}",
        "",
    ])


def build_uninstall_cmd() -> str:
    return "\r\n".join([
        "@echo off",
        "setlocal",
        'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*',
        "exit /b %ERRORLEVEL%",
        "",
    ])


def build_shortcut_ps1(paths: InstallPaths) -> str:
    root = str(paths.root)
    alvo = str(paths.app_dir / "ori-siem.cmd")
    desinst = str(paths.root / "uninstall.cmd")
    return "\r\n".join([
        "# Gerado pelo ORI MÓDULOS — atalhos do ORI SIEM (Menu Iniciar e Desktop).",
        "$ErrorActionPreference = 'Stop'",
        "$shell = New-Object -ComObject WScript.Shell",
        "$programs = Join-Path $env:ProgramData 'Microsoft\\Windows\\Start Menu\\Programs'",
        "$atalho = $shell.CreateShortcut((Join-Path $programs 'ORI SIEM.lnk'))",
        f"$atalho.TargetPath = '{alvo}'",
        f"$atalho.WorkingDirectory = '{root}'",
        "$atalho.Description = 'ORI SIEM'",
        "$atalho.Save()",
        "$desinst = $shell.CreateShortcut((Join-Path $programs 'Desinstalar ORI SIEM.lnk'))",
        f"$desinst.TargetPath = '{desinst}'",
        f"$desinst.WorkingDirectory = '{root}'",
        "$desinst.Description = 'Desinstalar ORI SIEM (preserva dados)'",
        "$desinst.Save()",
        "$desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')",
        "if ($desktop) {",
        "  $d = $shell.CreateShortcut((Join-Path $desktop 'ORI SIEM.lnk'))",
        f"  $d.TargetPath = '{alvo}'",
        f"  $d.WorkingDirectory = '{root}'",
        "  $d.Save()",
        "}",
        "",
    ])


def install_service(paths: InstallPaths, request: InstallRequest, dry_run: bool = False) -> dict:
    python_exe = request.service_python or sys.executable
    arquivos = {
        paths.app_dir / "ori-service-host.py": service_host_source(),
        paths.app_dir / "ori-siem.cmd": build_launcher_cmd(paths, request, python_exe),
        paths.app_dir / "install-service.ps1": build_install_service_ps1(paths, request, python_exe),
        paths.app_dir / "shortcuts.ps1": build_shortcut_ps1(paths),
        paths.root / "uninstall.ps1": build_uninstall_ps1(paths),
        paths.root / "uninstall.cmd": build_uninstall_cmd(),
    }
    if dry_run:
        return {"registered": False, "status": "simulated",
                "detail": "PowerShell/New-Service: registro simulado",
                "files": [str(p) for p in arquivos]}
    if not is_admin():
        return {"registered": False, "status": "denied",
                "detail": "requer privilégios de Administrador para registrar o Serviço do Windows",
                "files": [str(p) for p in arquivos]}
    for caminho, conteudo in arquivos.items():
        caminho.parent.mkdir(parents=True, exist_ok=True)
        caminho.write_text(conteudo, encoding="utf-8")
    ok, saida = _powershell(paths.app_dir / "install-service.ps1")
    _powershell(paths.app_dir / "shortcuts.ps1")
    estado = service_status()
    return {"registered": ok, "status": "registered" if ok else "failed",
            "detail": ("serviço registrado e iniciado" if ok else f"falha: {saida.strip()[:300]}"),
            "files": [str(p) for p in arquivos], "active": estado.get("state")}


def service_status(service_name: str = WIN_SERVICE_NAME) -> dict:
    try:
        proc = subprocess.run(["sc.exe", "query", service_name], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"state": "unknown", "ok": False, "detail": str(exc)}
    texto = (proc.stdout or "") + (proc.stderr or "")
    estado = "unknown"
    for linha in texto.splitlines():
        if "STATE" in linha.upper() and ":" in linha:
            estado = linha.split(":")[-1].strip()
            break
    return {"state": estado, "ok": proc.returncode == 0, "detail": texto.strip()[:300]}


def uninstall_service(paths: InstallPaths, dry_run: bool = False) -> dict:
    ps1 = paths.root / "uninstall.ps1"
    if dry_run:
        return {"status": "simulated",
                "detail": "PowerShell: parar e remover o serviço ORISiem (dados preservados)",
                "script": str(ps1)}
    if not is_admin():
        return {"status": "denied", "detail": "requer privilégios de Administrador para remover o Serviço do Windows"}
    if ps1.is_file():
        ok, saida = _powershell(ps1)
        return {"status": "removed" if ok else "failed", "detail": saida.strip()[:300], "script": str(ps1)}
    try:
        proc = subprocess.run(["sc.exe", "delete", WIN_SERVICE_NAME], capture_output=True, text=True, timeout=30)
        return {"status": "removed" if proc.returncode == 0 else "failed",
                "detail": ((proc.stdout or "") + (proc.stderr or "")).strip()[:300]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "failed", "detail": str(exc)}