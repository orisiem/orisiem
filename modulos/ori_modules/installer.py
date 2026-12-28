"""(f) Instalação seletiva por descritor e instalação completa (legada).

- install_from_package(): consome um descritor por cliente, verifica o hash
  e instala na ordem gravada. Idempotente por (id, versão).
- install_full(): instala todos os módulos do catálogo — mesma rota de antes,
  agora com ordem determinística. Não depende de descritor.
- Payload real de um módulo: <payload_dir>/<id>.tar.gz. Sem payload, o módulo
  é registrado como 'registered_without_payload' (nada é inventado).
- Extração de payload é protegida: rejeita caminho absoluto, '..' e links.
- Estado gravado em <root>/ori-install-state.json.
"""
from __future__ import annotations

import json
import os
import shutil
import tarfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .errors import InstallError, PackageError
from .manifest import ModuleManifest
from .packaging import verify_package
from .registry import REGISTRY
from .resolver import resolve

STATE_SCHEMA = "ori.siem.install-state/1"
STATE_FILENAME = "ori-install-state.json"


@dataclass
class InstallReport:
    mode: str
    dry_run: bool
    client: Optional[str]
    package_hash: Optional[str]
    order: tuple
    installed: List[dict] = field(default_factory=list)
    skipped: List[dict] = field(default_factory=list)
    failed: List[dict] = field(default_factory=list)
    state_path: str = ""
    ok: bool = True
    messages: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "mode": self.mode,
            "dry_run": self.dry_run,
            "client": self.client,
            "package_hash": self.package_hash,
            "order": list(self.order),
            "installed": self.installed,
            "skipped": self.skipped,
            "failed": self.failed,
            "state_path": self.state_path,
            "ok": self.ok,
            "messages": self.messages,
        }


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _read_package(package) -> dict:
    if isinstance(package, dict):
        return package
    caminho = Path(package)
    if not caminho.is_file():
        raise PackageError(f"descritor de pacote não encontrado: {caminho}")
    try:
        return json.loads(caminho.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PackageError(f"descritor de pacote inválido (JSON): {exc}") from exc


def load_state(root) -> Optional[dict]:
    caminho = Path(root) / STATE_FILENAME
    if not caminho.is_file():
        return None
    try:
        return json.loads(caminho.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InstallError(f"estado de instalação corrompido em {caminho}: {exc}") from exc


def save_state(root, state: dict) -> Path:
    caminho = Path(root) / STATE_FILENAME
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(
        json.dumps(state, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return caminho


def _safe_extract(archive: Path, dest: Path) -> None:
    """Extrai tar.gz rejeitando travessia de caminho e links simbólicos."""
    destino = dest.resolve()
    try:
        with tarfile.open(archive, "r:gz") as tar:
            for membro in tar.getmembers():
                if membro.issym() or membro.islnk():
                    raise InstallError(
                        f"payload rejeitado: link não permitido ({membro.name})"
                    )
                alvo = (destino / membro.name).resolve()
                if alvo != destino and not str(alvo).startswith(str(destino) + os.sep):
                    raise InstallError(
                        f"payload rejeitado: caminho fora do destino ({membro.name})"
                    )
            try:
                tar.extractall(path=destino, filter="data")
            except TypeError:  # Python < 3.12
                tar.extractall(path=destino)
    except tarfile.TarError as exc:
        raise InstallError(f"payload corrompido: {archive.name} ({exc})") from exc


def _materialize_module(
    manifest: ModuleManifest,
    root: Path,
    payload_root: Optional[Path],
    force: bool,
) -> str:
    destino = root / "modules" / manifest.id
    if destino.exists() and force:
        shutil.rmtree(destino)
    destino.mkdir(parents=True, exist_ok=True)

    payload = None
    if payload_root is not None:
        candidato = payload_root / f"{manifest.id}.tar.gz"
        if candidato.is_file():
            payload = candidato

    status = "registered_without_payload"
    if payload is not None:
        _safe_extract(payload, destino)
        status = "installed"

    (destino / "module.json").write_text(
        json.dumps(manifest.to_dict(), indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return status


def _run_install(
    order,
    registry,
    root,
    payload_dir,
    dry_run,
    force,
    mode,
    client,
    profile,
    package_hash,
    extra_messages,
    on_event=None,
) -> InstallReport:
    def emit(event, **payload):
        if on_event is not None:
            on_event(event, payload)

    root_path = Path(root)
    at = _now_iso()
    state = load_state(root_path) or {"schema": STATE_SCHEMA, "root": str(root_path), "modules": {}}
    state.setdefault("modules", {})

    payload_root = Path(payload_dir) if payload_dir else None
    if payload_root is not None and not payload_root.is_dir():
        raise InstallError(f"diretório de payloads inválido: {payload_root}")

    instalados, pulados, falhas = [], [], []
    mensagens = list(extra_messages)
    ok = True
    total = len(order)

    for indice, modulo_id in enumerate(order, start=1):
        emit("module_start", id=modulo_id, index=indice, total=total)
        manifesto = registry[modulo_id]
        anterior = state["modules"].get(modulo_id)
        if anterior and anterior.get("version") == manifesto.version and not force:
            pulados.append({"id": modulo_id, "reason": "já instalado na versão atual"})
            emit("module_skipped", id=modulo_id, reason="já instalado na versão atual")
            continue
        if dry_run:
            instalados.append({"id": modulo_id, "order": indice, "status": "simulado"})
            emit("module_done", id=modulo_id, status="simulado")
            continue
        try:
            status = _materialize_module(manifesto, root_path, payload_root, force)
        except InstallError as exc:
            falhas.append({"id": modulo_id, "error": str(exc)})
            mensagens.append(f"falha em {modulo_id}: {exc}")
            emit("module_failed", id=modulo_id, error=str(exc))
            ok = False
            break
        state["modules"][modulo_id] = {
            "id": modulo_id,
            "version": manifesto.version,
            "installed_at": at,
            "status": status,
            "size_mb": manifesto.size_mb,
        }
        instalados.append({"id": modulo_id, "order": indice, "status": status})
        emit("module_done", id=modulo_id, status=status)

    if not dry_run:
        state["schema"] = STATE_SCHEMA
        state["root"] = str(root_path)
        state["updated_at"] = at
        state["last_install"] = {
            "mode": mode,
            "client": client,
            "profile": profile,
            "package_hash": package_hash,
            "at": at,
            "order": list(order),
            "ok": ok,
            "failed": [falha["id"] for falha in falhas],
        }
        save_state(root_path, state)

    emit("done", ok=ok, installed=len(instalados), skipped=len(pulados), failed=len(falhas))
    return InstallReport(
        mode=mode, dry_run=dry_run, client=client, package_hash=package_hash,
        order=tuple(order), installed=instalados, skipped=pulados, failed=falhas,
        state_path=str(root_path / STATE_FILENAME), ok=ok, messages=mensagens,
    )


def install_order(order, root, registry=None, payload_dir=None, dry_run=False,
                  force=False, mode="selective", client=None, profile="custom",
                  package_hash=None, on_event=None) -> InstallReport:
    """Instala uma ordem já resolvida (topológica). Usada pelos instaladores."""
    registro = REGISTRY if registry is None else registry
    desconhecidos = [m for m in order if m not in registro]
    if desconhecidos:
        raise InstallError("ordem de instalação contém módulo(s) desconhecido(s): " + ", ".join(desconhecidos))
    return _run_install(list(order), registro, root, payload_dir, dry_run, force,
                        mode, client, profile, package_hash, [], on_event)


def install_from_package(package, root, registry=None, payload_dir=None,
                         dry_run=False, force=False, on_event=None) -> InstallReport:
    """Instala a partir de um descritor de pacote por cliente."""
    registro = REGISTRY if registry is None else registry
    descritor = _read_package(package)
    questoes = verify_package(descritor, registro)
    erros = [q for q in questoes if q["severity"] == "erro"]
    if erros:
        raise PackageError(
            "descritor rejeitado: " + " | ".join(f"[{q['code']}] {q['message']}" for q in erros)
        )
    avisos = [f"[{q['code']}] {q['message']}" for q in questoes if q["severity"] == "aviso"]
    return _run_install(
        list(descritor["install_order"]), registro, root, payload_dir, dry_run, force,
        "selective", descritor["client"]["name"], descritor.get("profile", "custom"),
        descritor["hash"]["value"], avisos, on_event,
    )


def install_full(root, registry=None, payload_dir=None, dry_run=False,
                 force=False, on_event=None) -> InstallReport:
    """Instalação completa: todos os módulos do catálogo (rota legada preservada)."""
    registro = REGISTRY if registry is None else registry
    resultado = resolve(list(registro), registry=registro, auto_include=True)
    return _run_install(
        list(resultado.order), registro, root, payload_dir, dry_run, force,
        "full", None, "completo", None, [], on_event,
    )