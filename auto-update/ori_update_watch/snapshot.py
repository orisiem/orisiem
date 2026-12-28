"""Snapshot obrigatorio antes de qualquer instalacao (upgrade ou downgrade).

Cria copia completa e verificavel do estado atual (arquivos do SIEM,
configuracoes, dados e versoes dos componentes) com manifesto e checksums
SHA-256. A integridade e testada ANTES de prosseguir: se o snapshot falhar
ou nao verificar, a instalacao e abortada. O snapshot e o alvo do rollback
automatico. Retencao configuravel: mantem no minimo os ultimos N snapshots
mais o snapshot da ultima versao em producao.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "ori.snapshot/v1"

DEFAULT_TARGETS = (
    "VERSION",
    "CHANGELOG.md",
    "core",
    "modulos",
    "etc",
    "var/data",
    "var/production-release.json",
)


class SnapshotError(Exception):
    """Falha generica de snapshot."""


class SnapshotInsufficientSpace(SnapshotError):
    """Espaco em disco insuficiente para o snapshot."""


class SnapshotVerificationError(SnapshotError):
    """Snapshot corrompido ou manifesto inconsistente."""


@dataclass
class SnapshotInfo:
    snapshot_id: str
    created_at: str = ""
    version: str = ""
    files: int = 0
    total_bytes: int = 0
    path: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical(payload) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _manifest_digest(files: dict, targets: list, version: str) -> str:
    body = _canonical({"files": files, "targets": list(targets), "version": version})
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class SnapshotManager:
    """Cria, verifica, restaura e retem snapshots completos do estado atual."""

    def __init__(
        self,
        root,
        snapshots_dir,
        tenant_id="global",
        targets=None,
        disk_free_fn=None,
        space_factor=1.2,
        keep_min=3,
        min_free_mb=0.0,
    ) -> None:
        self.root = Path(root)
        self.snapshots_dir = Path(snapshots_dir)
        self.tenant_id = tenant_id
        self.targets = list(targets) if targets else list(DEFAULT_TARGETS)
        self.disk_free_fn = disk_free_fn or self._default_disk_free
        self.space_factor = float(space_factor or 1.0)
        self.keep_min = max(1, int(keep_min or 3))
        self.min_free_mb = float(min_free_mb or 0.0)

    # ------------------------------------------------------------------ disco

    def _default_disk_free(self) -> int:
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        try:
            return shutil.disk_usage(str(self.snapshots_dir)).free
        except OSError:
            return 0

    def _iter_live_files(self):
        for rel in self.targets:
            base = self.root / rel
            if base.is_file():
                yield rel, base
            elif base.is_dir():
                for path in sorted(base.rglob("*")):
                    if path.is_file():
                        yield str(path.relative_to(self.root)), path

    def required_bytes(self) -> tuple[int, int]:
        """Retorna (quantidade de arquivos, bytes totais) do estado atual."""
        count = 0
        total = 0
        for _rel, path in self._iter_live_files():
            count += 1
            total += path.stat().st_size
        return count, total

    # ------------------------------------------------------------------ criar

    def create(self, snapshot_id, version="", packages=None, extra=None) -> dict:
        snapshot_id = (snapshot_id or "").strip()
        if not snapshot_id:
            raise SnapshotError("snapshot sem identificador")

        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        sdir = self.snapshots_dir / snapshot_id
        files_dir = sdir / "files"
        if sdir.exists():
            raise SnapshotError(f"snapshot ja existe: {snapshot_id}")

        count, total_bytes = self.required_bytes()
        required = int(total_bytes * self.space_factor) + int(
            self.min_free_mb * 1024 * 1024
        )
        free = int(self.disk_free_fn())
        if free < required:
            raise SnapshotInsufficientSpace(
                f"espaco insuficiente para o snapshot {snapshot_id}: "
                f"necessario {required} bytes, disponivel {free} bytes"
            )

        files: dict[str, dict] = {}
        files_dir.mkdir(parents=True, exist_ok=True)
        try:
            for rel, src in self._iter_live_files():
                dst = files_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                digest = sha256_file(dst)
                if digest != sha256_file(src):
                    raise SnapshotError(f"copia divergente para {rel}")
                files[rel] = {"sha256": digest, "size": dst.stat().st_size}
        except OSError as exc:
            shutil.rmtree(sdir, ignore_errors=True)
            raise SnapshotError(f"falha ao copiar arquivos do snapshot: {exc}") from exc

        manifest = {
            "schema": SCHEMA,
            "snapshot_id": snapshot_id,
            "created_at": _now(),
            "tenant_id": self.tenant_id,
            "root": str(self.root),
            "version": version,
            "targets": list(self.targets),
            "files": files,
            "files_total": len(files),
            "total_bytes": total_bytes,
            "packages": packages or [],
            "extra": extra or {},
        }
        manifest["manifest_sha256"] = _manifest_digest(
            files, self.targets, version
        )
        (sdir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return manifest

    # --------------------------------------------------------------- verificar

    def verify(self, snapshot_id) -> dict:
        sdir = self.snapshots_dir / snapshot_id
        manifest_path = sdir / "manifest.json"
        if not manifest_path.exists():
            raise SnapshotVerificationError(
                f"manifesto ausente no snapshot {snapshot_id}"
            )
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise SnapshotVerificationError(
                f"manifesto ilegivel no snapshot {snapshot_id}: {exc}"
            ) from exc

        files = manifest.get("files")
        if not isinstance(files, dict):
            raise SnapshotVerificationError("manifesto sem mapa de arquivos")

        targets = manifest.get("targets") or []
        version = str(manifest.get("version", ""))
        expected_digest = _manifest_digest(files, targets, version)
        if manifest.get("manifest_sha256") != expected_digest:
            raise SnapshotVerificationError("checksum do manifesto divergente")

        files_dir = sdir / "files"
        for rel, meta in files.items():
            path = files_dir / rel
            if not path.is_file():
                raise SnapshotVerificationError(f"arquivo ausente no snapshot: {rel}")
            # checksum verificado ANTES do tamanho (correcao Cyber 2026-12-27):
            # arquivo adulterado deve ser reportado como checksum divergente.
            if sha256_file(path) != meta.get("sha256"):
                raise SnapshotVerificationError(
                    f"checksum divergente no snapshot: {rel}"
                )
            if int(meta.get("size", -1)) != path.stat().st_size:
                raise SnapshotVerificationError(
                    f"tamanho divergente no snapshot: {rel}"
                )

        if files_dir.exists():
            for path in files_dir.rglob("*"):
                if path.is_file():
                    rel = str(path.relative_to(files_dir))
                    if rel not in files:
                        raise SnapshotVerificationError(
                            f"arquivo extra no snapshot: {rel}"
                        )

        return manifest

    # ---------------------------------------------------------------- restaurar

    def restore(self, snapshot_id) -> dict:
        manifest = self.verify(snapshot_id)
        sdir = self.snapshots_dir / snapshot_id
        files_dir = sdir / "files"
        files = manifest["files"]
        targets = manifest.get("targets") or self.targets

        for rel in targets:
            base = self.root / rel
            if base.is_file():
                if rel not in files:
                    base.unlink()
            elif base.is_dir():
                for path in sorted(base.rglob("*"), reverse=True):
                    if path.is_file():
                        rel_path = str(path.relative_to(self.root))
                        if rel_path not in files:
                            path.unlink()

        for rel, meta in files.items():
            src = files_dir / rel
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            if sha256_file(dst) != meta["sha256"]:
                raise SnapshotVerificationError(
                    f"checksum divergente ao restaurar {rel}"
                )
        return manifest

    # ------------------------------------------------------------ listar/reter

    def list(self) -> list[SnapshotInfo]:
        if not self.snapshots_dir.exists():
            return []
        infos: list[SnapshotInfo] = []
        for entry in self.snapshots_dir.iterdir():
            if not entry.is_dir():
                continue
            manifest_path = entry / "manifest.json"
            if not manifest_path.exists():
                continue
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            infos.append(
                SnapshotInfo(
                    snapshot_id=str(data.get("snapshot_id", entry.name)),
                    created_at=str(data.get("created_at", "")),
                    version=str(data.get("version", "")),
                    files=int(data.get("files_total", len(data.get("files", {})))),
                    total_bytes=int(data.get("total_bytes", 0)),
                    path=str(entry),
                )
            )
        infos.sort(key=lambda i: (i.created_at, i.snapshot_id))
        return infos

    def prune(self, keep_ids=()) -> list[str]:
        """Remove snapshots antigos mantendo os N mais recentes e os protegidos."""
        keep = {str(k) for k in keep_ids if k}
        infos = self.list()
        for info in infos[-self.keep_min :]:
            keep.add(info.snapshot_id)
        removed: list[str] = []
        for info in infos:
            if info.snapshot_id in keep:
                continue
            shutil.rmtree(info.path, ignore_errors=True)
            removed.append(info.snapshot_id)
        return removed