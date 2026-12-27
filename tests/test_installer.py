"""Testes seguros do instalador Ubuntu Server.

Dry-run e staging (--root-prefix em diretório temporário): nenhum teste
instala no host, toca em systemd/APT/UFW reais ou cria usuário.
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install.sh"


def run_installer(
    *args: str, timeout: int = 60, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Executa o instalador capturando saída (dry-run/help/staging)."""
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        [str(INSTALLER), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
        env=full_env,
    )


class InstallerTest(unittest.TestCase):
    """Valida o contrato operacional sem tocar em systemd, APT ou diretórios do host."""

    def test_bash_syntax_and_executable(self) -> None:
        """O script deve ser executável e passar em `bash -n`."""
        self.assertTrue(INSTALLER.stat().st_mode & 0o111)
        result = subprocess.run(
            ["bash", "-n", str(INSTALLER)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_help_documents_all_operations(self) -> None:
        """A ajuda deve expor instalação, backup, upgrade, uninstall e healthcheck."""
        result = run_installer("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for term in ("install", "upgrade", "backup", "uninstall", "healthcheck", "--dry-run"):
            self.assertIn(term, result.stdout)

    def test_native_lab_dry_run_is_local_and_idempotent_plan(self) -> None:
        """Lab nativo deve planejar usuário, systemd, venv e bind local."""
        result = run_installer("install", "--dry-run", "--mode", "lab", "--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usuário de sistema ori-siem/ori-siem", result.stdout)
        self.assertIn("python3 -m venv --system-site-packages /opt/ori-siem/venv", result.stdout)
        self.assertIn("python3-yaml", result.stdout)
        self.assertIn("/etc/systemd/system/ori-siem.service", result.stdout)
        self.assertIn("ori-siem-healthcheck.timer", result.stdout)
        self.assertIn("nenhum arquivo/serviço foi alterado", result.stdout)

    def test_docker_production_dry_run_with_restricted_ufw(self) -> None:
        """Docker/UFW devem aparecer no plano sem abrir a porta para qualquer origem."""
        result = run_installer(
            "install", "--dry-run", "--mode", "production", "--runtime", "docker",
            "--enable-ufw", "--ufw-source", "192.168.1.0/24", "--yes",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("docker.io docker-compose-v2", result.stdout)
        self.assertIn("/opt/ori-siem/compose.yml", result.stdout)
        self.assertIn("ufw allow from 192.168.1.0/24", result.stdout)
        self.assertNotIn("ufw allow 8080", result.stdout)

    def test_podman_dry_run(self) -> None:
        """Podman deve instalar runtime e Compose compatível no plano."""
        result = run_installer(
            "install", "--dry-run", "--mode", "production", "--runtime", "podman", "--yes"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("podman podman-compose", result.stdout)

    def test_backup_uninstall_healthcheck_dry_runs(self) -> None:
        """Operações de manutenção devem ser simuláveis sem root nem efeitos."""
        backup = run_installer("backup", "--dry-run", "--yes")
        self.assertEqual(backup.returncode, 0, backup.stderr)
        self.assertIn("criar backup /var/backups/ori-siem/", backup.stdout)

        uninstall = run_installer("uninstall", "--dry-run", "--purge", "--yes")
        self.assertEqual(uninstall.returncode, 0, uninstall.stderr)
        self.assertIn("systemctl disable --now", uninstall.stdout)
        self.assertIn("remover usuário/grupo", uninstall.stdout)

        health = run_installer("healthcheck", "--dry-run")
        self.assertEqual(health.returncode, 0, health.stderr)
        self.assertIn("verificar systemd", health.stdout)

    def test_production_public_bind_requires_tls_acknowledgement(self) -> None:
        """Produção fora de localhost sem proxy/TLS deve falhar fechado."""
        result = run_installer(
            "install", "--dry-run", "--mode", "production", "--bind", "0.0.0.0", "--yes"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("proxy HTTPS", result.stderr)

    def test_ufw_requires_source_cidr(self) -> None:
        """UFW sem origem restrita deve ser recusado."""
        result = run_installer("install", "--dry-run", "--enable-ufw", "--yes")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exige --ufw-source", result.stderr)


class InstallerValidationTest(unittest.TestCase):
    """Entradas inválidas devem falhar fechado antes de qualquer ação."""

    def test_help_documents_restore_checksum_encryption_and_staging(self) -> None:
        result = run_installer("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for term in ("restore", "verify-backup", "--encrypt", "--passphrase-file",
                     "--root-prefix", "--keep", "SHA-256"):
            self.assertIn(term, result.stdout)

    def test_identity_created_before_venv_in_plan(self) -> None:
        """Regressão: chown do venv exige grupo de serviço já existente."""
        result = run_installer("install", "--dry-run", "--mode", "lab", "--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(
            result.stdout.index("garantir grupo/usuário"),
            result.stdout.index("python3 -m venv"),
        )

    def test_invalid_cidr_port_and_bind_rejected(self) -> None:
        cases = [
            ("install", "--dry-run", "--enable-ufw", "--ufw-source", "999.1.1.0/24", "--yes"),
            ("install", "--dry-run", "--enable-ufw", "--ufw-source", "0.0.0.0/0", "--yes"),
            ("install", "--dry-run", "--enable-ufw", "--ufw-source", "10.0.0.0/33", "--yes"),
            ("install", "--dry-run", "--port", "80", "--yes"),
            ("install", "--dry-run", "--port", "99999", "--yes"),
            ("install", "--dry-run", "--bind", "999.1.1.1", "--yes"),
            ("install", "--dry-run", "--mode", "staging", "--yes"),
            ("install", "--dry-run", "--runtime", "kubernetes", "--yes"),
            ("restore", "--yes"),
            ("install", "--dry-run", "--root-prefix", "/", "--yes"),
            ("install", "--dry-run", "--root-prefix", "relativo/path", "--yes"),
            ("backup", "--dry-run", "--keep", "9999", "--yes"),
            ("install", "--dry-run", "--purge", "--yes"),
        ]
        for args in cases:
            with self.subTest(args=args):
                result = run_installer(*args)
                self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_equals_form_and_leading_zero_port_normalized(self) -> None:
        result = run_installer("install", "--dry-run", "--mode=lab", "--port=01024", "--yes")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_uninstall_not_blocked_by_tls_acknowledgement(self) -> None:
        """Regressão: desinstalar instalação pública não exige --acknowledge-no-tls."""
        result = run_installer(
            "uninstall", "--dry-run", "--mode", "production", "--bind", "0.0.0.0", "--yes"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_restore_and_verify_dry_runs(self) -> None:
        for args in (("restore", "--dry-run"), ("verify-backup", "--dry-run"),
                     ("status", "--dry-run"), ("upgrade", "--dry-run", "--yes")):
            with self.subTest(args=args):
                result = run_installer(*args)
                self.assertEqual(result.returncode, 0, result.stderr)


@unittest.skipUnless(shutil.which("rsync"), "rsync ausente para staging")
class InstallerStagingTest(unittest.TestCase):
    """Ciclo de vida real em --root-prefix temporário, sem tocar no host."""

    def test_docker_lifecycle_backup_encrypt_restore_upgrade_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            restored = Path(tmp) / "restored"
            result = run_installer(
                "install", "--root-prefix", str(stage), "--mode", "production",
                "--runtime", "docker", "--port", "18080",
                "--enable-ufw", "--ufw-source", "192.168.1.0/24", "--yes",
                timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            config = stage / "etc/ori-siem/ori-siem.env"
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o640)
            self.assertEqual(
                stat.S_IMODE((stage / "var/backups/ori-siem").stat().st_mode), 0o700
            )
            self.assertEqual(
                stat.S_IMODE((stage / "opt/ori-siem/app").stat().st_mode), 0o750
            )
            compose = (stage / "opt/ori-siem/compose.yml").read_text()
            self.assertIn('restart: "no"', compose)
            self.assertIn("read_only: true", compose)
            self.assertIn("/opt/ori-siem/app:/app:ro", compose)  # caminho final
            unit = (stage / "etc/systemd/system/ori-siem.service").read_text()
            self.assertIn("docker compose -f /opt/ori-siem/compose.yml up", unit)
            self.assertIn("ORI_SIEM_UFW_SOURCE=192.168.1.0/24", config.read_text())

            # Upgrade sem opções preserva mode/runtime/porta/UFW instalados.
            (stage / "var/lib/ori-siem/dados.txt").write_text("dado-importante\n")
            with config.open("a") as fh:
                fh.write("MINHA_LINHA_EXTRA=preservar\n")
            result = run_installer(
                "upgrade", "--root-prefix", str(stage), "--yes", timeout=180
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            text = config.read_text()
            self.assertIn("ORI_SIEM_MODE=production", text)
            self.assertIn("ORI_SIEM_RUNTIME=docker", text)
            self.assertIn("ORI_SIEM_PORT=18080", text)
            self.assertIn("MINHA_LINHA_EXTRA=preservar", text)

            # Backup cifrado + checksum; verificação e adulteração.
            if not shutil.which("gpg"):
                self.skipTest("gpg ausente para backup cifrado")
            passphrase = Path(tmp) / "pass"
            passphrase.write_text("frase-senha-de-teste-123\n")
            passphrase.chmod(0o600)
            result = run_installer(
                "backup", "--root-prefix", str(stage),
                "--passphrase-file", str(passphrase), "--yes", timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            backups = sorted((stage / "var/backups/ori-siem").glob("*.tar.gz.gpg"))
            self.assertEqual(len(backups), 1)
            archive = backups[0]
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
            sidecar = Path(str(archive) + ".sha256")
            self.assertTrue(sidecar.exists())
            expected = hashlib.sha256(archive.read_bytes()).hexdigest()
            self.assertIn(expected, sidecar.read_text())

            result = run_installer(
                "verify-backup", "--backup-file", str(archive),
                "--passphrase-file", str(passphrase), timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Checksum SHA-256 confere", result.stdout)
            self.assertIn("encrypted=1", result.stdout)

            wrong = Path(tmp) / "wrong"
            wrong.write_text("senha-errada-123456\n")
            wrong.chmod(0o600)
            result = run_installer(
                "verify-backup", "--backup-file", str(archive),
                "--passphrase-file", str(wrong), timeout=180,
            )
            self.assertNotEqual(result.returncode, 0)

            tampered = Path(tmp) / "tampered.tar.gz.gpg"
            tampered.write_bytes(archive.read_bytes() + b"X")
            Path(str(tampered) + ".sha256").write_text(
                f"{expected}  {tampered.name}\n"
            )
            result = run_installer(
                "verify-backup", "--backup-file", str(tampered),
                "--passphrase-file", str(passphrase), timeout=180,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checksum", result.stderr.lower())

            # Restore cifrado para staging novo preserva dados e config.
            result = run_installer(
                "restore", "--root-prefix", str(restored),
                "--backup-file", str(archive),
                "--passphrase-file", str(passphrase), "--yes", timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                (restored / "var/lib/ori-siem/dados.txt").read_text(),
                "dado-importante\n",
            )
            self.assertIn(
                "MINHA_LINHA_EXTRA=preservar",
                (restored / "etc/ori-siem/ori-siem.env").read_text(),
            )
            self.assertFalse((restored / "ori-siem-backup-manifest.txt").exists())

            # Troca de runtime + desativar UFW; retenção; uninstall/purge.
            result = run_installer(
                "upgrade", "--root-prefix", str(stage), "--runtime", "podman",
                "--disable-ufw", "--yes", timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("ORI_SIEM_RUNTIME=podman", config.read_text())
            self.assertIn("ORI_SIEM_UFW_SOURCE=\n", config.read_text())
            result = run_installer(
                "backup", "--root-prefix", str(stage), "--keep", "1", "--yes",
                timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            remaining = list((stage / "var/backups/ori-siem").glob("ori-siem-*.tar.gz*"))
            self.assertEqual(len([p for p in remaining if not p.name.endswith(".sha256")]), 1)

            result = run_installer(
                "uninstall", "--root-prefix", str(stage), "--yes", timeout=180
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse((stage / "opt/ori-siem/app").exists())
            self.assertTrue(config.exists())  # preservado sem --purge
            result = run_installer(
                "uninstall", "--root-prefix", str(stage), "--purge", "--yes",
                timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(config.exists())
            self.assertFalse((stage / "var/backups/ori-siem").exists())

    def test_malicious_backup_entries_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, extra in (
                ("traversal", ("../etc/cron.d/evil", None)),
                ("symlink", ("opt/ori-siem/app/link", "/etc/passwd")),
                ("outside", ("etc/passwd", None)),
            ):
                archive = Path(tmp) / f"{name}.tar.gz"
                with tarfile.open(archive, "w:gz") as tar:
                    data = b"x"
                    info = tarfile.TarInfo(
                        "opt/ori-siem/app/frontend/dashboard/index.html"
                    )
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                    entry, link = extra
                    info = tarfile.TarInfo(entry)
                    if link:
                        info.type = tarfile.SYMTYPE
                        info.linkname = link
                        tar.addfile(info)
                    else:
                        info.size = len(data)
                        tar.addfile(info, io.BytesIO(data))
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                Path(str(archive) + ".sha256").write_text(
                    f"{digest}  {archive.name}\n"
                )
                with self.subTest(name=name):
                    result = run_installer(
                        "verify-backup", "--backup-file", str(archive), timeout=180
                    )
                    self.assertNotEqual(result.returncode, 0)

    def test_passphrase_file_permissions_and_strength(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            result = run_installer(
                "install", "--root-prefix", str(stage), "--mode", "lab",
                "--runtime", "podman", "--bind", "::1", "--port", "18081",
                "--yes", timeout=180,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            compose = (stage / "opt/ori-siem/compose.yml").read_text()
            self.assertIn('"[::1]:18081:8080"', compose)
            unit = (stage / "etc/systemd/system/ori-siem.service").read_text()
            self.assertIn("podman-compose -f /opt/ori-siem/compose.yml up", unit)

            loose = Path(tmp) / "loose"
            loose.write_text("frase-senha-longa-123\n")
            loose.chmod(0o644)
            result = run_installer(
                "backup", "--root-prefix", str(stage),
                "--passphrase-file", str(loose), "--yes", timeout=180,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("chmod 600", result.stderr)

            short = Path(tmp) / "short"
            short.write_text("curta\n")
            short.chmod(0o600)
            result = run_installer(
                "backup", "--root-prefix", str(stage),
                "--passphrase-file", str(short), "--yes", timeout=180,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("12 caracteres", result.stderr)

            health = run_installer(
                "healthcheck", "--root-prefix", str(stage), timeout=180
            )
            self.assertEqual(health.returncode, 0, health.stdout + health.stderr)
            status = run_installer("status", "--root-prefix", str(stage), timeout=180)
            self.assertEqual(status.returncode, 0, status.stdout + status.stderr)


@unittest.skipUnless(
    shutil.which("rsync") and shutil.which("python3"), "rsync/python3 ausentes"
)
class InstallerNativeStagingTest(unittest.TestCase):
    """Instalação nativa real em staging (venv), sem systemd/APT do host."""

    def test_native_lab_staging_and_healthcheck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            result = run_installer(
                "install", "--root-prefix", str(stage), "--mode", "lab", "--yes",
                timeout=300,
            )
            if result.returncode != 0 and "venv" in (result.stdout + result.stderr):
                self.skipTest(f"venv indisponível neste ambiente: {result.stderr[-300:]}")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue((stage / "opt/ori-siem/venv/bin/python").exists())
            unit = (stage / "etc/systemd/system/ori-siem.service").read_text()
            self.assertIn("User=ori-siem", unit)
            self.assertIn("ProtectSystem=strict", unit)
            self.assertIn("CapabilityBoundingSet=\n", unit)
            timer = (stage / "etc/systemd/system/ori-siem-healthcheck.timer").read_text()
            self.assertIn("OnUnitActiveSec=5min", timer)
            health = run_installer(
                "healthcheck", "--root-prefix", str(stage), timeout=180
            )
            self.assertEqual(health.returncode, 0, health.stdout + health.stderr)


if __name__ == "__main__":
    unittest.main()
