#!/usr/bin/env python3
"""Gates locais de DevOps/CI/release do ORI SIEM (sem rede).

Uso:
    python3 scripts/check_gates.py [--release-tag v0.5.0]

Verifica, de forma determinística e offline: versão única (SemVer),
dependências declaradas em sincronia, workflows GitHub/GitLab parseáveis
com permissões mínimas e actions fixadas, Dockerfile não-root sem
``:latest``, compose endurecido (cap_drop, no-new-privileges, limites,
portas só em localhost), Dependabot cobrindo pip/docker/actions,
dashboard sem CDN e ausência de segredos óbvios em arquivos versionados.
Retorna 0 se tudo passar; 1 listando cada falha.
"""
from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FAILURES: list[str] = []


def check(cond: bool, ok: str, fail: str) -> None:
    print(("OK   " if cond else "FALHA") + f"  {ok if cond else fail}")
    if not cond:
        FAILURES.append(fail)


def load_yaml(path: Path):
    import yaml  # dependência declarada (requirements.txt/pyproject.toml)

    return yaml.safe_load(path.read_text(encoding="utf-8"))


def core_version() -> str:
    tree = ast.parse((ROOT / "src/siem_soar/__init__.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "__version__":
            return ast.literal_eval(node.value)
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-tag", default="", help="ex.: v0.5.0 (confere com a versão)")
    args = parser.parse_args()

    version = core_version()
    check(bool(re.fullmatch(r"\d+\.\d+\.\d+", version)),
          f"versão SemVer do núcleo: {version}", f"versão inválida: {version!r}")

    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    check('version = { attr = "siem_soar.__version__" }' in pyproject,
          "pyproject usa versão dinâmica (fonte única: siem_soar.__version__)",
          "pyproject sem versão dinâmica de siem_soar.__version__")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    check("## [Não lançado]" in changelog or f"## [{version}]" in changelog,
          "CHANGELOG tem seção Não lançado/versão atual",
          "CHANGELOG sem seção Não lançado nem da versão atual")
    if args.release_tag:
        check(args.release_tag == f"v{version}",
              f"tag {args.release_tag} confere com a versão {version}",
              f"tag {args.release_tag} != v{version}")

    # Dependências: requirements.txt == pyproject [project] dependencies
    req = {re.split(r"[<>=!~ ]", line.strip())[0].lower()
           for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
           if line.strip() and not line.strip().startswith("#")}
    m = re.search(r"^dependencies = \[(.*?)\]", pyproject, re.M | re.S)
    declared = {re.split(r"[<>=!~ ]", d)[0].lower()
                for d in re.findall(r'"([^"]+)"', m.group(1) if m else "")}
    check(req == declared and bool(req),
          f"dependências em sincronia: {sorted(req)}",
          f"requirements {sorted(req)} != pyproject {sorted(declared)}")

    # GitHub Actions
    workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
    check(bool(workflows), f"workflows GitHub: {[w.name for w in workflows]}",
          "nenhum workflow em .github/workflows")
    for wf in workflows:
        text = wf.read_text(encoding="utf-8")
        data = load_yaml(wf)
        check(isinstance(data, dict) and "jobs" in data,
              f"{wf.name}: YAML válido com jobs", f"{wf.name}: YAML/jobs inválidos")
        check("permissions:" in text, f"{wf.name}: permissions declaradas",
              f"{wf.name}: sem bloco permissions (mínimo privilégio)")
        check("pull_request_target" not in text,
              f"{wf.name}: sem pull_request_target",
              f"{wf.name}: pull_request_target proibido")
        unpinned = [u for u in re.findall(r"uses:\s*(\S+)", text)
                    if not re.search(r"@(v\d+|[0-9a-f]{40})$", u)]
        check(not unpinned, f"{wf.name}: actions fixadas por tag/SHA",
              f"{wf.name}: actions sem pin: {unpinned}")

    # GitLab CI
    gitlab = load_yaml(ROOT / ".gitlab-ci.yml")
    check(isinstance(gitlab, dict) and "stages" in gitlab,
          f".gitlab-ci.yml válido, stages={gitlab.get('stages') if isinstance(gitlab, dict) else '?'}",
          ".gitlab-ci.yml inválido")
    check("allow_failure: true" not in (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"),
          "GitLab CI sem allow_failure (gates são bloqueantes)",
          "GitLab CI com allow_failure: true")

    # Dependabot
    dep = load_yaml(ROOT / ".github/dependabot.yml")
    ecosystems = {u.get("package-ecosystem") for u in dep.get("updates", [])}
    check({"pip", "docker", "github-actions"} <= ecosystems,
          f"Dependabot cobre {sorted(ecosystems)}",
          f"Dependabot incompleto: {sorted(ecosystems)}")

    # Dockerfile
    dockerfile = ROOT / "Dockerfile"
    check(dockerfile.exists(), "Dockerfile existe", "Dockerfile ausente")
    if dockerfile.exists():
        text = dockerfile.read_text(encoding="utf-8")
        froms = re.findall(r"^FROM\s+(\S+)", text, re.M)
        check(bool(froms) and all(":" in f and not f.endswith(":latest") for f in froms),
              f"Dockerfile bases fixadas: {froms}", f"Dockerfile base sem pin/latest: {froms}")
        users = re.findall(r"^USER\s+(\S+)", text, re.M)
        check(bool(users) and users[-1] not in ("root", "0", "0:0"),
              f"Dockerfile roda não-root: USER {users[-1] if users else '?'}",
              "Dockerfile sem USER não-root")
        check("HEALTHCHECK" in text, "Dockerfile tem HEALTHCHECK",
              "Dockerfile sem HEALTHCHECK")
        check(not re.search(r"(curl|wget)[^\n]*\|\s*(sh|bash)", text),
              "Dockerfile sem pipe curl|sh", "Dockerfile com curl|sh proibido")

    # Compose (raiz, n8n, observabilidade)
    for rel in ["docker-compose.yml", "automations/n8n/docker-compose.yml",
                "infra/observability/compose.observability.yml"]:
        data = load_yaml(ROOT / rel)
        for name, svc in (data.get("services") or {}).items():
            image = str(svc.get("image", ""))
            pinned = bool(image) and ":latest" not in image and (
                ":" in image.rsplit("/", 1)[-1] or ":-" in image)
            check(pinned, f"{rel}:{name} imagem fixada ({image})",
                  f"{rel}:{name} imagem sem pin/latest: {image!r}")
            check("ALL" in (svc.get("cap_drop") or []),
                  f"{rel}:{name} cap_drop ALL", f"{rel}:{name} sem cap_drop ALL")
            check(any("no-new-privileges" in str(s) for s in svc.get("security_opt") or []),
                  f"{rel}:{name} no-new-privileges",
                  f"{rel}:{name} sem no-new-privileges")
            check(bool(svc.get("mem_limit") or svc.get("deploy")),
                  f"{rel}:{name} limite de memória", f"{rel}:{name} sem limite de memória")
            check(bool(svc.get("pids_limit")), f"{rel}:{name} pids_limit",
                  f"{rel}:{name} sem pids_limit")
            bad_ports = [p for p in svc.get("ports") or []
                         if not str(p).startswith("127.0.0.1:")]
            check(not bad_ports, f"{rel}:{name} portas só localhost",
                  f"{rel}:{name} porta exposta: {bad_ports}")

    # Dashboard sem rede externa
    dash = "".join((ROOT / f"frontend/dashboard/{f}").read_text(encoding="utf-8")
                   for f in ["index.html", "styles.css", "app.js"])
    check(not re.search(r"https?://|//cdn|url\(http", dash),
          "dashboard sem CDN/rede externa", "dashboard com recurso externo")

    # Segredos óbvios em arquivos versionados
    patterns = [r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
                r"AKIA[0-9A-Z]{16}", r"ghp_[A-Za-z0-9]{36,}",
                r"github_pat_[A-Za-z0-9_]{20,}", r"xox[baprs]-[A-Za-z0-9-]{10,}"]
    try:
        tracked = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT, capture_output=True,
                                 text=True, timeout=30).stdout.splitlines()
    except Exception:
        tracked = []
    hits = []
    for rel in tracked:
        p = ROOT / rel
        if p.suffix in {".webp", ".png", ".jpg", ".ico"} or not p.is_file():
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(re.search(pat, content) for pat in patterns):
            hits.append(rel)
    check(not hits, f"sem segredos óbvios em {len(tracked)} arquivos versionados",
          f"possível segredo em: {hits}")

    print(f"\n{'GATES OK' if not FAILURES else 'GATES FALHARAM'}: "
          f"{len(FAILURES)} falha(s)")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
