"""(e) Descritor de pacote por cliente (JSON) com hash SHA-256 canônico.

O hash cobre o JSON canônico do descritor SEM o campo 'hash'
(sort_keys, separadores compactos, UTF-8). Qualquer alteração em qualquer
campo invalida a verificação no instalador.

Também grava o fingerprint do catálogo (id + versão de cada módulo), que
permite ao instalador avisar quando o catálogo em uso divergiu do catálogo
que gerou o pacote.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

from .errors import PackageError
from .manifest import ModuleManifest
from .profiles import get_profile
from .registry import REGISTRY
from .resolver import resolve
from .version import __version__

PACKAGE_SCHEMA = "ori.siem.package/1"
GENERATOR_NAME = "ori_modules"


# --------------------------- utilidades ---------------------------------- #
def slugify(nome: str) -> str:
    texto = unicodedata.normalize("NFKD", str(nome))
    texto = "".join(c for c in texto if not unicodedata.combining(c))
    texto = re.sub(r"[^a-zA-Z0-9]+", "-", texto).strip("-").lower()
    return texto or "cliente"


def canonical_json(objeto) -> str:
    return json.dumps(objeto, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def registry_fingerprint(registry: Optional[Dict[str, ModuleManifest]] = None) -> str:
    registro = REGISTRY if registry is None else registry
    carga = [
        {"id": m.id, "version": m.version}
        for m in sorted(registro.values(), key=lambda item: item.id)
    ]
    return sha256_hex(canonical_json(carga))


# ----------------------- construção do descritor ------------------------- #
def build_package(
    client_name: str,
    selection: Optional[Sequence[str]] = None,
    profile: Optional[str] = None,
    registry: Optional[Dict[str, ModuleManifest]] = None,
    auto_include: bool = True,
    generated_at: Optional[str] = None,
    notes: str = "",
) -> dict:
    """Gera o descritor de pacote pronto para o instalador consumir."""
    registro = REGISTRY if registry is None else registry
    if not str(client_name or "").strip():
        raise PackageError("nome do cliente é obrigatório para montar o pacote")

    selecao: List[str] = list(selection or ())
    perfil_id = "custom"
    if profile:
        perfil = get_profile(profile)
        perfil_id = perfil.id
        selecao = list(perfil.modules) + selecao

    if not selecao:
        raise PackageError("informe um perfil (--profile) ou ao menos um módulo (--modules)")

    resultado = resolve(selecao, registry=registro, auto_include=auto_include)

    carga = {
        "schema": PACKAGE_SCHEMA,
        "generated_at": generated_at or now_iso(),
        "generator": {"name": GENERATOR_NAME, "version": __version__},
        "client": {"name": str(client_name).strip(), "slug": slugify(client_name)},
        "profile": perfil_id,
        "notes": notes or "",
        "registry_fingerprint": registry_fingerprint(registro),
        "auto_include": bool(auto_include),
        "install_order": list(resultado.order),
        "auto_included": list(resultado.auto_included),
        "recommended_not_included": [
            {"module": modulo, "wanted_by": requerente}
            for modulo, requerente in resultado.recommended
        ],
        "modules": [
            {
                "id": m.id,
                "name": m.name,
                "version": m.version,
                "category": m.category,
                "tier": m.tier,
                "size_mb": m.size_mb,
                "requires": list(m.requires),
                "optional_requires": list(m.optional_requires),
                "install_index": indice,
            }
            for indice, m in enumerate(resultado.modules, start=1)
        ],
        "totals": dict(resultado.totals),
    }
    digest = sha256_hex(canonical_json(carga))
    carga["hash"] = {
        "algorithm": "sha256",
        "covers": "canonical json of this descriptor without the 'hash' field",
        "value": digest,
    }
    return carga


# -------------------------- verificação --------------------------------- #
def verify_package(
    package, registry: Optional[Dict[str, ModuleManifest]] = None
) -> List[dict]:
    """Verifica o descritor. Devolve lista de questões {severity, code, message}.

    severity == 'erro' bloqueia a instalação; 'aviso' apenas informa.
    """
    registro = REGISTRY if registry is None else registry
    questoes: List[dict] = []

    def erro(codigo: str, mensagem: str) -> None:
        questoes.append({"severity": "erro", "code": codigo, "message": mensagem})

    def aviso(codigo: str, mensagem: str) -> None:
        questoes.append({"severity": "aviso", "code": codigo, "message": mensagem})

    if not isinstance(package, dict):
        erro("E_ESTRUTURA", "descritor não é um objeto JSON")
        return questoes

    if package.get("schema") != PACKAGE_SCHEMA:
        erro("E_SCHEMA", f"schema inesperado: {package.get('schema')!r} (esperado {PACKAGE_SCHEMA})")

    corpo = {chave: valor for chave, valor in package.items() if chave != "hash"}
    esperado = sha256_hex(canonical_json(corpo))
    bloco_hash = package.get("hash")
    if not isinstance(bloco_hash, dict) or bloco_hash.get("value") != esperado:
        erro("E_HASH", "hash do descritor não confere (descritor alterado ou corrompido)")
    elif bloco_hash.get("algorithm") != "sha256":
        erro("E_HASH_ALG", f"algoritmo de hash não suportado: {bloco_hash.get('algorithm')!r}")

    modulos = package.get("modules")
    if not isinstance(modulos, list) or not modulos:
        erro("E_MODULOS", "descritor sem lista de módulos")
        return questoes

    ids = [m.get("id") for m in modulos if isinstance(m, dict)]
    if len(ids) != len(modulos):
        erro("E_MODULOS", "lista de módulos contém item inválido")
        return questoes

    ordem = package.get("install_order")
    if not isinstance(ordem, list) or ordem != ids:
        erro("E_ORDEM", "install_order diverge da lista de módulos do descritor")

    posicao = {modulo_id: indice for indice, modulo_id in enumerate(ids)}

    for modulo in modulos:
        modulo_id = modulo.get("id")
        if modulo_id not in registro:
            erro("E_DESCONHECIDO", f"módulo '{modulo_id}' não existe no catálogo atual")
            continue
        catalogo = registro[modulo_id]
        if modulo.get("version") != catalogo.version:
            erro(
                "E_VERSAO",
                f"'{modulo_id}': descritor exige {modulo.get('version')} "
                f"e o catálogo atual tem {catalogo.version}",
            )
        if modulo.get("tier") != catalogo.tier or modulo.get("category") != catalogo.category:
            aviso("A_METADADOS", f"'{modulo_id}': metadados (tipo/categoria) divergem do catálogo")
        for dep in modulo.get("requires") or ():
            if dep not in posicao:
                erro(
                    "E_DEPENDENCIA",
                    f"'{modulo_id}': dependência obrigatória '{dep}' ausente do pacote",
                )
            elif posicao[dep] > posicao[modulo_id]:
                erro(
                    "E_ORDEM_DEPENDENCIA",
                    f"'{modulo_id}' aparece antes de sua dependência '{dep}'",
                )
        for conflito in catalogo.conflicts:
            if conflito in posicao:
                erro(
                    "E_CONFLITO",
                    f"'{modulo_id}' é incompatível com '{conflito}', ambos no mesmo pacote",
                )

    totais = package.get("totals") or {}
    soma = round(sum(float(m.get("size_mb") or 0.0) for m in modulos), 2)
    if totais.get("modules") != len(modulos):
        erro("E_TOTAIS", f"totals.modules={totais.get('modules')} mas o pacote tem {len(modulos)} módulos")
    if abs(float(totais.get("size_mb") or 0.0) - soma) > 0.01:
        erro("E_TOTAIS", f"totals.size_mb={totais.get('size_mb')} diverge da soma real {soma}")

    if package.get("registry_fingerprint") != registry_fingerprint(registro):
        aviso(
            "A_REGISTRO",
            "fingerprint do catálogo diverge do catálogo atual "
            "(o pacote foi gerado com outra versão do registro de módulos)",
        )

    return questoes