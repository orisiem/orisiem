"""Exceções do pacote ori_modules (ORI SIEM Modular)."""
from __future__ import annotations


class OriModulesError(Exception):
    """Erro base do pacote ORI MÓDULOS."""


class ManifestError(OriModulesError, ValueError):
    """Manifesto de módulo inválido."""


class RegistryError(OriModulesError):
    """Registro de módulos inconsistente."""


class ResolutionError(OriModulesError):
    """Seleção de módulos não pôde ser resolvida."""


class UnknownModuleError(ResolutionError):
    """Módulo inexistente no registro, com sugestões quando houver."""

    def __init__(self, unknown, suggestions=None):
        self.unknown = tuple(unknown)
        self.suggestions = dict(suggestions or {})
        partes = []
        for modulo in self.unknown:
            sugestoes = self.suggestions.get(modulo) or []
            sufixo = f" (você quis dizer: {', '.join(sugestoes)}?)" if sugestoes else ""
            partes.append(f"{modulo}{sufixo}")
        super().__init__("Módulo(s) desconhecido(s): " + "; ".join(partes))


class MissingDependencyError(ResolutionError):
    """Dependência obrigatória ausente com auto_inclusao desativada."""

    def __init__(self, missing, selection):
        self.missing = {chave: tuple(valor) for chave, valor in dict(missing).items()}
        self.selection = tuple(selection)
        linhas = [
            f"{dep} (exigido por: {', '.join(requerentes)})"
            for dep, requerentes in sorted(self.missing.items())
        ]
        super().__init__(
            "Dependências obrigatórias ausentes na seleção "
            "(auto_inclusao desativada): " + "; ".join(linhas)
        )


class ConflictError(ResolutionError):
    """Par de módulos mutuamente exclusivos na mesma seleção."""

    def __init__(self, pairs):
        self.pairs = tuple(tuple(par) for par in pairs)
        texto = "; ".join(f"{a} <-> {b}" for a, b in self.pairs)
        super().__init__("Conflito entre módulos selecionados: " + texto)


class DependencyCycleError(ResolutionError):
    """Ciclo de dependências obrigatórias detectado."""

    def __init__(self, cycle):
        self.cycle = tuple(cycle)
        super().__init__(
            "Ciclo de dependências detectado: " + " -> ".join(self.cycle)
        )


class ProfileError(OriModulesError):
    """Perfil de instalação inexistente ou inválido."""


class PackageError(OriModulesError):
    """Descritor de pacote inválido ou adulterado."""


class InstallError(OriModulesError):
    """Falha durante a instalação seletiva."""