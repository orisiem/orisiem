"""ORI MÓDULOS — pacote de modularização e instalação seletiva do ORI SIEM."""
from __future__ import annotations

from .errors import (
    ConflictError,
    DependencyCycleError,
    InstallError,
    ManifestError,
    MissingDependencyError,
    OriModulesError,
    PackageError,
    ProfileError,
    RegistryError,
    ResolutionError,
    UnknownModuleError,
)
from .installer import (
    InstallReport,
    install_from_package,
    install_full,
    load_state,
    save_state,
)
from .manifest import CATEGORIES, TIERS, ModuleManifest
from .packaging import PACKAGE_SCHEMA, build_package, verify_package
from .profiles import PROFILES, Profile, get_profile, list_profiles
from .registry import REGISTRY, build_registry, get_module, list_modules, validate_registry
from .resolver import ResolutionResult, resolve, validate_selection
from .version import __version__

__all__ = [
    "__version__",
    "ModuleManifest", "CATEGORIES", "TIERS",
    "REGISTRY", "build_registry", "validate_registry", "list_modules", "get_module",
    "resolve", "validate_selection", "ResolutionResult",
    "PROFILES", "Profile", "get_profile", "list_profiles",
    "PACKAGE_SCHEMA", "build_package", "verify_package",
    "InstallReport", "install_from_package", "install_full", "load_state", "save_state",
    "OriModulesError", "ManifestError", "RegistryError", "ResolutionError",
    "UnknownModuleError", "MissingDependencyError", "ConflictError",
    "DependencyCycleError", "ProfileError", "PackageError", "InstallError",
]