# ori_vulnscan/checks/base.py
"""Contrato dos checks: metadados, contexto e registro."""
from __future__ import annotations

import dataclasses as dc

from ..models import Policy, Severity, ServiceInfo, Target


@dc.dataclass
class CheckMeta:
    id: str
    title: str
    family: str
    severity: Severity
    description: str
    remediation: str = ""
    references: tuple = ()
    cves: tuple = ()
    destructive: bool = False        # proibido: o motor bloqueia e audita
    requires_credential: bool = False


@dc.dataclass
class CheckResult:
    check_id: str
    title: str
    severity: Severity
    family: str
    evidence: dict
    cves: list = dc.field(default_factory=list)
    remediation: str = ""
    references: list = dc.field(default_factory=list)


@dc.dataclass
class CheckContext:
    host: str
    port: int
    service: ServiceInfo
    transport: object
    policy: Policy
    target: Target
    now: object = None


class Check:
    meta: CheckMeta

    def applies(self, ctx: CheckContext) -> bool:
        return True

    def run(self, ctx: CheckContext) -> list:
        raise NotImplementedError


REGISTRY: dict = {}


def register(cls):
    instance = cls()
    REGISTRY[instance.meta.id] = instance
    return cls


def all_checks() -> list:
    return list(REGISTRY.values())


def destructive_checks() -> list:
    return [c.meta.id for c in REGISTRY.values() if c.meta.destructive]