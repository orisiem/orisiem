"""Erros do Núcleo de Tenants e Acessos (fail-closed)."""
from __future__ import annotations


class NTAError(Exception):
    """Base de todos os erros do NTA. Toda negativa é auditável."""

    code = "nta_error"
    http_status = 400

    def __init__(self, message: str, **details):
        super().__init__(message)
        self.message = message
        self.details = details

    def __repr__(self) -> str:  # pragma: no cover - auxiliar
        return f"{type(self).__name__}({self.message!r}, {self.details!r})"


class ValidationError(NTAError):
    code = "validation_error"
    http_status = 422


class NotFoundError(NTAError):
    code = "not_found"
    http_status = 404


class ConflictError(NTAError):
    code = "conflict"
    http_status = 409


class DeniedError(NTAError):
    code = "denied"
    http_status = 403


class InvalidTransitionError(NTAError):
    code = "invalid_transition"
    http_status = 409


class ApprovalRequiredError(NTAError):
    code = "approval_required"
    http_status = 428


class MfaRequiredError(NTAError):
    code = "mfa_required"
    http_status = 403


class QuotaExceededError(NTAError):
    code = "quota_exceeded"
    http_status = 429


class FrozenError(NTAError):
    code = "module_frozen"
    http_status = 423


class TenantIsolationError(NTAError):
    code = "tenant_isolation_violation"
    http_status = 403


class ProvisioningError(NTAError):
    code = "provisioning_failed"
    http_status = 409