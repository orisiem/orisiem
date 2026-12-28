"""SIEM+SOAR open source original — núcleo de detecção e resposta.

Agente Programação 2/3: motor de regras estilo Sigma, correlação
temporal, playbooks SOAR em YAML e conectores de entrada/saída.
"""
from .connectors import JsonlConnector, SyslogConnector, default_registry, normalize
from .ingest import (SUPPORTED_FORMATS, Detection, IngestBatch, ParseResult,
                     QuarantineRecord, SchemaRegistry, UniversalConnector,
                     deduplicate_events, detect_format, event_dedup_key,
                     normalize_fields, normalize_severity,
                     parse_any, parse_many, parse_timestamp_any)
from .cases import DEFAULT_SLA, Case, CaseError, CaseManager
from .correlation import Correlator, parse_timespan
from .cti import (CtiError, Indicator, IndicatorMatch, IndicatorStore,
                  IngestResult, normalize_value, parse_confidence, refang)
from .engine import Engine
from .models import Alert, Event
from .playbooks import (DESTRUCTIVE_ACTIONS, Approval, Playbook,
                        PlaybookError, PlaybookExecutor, load_playbooks,
                        sanitize_params)
from .rules import Rule, RuleError, eval_condition, load_rules, match_value
from .soc import SocPipeline, alert_from_vuln
from .tenancy import (ROLES, ROLE_PERMISSIONS, AuditLog, AuthorizationError,
                      BreakGlassGrant, Decision, FederatedClaims,
                      OidcClaimsAdapter, PolicyEngine, Principal,
                      RoleAssignment, SamlClaimsAdapter, Session,
                      SessionManager, Tenant, TenantContext,
                      TenantEnvironment, TenantKeyring, TenantStore,
                      TenantUser, TenancyError, assignments_from_claims,
                      normalize_tenant_id)

__version__ = "0.8.0"
__all__ = [
    "Alert", "Correlator", "CtiError", "Engine", "Event", "Indicator",
    "IndicatorMatch", "IndicatorStore", "IngestResult", "JsonlConnector",
    "Playbook", "PlaybookExecutor", "PlaybookError", "Approval",
    "DESTRUCTIVE_ACTIONS", "sanitize_params", "Rule", "RuleError", "SyslogConnector",
    "default_registry", "eval_condition", "load_playbooks", "load_rules",
    "match_value", "normalize", "normalize_fields", "normalize_severity", "normalize_value",
    "parse_any", "parse_many", "parse_timestamp_any", "detect_format",
    "deduplicate_events", "event_dedup_key",
    "UniversalConnector", "SchemaRegistry", "ParseResult", "IngestBatch",
    "QuarantineRecord", "Detection", "SUPPORTED_FORMATS", "parse_confidence",
    "parse_timespan", "refang", "Case", "CaseError", "CaseManager",
    "DEFAULT_SLA", "SocPipeline", "alert_from_vuln", "ROLES", "ROLE_PERMISSIONS", "AuditLog",
    "AuthorizationError", "BreakGlassGrant", "Decision", "FederatedClaims",
    "OidcClaimsAdapter", "PolicyEngine", "Principal", "RoleAssignment",
    "SamlClaimsAdapter", "Session", "SessionManager", "Tenant",
    "TenantContext", "TenantEnvironment", "TenantKeyring", "TenantStore",
    "TenantUser", "TenancyError", "assignments_from_claims",
    "normalize_tenant_id",
]
