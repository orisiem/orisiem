"""Conectores CTI do ORI SIEM — parser + mock, sem rede e sem chave.

Provedores: MISP, OpenCTI, STIX/TAXII, AlienVault OTX, AbuseIPDB, URLhaus,
MalwareBazaar e ThreatFox. Cada um normaliza a forma pública de
resposta do provedor para :class:`NormalizedIOC`, com dedupe,
fusão de confiança por fonte e TTL por tipo/provedor.

Uso offline (demo/teste)::

    from ori_cti_connectors import fetch_all_mock
    result = fetch_all_mock()          # fixtures inventadas, zero rede
    for ioc in result.active(min_confidence=60):
        print(ioc.type, ioc.value, ioc.confidence, ioc.sources)

Uso com payload já obtido (ex.: arquivo exportado)::

    from ori_cti_connectors import parse_payload
    result = parse_payload("misp", payload_dict)

Transporte real é injetado pelo chamador (chave no cofre, fora
deste pacote); sem transporte, ``fetch`` cai no mock — nunca abre
rede por conta própria. Ver README.md do pacote.
"""
from .connectors_cti import (CONNECTORS, AbuseIPDBConnector, BaseConnector,
                             ConnectorConfig, ConnectorRequest, MISPConnector,
                             MalwareBazaarConnector, MockTransport,
                             OTXConnector, OpenCTIConnector, TaxiiConnector,
                             ThreatFoxConnector, Transport, URLhausConnector,
                             UnconfiguredTransport, aggregate_results,
                             fetch_all_mock, get_connector, ingest_into_store,
                             parse_payload)
from .fixtures import PROVIDERS, all_mock_payloads, mock_payload
from .models import (DEFAULT_TTL_DAYS, HALF_LIFE_DAYS, IOC_TYPES,
                     ConnectorError, ConnectorResult, NormalizedIOC,
                     active_iocs, dedupe_iocs, make_ioc, normalize_ioc,
                     parse_confidence, refang)

__version__ = "0.1.0"
__all__ = [
    "CONNECTORS", "DEFAULT_TTL_DAYS", "HALF_LIFE_DAYS", "IOC_TYPES",
    "PROVIDERS", "AbuseIPDBConnector", "BaseConnector", "ConnectorConfig",
    "ConnectorError", "ConnectorRequest", "ConnectorResult", "MISPConnector",
    "MalwareBazaarConnector", "MockTransport", "NormalizedIOC",
    "OTXConnector", "OpenCTIConnector", "TaxiiConnector",
    "ThreatFoxConnector", "Transport",
    "URLhausConnector", "UnconfiguredTransport", "active_iocs",
    "aggregate_results", "all_mock_payloads", "dedupe_iocs", "fetch_all_mock",
    "get_connector", "ingest_into_store", "make_ioc", "mock_payload",
    "normalize_ioc", "parse_confidence", "parse_payload", "refang",
]
