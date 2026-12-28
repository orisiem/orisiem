# ori_drp/app.py
"""Fachada de composição do módulo ORI DRP & TAKEDOWN."""
from __future__ import annotations

from .assets import AssetService
from .catalog import ChannelCatalog
from .evidence import EvidencePackageBuilder
from .findings import FindingService
from .hunting import HuntingBridge
from .store import Store
from .takedown import TakedownService


class OriDrp:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.store = Store(db_path)
        self.assets = AssetService(self.store)
        self.findings = FindingService(self.store)
        self.channels = ChannelCatalog(self.store)
        self.evidence = EvidencePackageBuilder(self.store)
        self.takedown = TakedownService(self.store, self.channels, self.evidence)
        self.hunting = HuntingBridge(self.findings, self.takedown)

    def bootstrap(self, actor: str = "sistema") -> int:
        """Semeia o catálogo base de canais oficiais."""
        return self.channels.seed_base(actor=actor)

    def close(self) -> None:
        self.store.close()