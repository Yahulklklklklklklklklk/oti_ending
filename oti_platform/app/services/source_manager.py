import logging

from sqlalchemy.orm import Session

from app import models
from app.sources.abuseipdb import AbuseIPDBAdapter
from app.sources.alienvault_otx import AlienVaultOTXAdapter
from app.sources.circl_hashlookup import CIRCLHashlookupAdapter
from app.sources.malwarebazaar import MalwareBazaarAdapter
from app.sources.mock_feed import MockFeedAdapter
from app.sources.urlhaus import URLhausAdapter
from app.sources.virustotal import VirusTotalAdapter

logger = logging.getLogger(__name__)

ADAPTER_REGISTRY = {
    "mock_feed": MockFeedAdapter,
    "alienvault_otx": AlienVaultOTXAdapter,
    "abuseipdb": AbuseIPDBAdapter,
    "urlhaus": URLhausAdapter,
    "circl_hashlookup": CIRCLHashlookupAdapter,
    "malwarebazaar": MalwareBazaarAdapter,
    "virustotal": VirusTotalAdapter,
}

ADAPTER_SCOPE = {
    "mock_feed": {"ip", "domain", "url", "md5", "sha1", "sha256"},
    "alienvault_otx": {"ip", "domain", "md5", "sha1", "sha256"},
    "abuseipdb": {"ip"},
    "urlhaus": {"domain", "url"},
    "circl_hashlookup": {"md5", "sha1", "sha256"},
    "malwarebazaar": {"md5", "sha1", "sha256"},
    "virustotal": {"ip", "domain", "url", "md5", "sha1", "sha256"},
}


def get_enabled_sources(db: Session):
    return (
        db.query(models.SourceConfig)
        .filter(models.SourceConfig.enabled == True)
        .order_by(models.SourceConfig.id.asc())
        .all()
    )


def build_adapters_for_indicator(db: Session, indicator_type: str):
    configs = get_enabled_sources(db)
    adapters = []

    for cfg in configs:
        adapter_cls = ADAPTER_REGISTRY.get(cfg.source_type)
        if not adapter_cls:
            logger.warning("Unknown source_type skipped: %s (id=%s)", cfg.source_type, cfg.id)
            continue

        allowed_types = ADAPTER_SCOPE.get(cfg.source_type, set())
        if indicator_type not in allowed_types:
            continue

        try:
            adapters.append(adapter_cls(cfg))
        except Exception as exc:
            logger.exception(
                "Failed to initialize adapter %s(id=%s): %s",
                cfg.source_type,
                cfg.id,
                exc,
            )

    return adapters