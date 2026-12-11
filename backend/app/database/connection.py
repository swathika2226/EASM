import logging
from typing import Any

from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.database import Database
from pymongo.errors import ConfigurationError, PyMongoError

from app.models.collections import COLLECTIONS
from app.utils.config import get_settings
from app.utils.exceptions import DatabaseConnectionError

logger = logging.getLogger(__name__)


class MongoDBConnection:
    """Reusable PyMongo connection manager for SentinelScope."""

    def __init__(self) -> None:
        self._client: MongoClient | None = None
        self._database: Database | None = None
        self._last_error: str | None = None

    def connect(self) -> Database | None:
        """Connect to MongoDB using MONGODB_URI from environment variables."""
        settings = get_settings()
        if not settings.mongodb_uri:
            self._last_error = "MONGODB_URI is not configured."
            logger.warning(self._last_error)
            return None

        if self._client is not None and self._database is not None:
            return self._database

        try:
            self._client = MongoClient(
                settings.mongodb_uri,
                serverSelectionTimeoutMS=5000,
                connectTimeoutMS=5000,
            )
            self._database = self._client[settings.database_name]
            self._client.admin.command("ping")
            self._ensure_collections_and_indexes()
            self._last_error = None
            logger.info(
                "Connected to MongoDB database '%s'.", settings.database_name
            )
            return self._database
        except (PyMongoError, ConfigurationError, ValueError) as exc:
            self._last_error = (
                f"MongoDB connection failed ({type(exc).__name__})."
            )
            logger.error(self._last_error)
            self.close()
            return None

    def _ensure_collections_and_indexes(self) -> None:
        """Ensure all 11 collections and query/uniqueness indexes exist (no dummy data)."""
        if self._database is None:
            return

        db = self._database
        existing = set(db.list_collection_names())
        for collection_name in COLLECTIONS.values():
            if collection_name not in existing:
                db.create_collection(collection_name)

        db[COLLECTIONS["users"]].create_index(
            [("email", ASCENDING)], unique=True
        )
        db[COLLECTIONS["users"]].create_index([("role", ASCENDING)])

        db[COLLECTIONS["businesses"]].create_index([("owner_id", ASCENDING)])
        db[COLLECTIONS["businesses"]].create_index(
            [("assigned_analyst_ids", ASCENDING)]
        )

        db[COLLECTIONS["domains"]].create_index(
            [("business_id", ASCENDING), ("domain_name", ASCENDING)],
            unique=True,
        )
        db[COLLECTIONS["domains"]].create_index(
            [("verification_status", ASCENDING)]
        )

        db[COLLECTIONS["asset_inventory"]].create_index(
            [
                ("business_id", ASCENDING),
                ("asset_type", ASCENDING),
                ("asset_name", ASCENDING),
            ],
            unique=True,
        )
        db[COLLECTIONS["asset_inventory"]].create_index(
            [("business_id", ASCENDING), ("importance", ASCENDING)]
        )

        db[COLLECTIONS["discovered_assets"]].create_index(
            [("business_id", ASCENDING), ("discovered_hostname", ASCENDING)],
            unique=True,
        )
        db[COLLECTIONS["discovered_assets"]].create_index(
            [("business_id", ASCENDING), ("review_status", ASCENDING)]
        )
        db[COLLECTIONS["asset_discovery_evidence"]].create_index(
            [("business_id", ASCENDING), ("hostname", ASCENDING), ("observed_at", DESCENDING)]
        )
        db[COLLECTIONS["scans"]].create_index(
            [("business_id", ASCENDING), ("created_at", DESCENDING)]
        )
        db[COLLECTIONS["scans"]].create_index([("status", ASCENDING)])
        db[COLLECTIONS["security_findings"]].create_index(
            [("business_id", ASCENDING), ("severity", ASCENDING)]
        )
        db[COLLECTIONS["security_findings"]].create_index(
            [("business_id", ASCENDING), ("validation_status", ASCENDING)]
        )
        db[COLLECTIONS["security_findings"]].create_index(
            [("asset_id", ASCENDING)]
        )
        db[COLLECTIONS["cve_cache"]].create_index(
            [("cache_key", ASCENDING)], unique=True
        )
        db[COLLECTIONS["risk_assessments"]].create_index(
            [("business_id", ASCENDING)]
        )
        db[COLLECTIONS["business_impact_assessments"]].create_index(
            [("business_id", ASCENDING), ("created_at", DESCENDING)]
        )
        db[COLLECTIONS["priority_assessments"]].create_index(
            [("business_id", ASCENDING), ("created_at", DESCENDING)]
        )
        db[COLLECTIONS["remediation_tasks"]].create_index(
            [("business_id", ASCENDING), ("status", ASCENDING)]
        )
        db[COLLECTIONS["remediation_tasks"]].create_index(
            [("finding_id", ASCENDING)]
        )
        db[COLLECTIONS["remediation_verifications"]].create_index(
            [("business_id", ASCENDING), ("task_id", ASCENDING), ("checked_at", DESCENDING)]
        )
        db[COLLECTIONS["ai_conversations"]].create_index(
            [("user_id", ASCENDING), ("business_id", ASCENDING), ("updated_at", DESCENDING)]
        )
        db[COLLECTIONS["exposure_events"]].create_index(
            [("business_id", ASCENDING), ("detected_at", DESCENDING)]
        )
        db[COLLECTIONS["attack_surface_changes"]].create_index(
            [("business_id", ASCENDING), ("detected_at", DESCENDING)]
        )
        db[COLLECTIONS["security_posture_history"]].create_index(
            [("business_id", ASCENDING), ("calculated_at", DESCENDING)]
        )
        db[COLLECTIONS["notifications"]].create_index(
            [("business_id", ASCENDING), ("status", ASCENDING), ("created_at", DESCENDING)]
        )
        db[COLLECTIONS["security_maturity_assessments"]].create_index(
            [("business_id", ASCENDING), ("assessed_at", DESCENDING)]
        )
        db[COLLECTIONS["monitoring_schedules"]].create_index(
            [("business_id", ASCENDING), ("domain_id", ASCENDING), ("scan_type", ASCENDING)]
        )
        db[COLLECTIONS["reports"]].create_index(
            [("business_id", ASCENDING), ("generated_at", DESCENDING)]
        )

        db[COLLECTIONS["audit_logs"]].create_index(
            [("timestamp", DESCENDING)]
        )
        db[COLLECTIONS["audit_logs"]].create_index([("user_id", ASCENDING)])
        db[COLLECTIONS["audit_logs"]].create_index([("action", ASCENDING)])

    def get_database(self) -> Database:
        """Return active PyMongo Database or raise DatabaseConnectionError."""
        if self._database is None:
            self.connect()
        if self._database is None:
            raise DatabaseConnectionError(
                self._last_error
                or "MongoDB is unavailable. Verify MONGODB_URI and database connectivity."
            )
        return self._database

    def ping(self) -> dict[str, Any]:
        """Check MongoDB connectivity safely without leaking credentials."""
        settings = get_settings()
        if not settings.mongodb_uri:
            return {
                "connected": False,
                "database": settings.database_name,
                "status": "not_configured",
            }
        try:
            db = self.get_database()
            db.client.admin.command("ping")
            return {
                "connected": True,
                "database": settings.database_name,
                "status": "connected",
            }
        except (PyMongoError, DatabaseConnectionError) as exc:
            return {
                "connected": False,
                "database": settings.database_name,
                "status": "unreachable",
                "detail": str(exc.detail) if hasattr(exc, "detail") else str(exc),
            }

    def close(self) -> None:
        """Close PyMongo client connection."""
        if self._client is not None:
            self._client.close()
        self._client = None
        self._database = None


db_connection = MongoDBConnection()


def get_database() -> Database:
    """FastAPI dependency returning active SentinelScope MongoDB database."""
    return db_connection.get_database()
