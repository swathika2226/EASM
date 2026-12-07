from datetime import datetime, timezone
from typing import Any

from app.database.connection import db_connection


def get_health_status() -> dict[str, Any]:
    """Build health status payload using live MongoDB ping diagnostics."""
    db_status = db_connection.ping()
    return {
        "status": "ok" if db_status.get("connected") else "degraded",
        "service": "SentinelScope API",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": db_status,
    }
