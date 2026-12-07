from fastapi.testclient import TestClient

from app.main import app


def test_health_endpoint_returns_200_and_database_status() -> None:
    with TestClient(app) as client:
        response = client.get("/api/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "SentinelScope API"
    assert payload["database"]["database"] == "sentinelscope_db"
    assert payload["status"] in ("ok", "degraded")


def test_cors_allows_existing_react_frontend_origin() -> None:
    with TestClient(app) as client:
        response = client.options(
            "/api/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )

    assert response.status_code == 200
    assert (
        response.headers.get("access-control-allow-origin")
        == "http://localhost:5173"
    )
