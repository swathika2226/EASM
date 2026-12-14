from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

from app.database.connection import db_connection
from app.routes import (
    admin,
    ai_assistant,
    assets,
    auth,
    business_impact,
    businesses,
    cves,
    demo,
    discovery,
    domains,
    exposure_monitoring,
    findings,
    health,
    posture_ops,
    priority_advisor,
    remediation,
    reports,
    scans,
    shadow_assets,
    users,
)
from app.utils.config import get_settings
from app.utils.exceptions import AppException

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize MongoDB connection on startup and close cleanly on shutdown."""
    db_connection.connect()
    try:
        yield
    finally:
        db_connection.close()


def create_app() -> FastAPI:
    """Create and configure the SentinelScope FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="SentinelScope External Attack Surface Intelligence Platform API.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(AppException)
    async def handle_app_exception(
        _: Request, exc: AppException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "error_code": exc.error_code},
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(
        _: Request, exc: HTTPException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "detail": "Validation failed for request payload.",
                "errors": jsonable_encoder(exc.errors()),
            },
        )

    @app.exception_handler(PyMongoError)
    async def handle_pymongo_error(
        _: Request, exc: PyMongoError
    ) -> JSONResponse:
        logger.error("MongoDB error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": "Database operation failed. Please try again later.",
                "error_code": "database_error",
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        _: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception("Unhandled error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal server error occurred."},
        )

    app.include_router(health.router, prefix="/api")
    app.include_router(auth.router, prefix="/api")
    app.include_router(users.router, prefix="/api")
    app.include_router(businesses.router, prefix="/api")
    app.include_router(domains.router, prefix="/api")
    app.include_router(assets.router, prefix="/api")
    app.include_router(discovery.router, prefix="/api")
    app.include_router(scans.router, prefix="/api")
    app.include_router(findings.router, prefix="/api")
    app.include_router(cves.router, prefix="/api")
    app.include_router(shadow_assets.router, prefix="/api")
    app.include_router(business_impact.router, prefix="/api")
    app.include_router(priority_advisor.router, prefix="/api")
    app.include_router(remediation.router, prefix="/api")
    app.include_router(ai_assistant.router, prefix="/api")
    app.include_router(exposure_monitoring.router, prefix="/api")
    app.include_router(reports.router, prefix="/api")
    app.include_router(posture_ops.router, prefix="/api")
    app.include_router(demo.router, prefix="/api")
    app.include_router(admin.router, prefix="/api")

    return app


app = create_app()
