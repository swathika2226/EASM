
from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status
from pymongo.database import Database

from app.authentication.jwt_handler import (
    ACCESS_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
)
from app.authorization.permissions import (
    get_current_user,
    get_optional_current_user,
)
from app.database.connection import get_database
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
)
from app.schemas.user import UserResponse
from app.services import auth_service
from app.utils.config import get_settings
from app.utils.exceptions import UnauthorizedError

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _cookie_samesite(cookie_secure: bool) -> str:
    """Use SameSite=None only with Secure=True (HTTPS); otherwise SameSite=Lax for localhost HTTP."""
    return "none" if cookie_secure else "lax"


def _set_auth_cookies(
    response: Response, access_token: str, refresh_token: str
) -> None:
    settings = get_settings()
    samesite = _cookie_samesite(settings.cookie_secure)
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=access_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=samesite,
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=samesite,
        max_age=settings.refresh_token_expire_days * 24 * 60 * 60,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    settings = get_settings()
    samesite = _cookie_samesite(settings.cookie_secure)
    for cookie_name in (ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME):
        response.delete_cookie(
            key=cookie_name,
            httponly=True,
            secure=settings.cookie_secure,
            samesite=samesite,
            path="/",
        )


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_endpoint(
    payload: RegisterRequest,
    response: Response,
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """Register a new Client user account and issue HttpOnly JWT session cookies."""
    user, access_token, refresh_token = auth_service.register_client(db, payload)
    _set_auth_cookies(response, access_token, refresh_token)
    return {
        "user": user,
        "token_type": "bearer",
        "message": "Client account registered and signed in successfully.",
    }


@router.post("/login", response_model=AuthResponse)
def login_endpoint(
    payload: LoginRequest,
    response: Response,
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """Authenticate user credentials and set HttpOnly JWT cookies."""
    user, access_token, refresh_token = auth_service.authenticate_user(
        db, payload
    )
    _set_auth_cookies(response, access_token, refresh_token)
    return {
        "user": user,
        "token_type": "bearer",
        "message": "Signed in successfully.",
    }


@router.post("/refresh", response_model=AuthResponse)
def refresh_endpoint(
    request: Request,
    response: Response,
    payload: RefreshRequest | None = None,
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """Refresh expired access token using HttpOnly refresh cookie."""
    token = request.cookies.get(REFRESH_COOKIE_NAME) or (
        payload.refresh_token if payload else None
    )
    if not token:
        raise UnauthorizedError("Refresh token is missing.")

    user, access_token, refresh_token = auth_service.refresh_session(db, token)
    _set_auth_cookies(response, access_token, refresh_token)
    return {
        "user": user,
        "token_type": "bearer",
        "message": "Session refreshed.",
    }


@router.get("/me", response_model=UserResponse)
def me_endpoint(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the currently authenticated user profile."""
    return current_user


@router.post("/logout")
def logout_endpoint(
    response: Response,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] | None = Depends(get_optional_current_user),
) -> dict[str, str]:
    """Clear HttpOnly authentication cookies and record logout audit event."""
    auth_service.record_logout(db, current_user)
    _clear_auth_cookies(response)
    return {"message": "Signed out successfully."}
