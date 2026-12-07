from fastapi import HTTPException, status


class AppException(HTTPException):
    """Base structured HTTP exception."""

    def __init__(
        self,
        status_code: int,
        detail: str,
        error_code: str = "application_error",
    ) -> None:
        super().__init__(status_code=status_code, detail=detail)
        self.error_code = error_code


class DatabaseConnectionError(AppException):
    """Raised when MongoDB cannot be configured or reached."""

    def __init__(
        self, detail: str = "Database connection is unavailable."
    ) -> None:
        super().__init__(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=detail,
            error_code="database_unavailable",
        )


class ConfigurationError(AppException):
    """Raised when required server configuration is missing."""

    def __init__(
        self, detail: str = "Server security configuration is incomplete."
    ) -> None:
        super().__init__(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
            error_code="configuration_error",
        )


class ConflictError(AppException):
    """Raised on duplicate or conflicting resource creation."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            detail=detail,
            error_code="conflict",
        )


class NotFoundError(AppException):
    """Raised when a requested resource does not exist."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=detail,
            error_code="not_found",
        )


class UnauthorizedError(AppException):
    """Raised when authentication credentials or JWT tokens are invalid/missing."""

    def __init__(self, detail: str = "Authentication required.") -> None:
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            error_code="unauthorized",
        )


class ForbiddenError(AppException):
    """Raised when the authenticated user lacks role or ownership permissions."""

    def __init__(
        self, detail: str = "You do not have permission to access this resource."
    ) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail,
            error_code="forbidden",
        )


class BadRequestError(AppException):
    """Raised when an operation or identifier violates domain rules."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=detail,
            error_code="bad_request",
        )
