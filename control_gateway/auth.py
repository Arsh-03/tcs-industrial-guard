"""JWT authentication helpers and FastAPI dependencies for Control Gateway."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

import jwt
from fastapi import Header, HTTPException, status

ALLOWED_ROLES = ("viewer", "operator", "supervisor")
RoleLiteral = Literal["viewer", "operator", "supervisor"]
_DEFAULT_JWT_SECRET = "tcs-industrial-guard-dev-secret"
_DEFAULT_JWT_ALGORITHM = "HS256"


def _get_jwt_secret() -> str:
    secret = os.environ.get("GATEWAY_JWT_SECRET")
    if secret is None:
        return _DEFAULT_JWT_SECRET
    if not secret.strip():
        raise ValueError("GATEWAY_JWT_SECRET must not be empty.")
    return secret


def _get_jwt_algorithm() -> str:
    algorithm = os.environ.get("GATEWAY_JWT_ALGORITHM")
    if algorithm is None:
        return _DEFAULT_JWT_ALGORITHM
    cleaned = algorithm.strip()
    if not cleaned or cleaned.lower() == "none":
        raise ValueError("GATEWAY_JWT_ALGORITHM must not be empty or 'none'.")
    return cleaned


def create_access_token(
    role: str,
    sub: str = "demo-user",
    expires_minutes: int = 60,
) -> str:
    """Create a signed JWT carrying the caller's role claim."""
    if role not in ALLOWED_ROLES:
        raise ValueError(f"Unsupported role '{role}'. Must be one of {ALLOWED_ROLES}.")
    secret = _get_jwt_secret()
    algorithm = _get_jwt_algorithm()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=expires_minutes),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def verify_jwt_token(authorization: Optional[str]) -> RoleLiteral:
    """Verify an Authorization: Bearer <token> header and return the validated role."""
    if not authorization or not authorization.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must use Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = parts[1].strip()
    try:
        secret = _get_jwt_secret()
        algorithm = _get_jwt_algorithm()
        claims = jwt.decode(token, secret, algorithms=[algorithm])
    except (jwt.PyJWTError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired JWT token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    role = claims.get("role") if isinstance(claims, dict) else None
    if not isinstance(role, str) or role not in ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT token missing a valid role claim.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return role  # type: ignore[return-value]


def require_gateway_role(
    authorization: Optional[str] = Header(default=None),
) -> RoleLiteral:
    """FastAPI dependency extracting and verifying the caller's role from JWT."""
    return verify_jwt_token(authorization)
