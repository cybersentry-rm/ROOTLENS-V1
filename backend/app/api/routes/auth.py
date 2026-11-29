from functools import lru_cache
import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.config.settings import Settings, get_settings
from app.services.auth import AuthStore

router = APIRouter(prefix="/auth", tags=["authentication"])
bearer_scheme = HTTPBearer(auto_error=False)


@lru_cache
def get_auth_store() -> AuthStore:
    settings = get_settings()
    return AuthStore(
        settings.data_dir / "investigations.sqlite3",
        settings.session_ttl_seconds,
    )


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)


def _validate_email(email: str) -> bool:
    name, separator, domain = email.strip().rpartition("@")
    return bool(separator and name and "." in domain and not domain.startswith("."))


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"code": "unauthorized", "message": "Sign in to continue."},
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    store: Annotated[AuthStore, Depends(get_auth_store)],
) -> dict[str, Any]:
    if credentials is None:
        raise _unauthorized()
    user = store.get_user(credentials.credentials)
    if user is None:
        raise _unauthorized()
    return user


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(
    credentials: Credentials,
    store: Annotated[AuthStore, Depends(get_auth_store)],
) -> dict[str, Any]:
    if not _validate_email(credentials.email):
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_email", "message": "Enter a valid email address."},
        )
    try:
        user = store.register(credentials.email, credentials.password)
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail={"code": "email_in_use", "message": "An account with this email already exists."},
        ) from error
    return user


@router.post("/login")
def login(
    credentials: Credentials,
    store: Annotated[AuthStore, Depends(get_auth_store)],
) -> dict[str, Any]:
    session = store.create_session(credentials.email, credentials.password)
    if session is None:
        raise HTTPException(
            status_code=401,
            detail={"code": "invalid_credentials", "message": "Email or password is incorrect."},
        )
    user, token = session
    return {"user": user, "access_token": token, "token_type": "bearer"}


@router.get("/me")
def me(user: Annotated[dict[str, Any], Depends(get_current_user)]) -> dict[str, Any]:
    return user


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    store: Annotated[AuthStore, Depends(get_auth_store)],
) -> None:
    if credentials:
        store.revoke_session(credentials.credentials)
