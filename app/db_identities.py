"""Dedicated PostgreSQL service-identity engines and session boundaries (AUTH-03-A1 Option A).

Separates privileged cluster-state database operations from the ordinary
application login (``kube_insightai_app``):

- ``CENTRAL_AGENT_DATABASE_URL`` -> ``svc_central_agent``
    Used exclusively for agent WebSocket connection registration, heartbeats,
    stale-heartbeat sweeps, and disconnects.
- ``ENROLLMENT_ADMIN_DATABASE_URL`` -> ``svc_enrollment_admin``
    Used exclusively for administrative cluster revocation (``revoke_cluster``)
    and authorized enrollment-admin transitions.

Security invariants:
- Never hardcodes credentials or embeds default URLs.
- Never logs or includes connection URLs, usernames, or passwords in errors.
- Never silently falls back to ``DATABASE_URL`` / ``SessionLocal``
  (``kube_insightai_app``) when a dedicated identity URL is missing or fails.
- Uses separate SQLAlchemy connection pools with ``pool_pre_ping=True``.
- Requires ``postgresql+psycopg://`` unless ``KUBE_INSIGHTAI_TESTING=1`` and
  an explicit ``sqlite:///`` test URL is configured.
"""

from __future__ import annotations

import os
import threading
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

CENTRAL_AGENT_ENV_VAR = "CENTRAL_AGENT_DATABASE_URL"
ENROLLMENT_ADMIN_ENV_VAR = "ENROLLMENT_ADMIN_DATABASE_URL"

_LOCK = threading.Lock()
_ENGINES: dict[str, Engine] = {}
_SESSION_FACTORIES: dict[str, sessionmaker[Session]] = {}


class DatabaseIdentityError(RuntimeError):
    """Sanitized base exception for dedicated DB identity configuration errors."""


class DatabaseIdentityNotConfiguredError(DatabaseIdentityError):
    """Raised when a required dedicated service-identity DB URL is missing.

    Deliberately never falls back to the ordinary application database identity.
    """


def _validate_identity_url(env_var: str, raw_url: str | None) -> str:
    url = (raw_url or "").strip()
    if not url:
        raise DatabaseIdentityNotConfiguredError(
            f"Dedicated database identity environment variable '{env_var}' is not configured. "
            "Refusing to fall back to the ordinary application database identity."
        )

    if url.startswith("postgresql+psycopg://"):
        return url

    allow_sqlite = os.getenv("KUBE_INSIGHTAI_TESTING") == "1"
    if allow_sqlite and url.startswith("sqlite:///"):
        return url

    raise DatabaseIdentityError(
        f"Environment variable '{env_var}' must use the 'postgresql+psycopg://' driver."
    )


def _get_or_create_session_factory(env_var: str) -> sessionmaker[Session]:
    url = _validate_identity_url(env_var, os.getenv(env_var))
    with _LOCK:
        cached = _SESSION_FACTORIES.get(env_var)
        if cached is not None:
            cached_url = _ENGINES[env_var].url.render_as_string(hide_password=False)
            if cached_url == url:
                return cached
            # Environment changed (e.g. between tests): replace cleanly.
            _ENGINES.pop(env_var).dispose()
            _SESSION_FACTORIES.pop(env_var, None)

        pool_kwargs = (
            {"connect_args": {"check_same_thread": False}}
            if url.startswith("sqlite:///")
            else {"pool_pre_ping": True, "pool_size": 5, "max_overflow": 5}
        )
        engine = create_engine(url, **pool_kwargs)
        factory = sessionmaker(
            bind=engine,
            autoflush=False,
            expire_on_commit=False,
        )
        _ENGINES[env_var] = engine
        _SESSION_FACTORIES[env_var] = factory
        return factory


def get_central_agent_engine() -> Engine:
    """Return the dedicated SQLAlchemy Engine for ``svc_central_agent``."""
    _get_or_create_session_factory(CENTRAL_AGENT_ENV_VAR)
    with _LOCK:
        return _ENGINES[CENTRAL_AGENT_ENV_VAR]


def get_enrollment_admin_engine() -> Engine:
    """Return the dedicated SQLAlchemy Engine for ``svc_enrollment_admin``."""
    _get_or_create_session_factory(ENROLLMENT_ADMIN_ENV_VAR)
    with _LOCK:
        return _ENGINES[ENROLLMENT_ADMIN_ENV_VAR]


@contextmanager
def central_agent_session() -> Iterator[Session]:
    """Yield a transactional Session bound exclusively to ``svc_central_agent``.

    Rolls back on unhandled exceptions and always closes the session cleanly.
    Never falls back to ``kube_insightai_app``.
    """
    factory = _get_or_create_session_factory(CENTRAL_AGENT_ENV_VAR)
    session = factory()
    try:
        yield session
    except Exception:
        try:
            session.rollback()
        except Exception:
            pass
        raise
    finally:
        session.close()


@contextmanager
def enrollment_admin_session() -> Iterator[Session]:
    """Yield a transactional Session bound exclusively to ``svc_enrollment_admin``.

    Rolls back on unhandled exceptions and always closes the session cleanly.
    Never falls back to ``kube_insightai_app`` or ``svc_central_agent``.
    """
    factory = _get_or_create_session_factory(ENROLLMENT_ADMIN_ENV_VAR)
    session = factory()
    try:
        yield session
    except Exception:
        try:
            session.rollback()
        except Exception:
            pass
        raise
    finally:
        session.close()


def dispose_identity_engines() -> None:
    """Dispose all dedicated service-identity connection pools during shutdown."""
    with _LOCK:
        engines = list(_ENGINES.values())
        _ENGINES.clear()
        _SESSION_FACTORIES.clear()
    for engine in engines:
        try:
            engine.dispose()
        except Exception:
            pass
