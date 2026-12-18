"""Bootstrap enrollment CLI reading the one-time token strictly from stdin."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from remote_agent.config import load_config
from remote_agent.identity import (
    IdentityError,
    build_enrollment_payload,
    generate_key_and_csr,
    save_identity_atomically,
    submit_enrollment,
)

MAX_TOKEN_LENGTH = 256

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("remote_agent.enroll")


def _read_enrollment_token() -> str:
    """Read a bounded token from stdin without silently trimming its contents."""
    raw = sys.stdin.readline(MAX_TOKEN_LENGTH + 2)

    if not raw:
        raise ValueError("Enrollment token was not supplied.")

    if len(raw) > MAX_TOKEN_LENGTH + 1 and not raw.endswith("\n"):
        raise ValueError("Enrollment token exceeds the maximum permitted length.")

    token = raw.removesuffix("\n").removesuffix("\r")

    if not 16 <= len(token) <= MAX_TOKEN_LENGTH:
        raise ValueError("Enrollment token has an invalid length.")

    if any(character.isspace() for character in token):
        raise ValueError("Enrollment token contains invalid whitespace.")

    return token


def _validate_ca_bundle(value: str | None) -> str | None:
    """Validate an optional platform CA bundle before making a network request."""
    if not value:
        return None

    path = Path(value).expanduser()

    if not path.is_absolute():
        raise ValueError("Platform CA bundle path must be absolute.")

    if not path.is_file():
        raise ValueError("Platform CA bundle must be an existing regular file.")

    if not os.access(path, os.R_OK):
        raise ValueError("Platform CA bundle is not readable.")

    return str(path.resolve(strict=True))


def main() -> int:
    try:
        config = load_config()
    except Exception as exc:
        logger.error("Invalid agent configuration: %s", exc)
        return 1

    try:
        enrollment_token = _read_enrollment_token()
    except ValueError as exc:
        logger.error("%s", exc)
        return 2

    try:
        ca_bundle = _validate_ca_bundle(
            os.getenv("KUBE_INSIGHTAI_PLATFORM_CA_BUNDLE", "").strip() or None
        )

        key_type = os.getenv("KUBE_INSIGHTAI_KEY_TYPE", "ec").strip().lower()

        output_dir_value = os.getenv(
            "KUBE_INSIGHTAI_IDENTITY_OUTPUT_DIR",
            str(config.cert_path.parent),
        ).strip()

        if not output_dir_value:
            raise ValueError("Identity output directory is empty.")

        output_dir = Path(output_dir_value).expanduser()

        if not output_dir.is_absolute():
            raise ValueError("Identity output directory must be absolute.")

        output_dir = output_dir.resolve(strict=False)

        if output_dir.exists() and not output_dir.is_dir():
            raise ValueError("Identity output path is not a directory.")

        cert_path = output_dir / "tls.crt"
        key_path = output_dir / "tls.key"
        ca_path = output_dir / "ca.crt"

        identity_req = generate_key_and_csr(
            cluster_id=config.cluster_id,
            agent_id=config.agent_id,
            key_type=key_type,
        )

        payload = build_enrollment_payload(
            cluster_id=config.cluster_id,
            agent_id=config.agent_id,
            enrollment_token=enrollment_token,
            identity_request=identity_req,
            agent_version=config.agent_version,
        )

        result = submit_enrollment(
            api_url=config.api_url,
            payload=payload,
            ca_bundle_path=ca_bundle,
            timeout_seconds=config.request_timeout_seconds,
        )

        status = save_identity_atomically(
            cert_path=cert_path,
            key_path=key_path,
            ca_path=ca_path,
            certificate_pem=result.certificate,
            private_key_pem=identity_req.private_key_pem,
            ca_certificate_pem=result.ca_certificate,
            expected_agent_id=config.agent_id,
            expected_cluster_id=config.cluster_id,
        )

        logger.info(
            "Enrollment succeeded for cluster=%s agent=%s expires_at=%s",
            config.cluster_id,
            config.agent_id,
            status.expires_at.isoformat() if status.expires_at else "unknown",
        )
        return 0

    except IdentityError as exc:
        logger.error("Enrollment error: %s", exc)
        return 3
    except Exception as exc:
        logger.error("Unexpected enrollment error: %s", type(exc).__name__)
        return 4
    finally:
        enrollment_token = ""


if __name__ == "__main__":
    raise SystemExit(main())
