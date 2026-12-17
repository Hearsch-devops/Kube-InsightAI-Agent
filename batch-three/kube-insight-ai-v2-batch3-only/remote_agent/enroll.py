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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("remote_agent.enroll")


def main() -> int:
    try:
        config = load_config()
    except Exception as exc:
        logger.error("Invalid agent configuration: %s", exc)
        return 1

    # Token must be supplied on stdin to avoid CLI arguments, env vars, or logs.
    enrollment_token = sys.stdin.readline().strip()
    if len(enrollment_token) < 16:
        logger.error("Enrollment token missing or too short on stdin.")
        return 2

    ca_bundle = os.getenv("KUBE_INSIGHTAI_PLATFORM_CA_BUNDLE", "").strip() or None
    key_type = os.getenv("KUBE_INSIGHTAI_KEY_TYPE", "ec").strip().lower()

    output_dir = Path(
        os.getenv("KUBE_INSIGHTAI_IDENTITY_OUTPUT_DIR", str(config.cert_path.parent))
    )
    cert_path = output_dir / "tls.crt"
    key_path = output_dir / "tls.key"
    ca_path = output_dir / "ca.crt"

    try:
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
        # Drop plaintext token reference immediately after payload construction.
        enrollment_token = ""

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


if __name__ == "__main__":
    raise SystemExit(main())
