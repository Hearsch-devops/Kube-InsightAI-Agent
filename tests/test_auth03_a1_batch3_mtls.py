"""Real TLS + Uvicorn MTLSHeaderSanitizingH11Protocol integration tests (ADR-AUTH-03-A1 Batch 3)."""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import ssl
import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.signer import (
    CASignerService,
    MTLSHeaderSanitizingH11Protocol,
    NonceReplayCache,
    PEER_CERT_DER_SCOPE_KEY,
    RemoteMTLSCASignerClient,
    SignerAuthorizationError,
    SignerConfig,
    SignerConfigurationError,
    SignerTransportConfig,
    SigningRequest,
    create_signer_app,
    get_default_signer_client,
)
from app.signer.tls_protocol import (
    build_client_ssl_context,
    build_server_ssl_context,
    strip_spoofable_cert_headers,
)
from app.signer.transport import SIGN_ENDPOINT_PATH


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _gen_rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _issue_ca(cn: str) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = _gen_rsa()
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _issue_leaf(
    ca_cert: x509.Certificate,
    ca_key: rsa.RSAPrivateKey,
    *,
    cn: str,
    eku: ExtendedKeyUsageOID,
    ip_sans: list[str] | None = None,
    dns_sans: list[str] | None = None,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = _gen_rsa()
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    sans: list[x509.GeneralName] = []
    for ip_str in ip_sans or []:
        sans.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
    for dns in dns_sans or []:
        sans.append(x509.DNSName(dns))
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    cert = builder.sign(ca_key, hashes.SHA256())
    return cert, key


def _write_cert_key(directory: Path, prefix: str, cert: x509.Certificate, key: rsa.RSAPrivateKey | None = None) -> tuple[str, str]:
    cert_path = directory / f"{prefix}.crt"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path = directory / f"{prefix}.key"
    if key is not None:
        key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        os.chmod(key_path, 0o600)
    return str(cert_path), str(key_path)


def _agent_csr_and_pub() -> tuple[str, str]:
    agent_key = _gen_rsa()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent-csr")]))
        .sign(agent_key, hashes.SHA256())
    )
    pub_pem = agent_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return pub_pem, csr_pem


class _LiveMTLSServer:
    """Background Uvicorn server running real TLS + MTLSHeaderSanitizingH11Protocol."""

    def __init__(
        self,
        app: object,
        *,
        server_cert_path: str,
        server_key_path: str,
        client_ca_cert_path: str,
        port: int,
    ) -> None:
        self.port = port
        self.config = uvicorn.Config(
            app=app,  # type: ignore[arg-type]
            host="127.0.0.1",
            port=port,
            http=MTLSHeaderSanitizingH11Protocol,
            ssl_certfile=server_cert_path,
            ssl_keyfile=server_key_path,
            ssl_ca_certs=client_ca_cert_path,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
            log_level="error",
        )
        self.server = uvicorn.Server(self.config)
        self._thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        if not self.server.started:
            raise RuntimeError("Uvicorn mTLS test server failed to start.")

    def stop(self) -> None:
        self.server.should_exit = True
        self._thread.join(timeout=5.0)


class TestRemoteMTLSSignerIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp_dir = Path(cls._tmp.name)

        cls.root_ca_cert, cls.root_ca_key = _issue_ca("Kube-InsightAI Test Root CA")
        cls.rogue_ca_cert, cls.rogue_ca_key = _issue_ca("Rogue Untrusted CA")

        cls.server_cert, cls.server_key = _issue_leaf(
            cls.root_ca_cert,
            cls.root_ca_key,
            cn="signer.internal",
            eku=ExtendedKeyUsageOID.SERVER_AUTH,
            ip_sans=["127.0.0.1"],
            dns_sans=["localhost"],
        )
        cls.auth_client_cert, cls.auth_client_key = _issue_leaf(
            cls.root_ca_cert,
            cls.root_ca_key,
            cn="enrollment-authority",
            eku=ExtendedKeyUsageOID.CLIENT_AUTH,
        )
        cls.wrong_cn_client_cert, cls.wrong_cn_client_key = _issue_leaf(
            cls.root_ca_cert,
            cls.root_ca_key,
            cn="unauthorized-caller",
            eku=ExtendedKeyUsageOID.CLIENT_AUTH,
        )
        cls.rogue_client_cert, cls.rogue_client_key = _issue_leaf(
            cls.rogue_ca_cert,
            cls.rogue_ca_key,
            cn="enrollment-authority",
            eku=ExtendedKeyUsageOID.CLIENT_AUTH,
        )

        cls.ca_cert_path, cls.ca_key_path = _write_cert_key(
            cls.tmp_dir, "root_ca", cls.root_ca_cert, cls.root_ca_key
        )
        cls.rogue_ca_path, _ = _write_cert_key(cls.tmp_dir, "rogue_ca", cls.rogue_ca_cert)
        cls.server_cert_path, cls.server_key_path = _write_cert_key(
            cls.tmp_dir, "server", cls.server_cert, cls.server_key
        )
        cls.auth_client_cert_path, cls.auth_client_key_path = _write_cert_key(
            cls.tmp_dir, "auth_client", cls.auth_client_cert, cls.auth_client_key
        )
        cls.wrong_cn_cert_path, cls.wrong_cn_key_path = _write_cert_key(
            cls.tmp_dir, "wrong_cn", cls.wrong_cn_client_cert, cls.wrong_cn_client_key
        )
        cls.rogue_client_cert_path, cls.rogue_client_key_path = _write_cert_key(
            cls.tmp_dir, "rogue_client", cls.rogue_client_cert, cls.rogue_client_key
        )

        cls.signer_service = CASignerService(
            SignerConfig(ca_cert_path=cls.ca_cert_path, ca_key_path=cls.ca_key_path)
        )
        cls.replay_cache = NonceReplayCache(ttl_seconds=60.0)
        cls.signer_app = create_signer_app(
            cls.signer_service,
            client_ca_cert_pem=cls.root_ca_cert.public_bytes(serialization.Encoding.PEM),
            allowed_caller_cns=frozenset({"enrollment-authority"}),
            replay_cache=cls.replay_cache,
        )
        cls.port = _free_port()
        cls.base_url = f"https://127.0.0.1:{cls.port}"
        cls.live_server = _LiveMTLSServer(
            cls.signer_app,
            server_cert_path=cls.server_cert_path,
            server_key_path=cls.server_key_path,
            client_ca_cert_path=cls.ca_cert_path,
            port=cls.port,
        )
        cls.live_server.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.live_server.stop()
        cls._tmp.cleanup()

    def test_authenticated_mtls_signing_succeeds(self) -> None:
        client = RemoteMTLSCASignerClient(
            SignerTransportConfig(
                signer_url=self.base_url,
                client_cert_path=self.auth_client_cert_path,
                client_key_path=self.auth_client_key_path,
                server_ca_cert_path=self.ca_cert_path,
                timeout_seconds=5.0,
            )
        )
        pub_pem, csr_pem = _agent_csr_and_pub()
        resp = client.sign_client_certificate(
            SigningRequest(
                cluster_id=str(uuid.uuid4()),
                agent_id=str(uuid.uuid4()),
                public_key_pem=pub_pem,
                csr_pem=csr_pem,
                enrollment_tx_id=str(uuid.uuid4()),
            )
        )
        self.assertIn("BEGIN CERTIFICATE", resp.certificate_pem)
        self.assertNotIn("PRIVATE KEY", resp.certificate_pem)

    def test_unauthorized_cn_rejected_with_403(self) -> None:
        client = RemoteMTLSCASignerClient(
            SignerTransportConfig(
                signer_url=self.base_url,
                client_cert_path=self.wrong_cn_cert_path,
                client_key_path=self.wrong_cn_key_path,
                server_ca_cert_path=self.ca_cert_path,
                timeout_seconds=5.0,
            )
        )
        pub_pem, csr_pem = _agent_csr_and_pub()
        with self.assertRaises(SignerAuthorizationError):
            client.sign_client_certificate(
                SigningRequest(
                    cluster_id=str(uuid.uuid4()),
                    agent_id=str(uuid.uuid4()),
                    public_key_pem=pub_pem,
                    csr_pem=csr_pem,
                )
            )

    def test_untrusted_client_ca_rejected_at_tls_handshake(self) -> None:
        client = RemoteMTLSCASignerClient(
            SignerTransportConfig(
                signer_url=self.base_url,
                client_cert_path=self.rogue_client_cert_path,
                client_key_path=self.rogue_client_key_path,
                server_ca_cert_path=self.ca_cert_path,
                timeout_seconds=5.0,
            )
        )
        pub_pem, csr_pem = _agent_csr_and_pub()
        with self.assertRaises(SignerConfigurationError):
            client.sign_client_certificate(
                SigningRequest(
                    cluster_id=str(uuid.uuid4()),
                    agent_id=str(uuid.uuid4()),
                    public_key_pem=pub_pem,
                    csr_pem=csr_pem,
                )
            )

    def test_wrong_server_ca_rejected_by_client(self) -> None:
        client = RemoteMTLSCASignerClient(
            SignerTransportConfig(
                signer_url=self.base_url,
                client_cert_path=self.auth_client_cert_path,
                client_key_path=self.auth_client_key_path,
                server_ca_cert_path=self.rogue_ca_path,
                timeout_seconds=5.0,
            )
        )
        pub_pem, csr_pem = _agent_csr_and_pub()
        with self.assertRaises(SignerConfigurationError):
            client.sign_client_certificate(
                SigningRequest(
                    cluster_id=str(uuid.uuid4()),
                    agent_id=str(uuid.uuid4()),
                    public_key_pem=pub_pem,
                    csr_pem=csr_pem,
                )
            )

    def test_no_client_cert_rejected_at_tls_handshake(self) -> None:
        ctx = ssl.create_default_context(cafile=self.ca_cert_path)
        with self.assertRaises((httpx.HTTPError, ssl.SSLError, OSError)):
            with httpx.Client(verify=ctx, timeout=5.0) as client:
                client.post(f"{self.base_url}{SIGN_ENDPOINT_PATH}", json={})

    def test_replay_nonce_and_oversized_payload_rejected(self) -> None:
        ctx = build_client_ssl_context(
            client_cert_path=self.auth_client_cert_path,
            client_key_path=self.auth_client_key_path,
            server_ca_cert_path=self.ca_cert_path,
        )
        pub_pem, csr_pem = _agent_csr_and_pub()
        nonce = secrets.token_hex(16)
        payload = {
            "cluster_id": str(uuid.uuid4()),
            "agent_id": str(uuid.uuid4()),
            "public_key_pem": pub_pem,
            "csr_pem": csr_pem,
            "request_nonce": nonce,
            "request_timestamp": datetime.now(timezone.utc).isoformat(),
        }
        with httpx.Client(verify=ctx, timeout=5.0) as client:
            r1 = client.post(f"{self.base_url}{SIGN_ENDPOINT_PATH}", json=payload)
            self.assertEqual(r1.status_code, 200)
            r2 = client.post(f"{self.base_url}{SIGN_ENDPOINT_PATH}", json=payload)
            self.assertEqual(r2.status_code, 409)
            r_big = client.post(
                f"{self.base_url}{SIGN_ENDPOINT_PATH}",
                content=b"{" + b"a" * 60000 + b"}",
                headers={"content-type": "application/json"},
            )
            self.assertEqual(r_big.status_code, 413)

    def test_unreachable_signer_fails_closed_no_in_process_fallback(self) -> None:
        dead_port = _free_port()
        client = RemoteMTLSCASignerClient(
            SignerTransportConfig(
                signer_url=f"https://127.0.0.1:{dead_port}",
                client_cert_path=self.auth_client_cert_path,
                client_key_path=self.auth_client_key_path,
                server_ca_cert_path=self.ca_cert_path,
                timeout_seconds=1.0,
            )
        )
        pub_pem, csr_pem = _agent_csr_and_pub()
        with self.assertRaises(SignerConfigurationError):
            client.sign_client_certificate(
                SigningRequest(
                    cluster_id=str(uuid.uuid4()),
                    agent_id=str(uuid.uuid4()),
                    public_key_pem=pub_pem,
                    csr_pem=csr_pem,
                )
            )

    def test_production_default_fails_closed_without_remote_config(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SignerConfigurationError):
                get_default_signer_client()

    def test_spoofable_headers_stripped(self) -> None:
        headers = [
            (b"host", b"example.local"),
            (b"X-Kube-InsightAI-Client-Cert", b"fake-cert"),
            (b"x-forwarded-client-cert", b"fake"),
            (b"ssl-client-cert", b"fake"),
            (b"content-type", b"application/json"),
        ]
        cleaned = strip_spoofable_cert_headers(headers)
        self.assertEqual(
            cleaned,
            [(b"host", b"example.local"), (b"content-type", b"application/json")],
        )

    def test_direct_asgi_invocation_cannot_spoof_peer_cert(self) -> None:
        # Calling app without MTLSHeaderSanitizingH11Protocol leaves PEER_CERT_DER_SCOPE_KEY unset -> 401.
        import asyncio
        import json

        async def _call() -> int:
            status_holder: list[int] = []
            body = json.dumps({"request_nonce": secrets.token_hex(16)}).encode()
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": SIGN_ENDPOINT_PATH,
                "raw_path": SIGN_ENDPOINT_PATH.encode(),
                "query_string": b"",
                "headers": [(b"x-kube-insightai-client-cert", b"spoofed")],
            }
            sent = False

            async def receive() -> dict:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            async def send(msg: dict) -> None:
                if msg["type"] == "http.response.start":
                    status_holder.append(msg["status"])

            await self.signer_app(scope, receive, send)
            return status_holder[0]

        self.assertEqual(asyncio.run(_call()), 401)
        self.assertEqual(PEER_CERT_DER_SCOPE_KEY, "kiai_verified_peer_der")


if __name__ == "__main__":
    unittest.main()
