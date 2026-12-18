"""Health check evaluation and structured heartbeat builder for the remote agent."""

from __future__ import annotations

from datetime import datetime, timezone

from remote_agent.config import AgentConfig
from remote_agent.identity import inspect_local_certificate
from remote_agent.k8s_client import KubernetesClientManager
from remote_agent.schemas import HealthStatus, HeartbeatMessage


class AgentHealthMonitor:
    """Computes safe health state and structured heartbeats without exposing secrets."""

    def __init__(
        self,
        config: AgentConfig,
        k8s_manager: KubernetesClientManager,
    ) -> None:
        self._config = config
        self._k8s = k8s_manager
        self._last_check_at: str | None = None

    def evaluate(self) -> HealthStatus:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        self._last_check_at = now_iso

        cert_status = inspect_local_certificate(
            cert_path=self._config.cert_path,
            ca_path=self._config.ca_path,
            expected_agent_id=self._config.agent_id,
            expected_cluster_id=self._config.cluster_id,
        )
        k8s_reachable = self._k8s.check_connectivity()

        details: dict[str, str] = {}
        if not cert_status.valid and cert_status.reason:
            details["certificate"] = cert_status.reason
        if not k8s_reachable:
            details["kubernetes_api"] = "unreachable"

        if cert_status.valid and k8s_reachable:
            overall = "healthy"
        elif k8s_reachable or cert_status.valid:
            overall = "degraded"
        else:
            overall = "unhealthy"

        return HealthStatus(
            status=overall,
            agent_version=self._config.agent_version,
            cluster_id=self._config.cluster_id,
            agent_id=self._config.agent_id,
            certificate_valid=cert_status.valid,
            certificate_expires_at=(
                cert_status.expires_at.isoformat() if cert_status.expires_at else None
            ),
            kubernetes_api_reachable=k8s_reachable,
            last_check_at=now_iso,
            details=details,
        )

    def build_heartbeat(self, health: HealthStatus | None = None) -> HeartbeatMessage:
        """Build a Batch 4-ready heartbeat payload (does not transmit in Batch 3)."""
        current = health or self.evaluate()
        return HeartbeatMessage(
            agent_id=self._config.agent_id,
            cluster_id=self._config.cluster_id,
            agent_version=self._config.agent_version,
            timestamp=datetime.now(timezone.utc).isoformat(),
            health_status=current.status,
        )
