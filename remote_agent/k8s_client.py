"""Centralized Kubernetes client manager for the remote agent."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


class KubernetesClientError(RuntimeError):
    """Raised when the Kubernetes client cannot be initialized or reached."""


class KubernetesClientManager:
    """Manages shared Kubernetes API client instances with timeouts."""

    def __init__(
        self,
        *,
        request_timeout_seconds: int = 15,
        core_v1: Any | None = None,
        apps_v1: Any | None = None,
        networking_v1: Any | None = None,
        custom_objects: Any | None = None,
        batch_v1: Any | None = None,
        autoscaling_v2: Any | None = None,
        discovery_v1: Any | None = None,
    ) -> None:
        self.request_timeout_seconds = max(1, request_timeout_seconds)
        self._core_v1 = core_v1
        self._apps_v1 = apps_v1
        self._networking_v1 = networking_v1
        self._custom_objects = custom_objects
        self._batch_v1 = batch_v1
        self._autoscaling_v2 = autoscaling_v2
        self._discovery_v1 = discovery_v1
        self._configured = any(
            obj is not None
            for obj in (
                core_v1,
                apps_v1,
                networking_v1,
                custom_objects,
                batch_v1,
                autoscaling_v2,
                discovery_v1,
            )
        )

    def _ensure_configured(self) -> None:
        if self._configured:
            return
        try:
            from kubernetes import config as k8s_config
        except ImportError as exc:
            raise KubernetesClientError(
                "The 'kubernetes' Python package is required."
            ) from exc

        try:
            k8s_config.load_incluster_config()
            self._configured = True
        except Exception as incluster_exc:
            raise KubernetesClientError(
                f"Failed to load in-cluster Kubernetes configuration: {type(incluster_exc).__name__}"
            ) from incluster_exc

    @property
    def core_v1(self) -> Any:
        if self._core_v1 is None:
            self._ensure_configured()
            from kubernetes import client

            self._core_v1 = client.CoreV1Api()
        return self._core_v1

    @property
    def apps_v1(self) -> Any:
        if self._apps_v1 is None:
            self._ensure_configured()
            from kubernetes import client

            self._apps_v1 = client.AppsV1Api(api_client=self.core_v1.api_client)
        return self._apps_v1

    @property
    def networking_v1(self) -> Any:
        if self._networking_v1 is None:
            self._ensure_configured()
            from kubernetes import client

            self._networking_v1 = client.NetworkingV1Api(api_client=self.core_v1.api_client)
        return self._networking_v1

    @property
    def custom_objects(self) -> Any:
        if self._custom_objects is None:
            self._ensure_configured()
            from kubernetes import client

            self._custom_objects = client.CustomObjectsApi(api_client=self.core_v1.api_client)
        return self._custom_objects

    @property
    def batch_v1(self) -> Any:
        if self._batch_v1 is None:
            self._ensure_configured()
            from kubernetes import client

            self._batch_v1 = client.BatchV1Api(
                api_client=self.core_v1.api_client
            )
        return self._batch_v1

    @property
    def autoscaling_v2(self) -> Any:
        if self._autoscaling_v2 is None:
            self._ensure_configured()
            from kubernetes import client

            self._autoscaling_v2 = client.AutoscalingV2Api(
                api_client=self.core_v1.api_client
            )
        return self._autoscaling_v2

    @property
    def discovery_v1(self) -> Any:
        if self._discovery_v1 is None:
            self._ensure_configured()
            from kubernetes import client

            self._discovery_v1 = client.DiscoveryV1Api(
                api_client=self.core_v1.api_client
            )
        return self._discovery_v1

    def check_connectivity(self) -> bool:
        """Return True if the Kubernetes API responds within timeout."""
        try:
            self.core_v1.list_namespace(
                limit=1,
                _request_timeout=self.request_timeout_seconds,
            )
            return True
        except Exception as exc:
            logger.warning(
                "Kubernetes API connectivity check failed: %s",
                type(exc).__name__,
            )
            return False

    def close(self) -> None:
        """Gracefully close underlying HTTP connection pools."""
        if self._core_v1 is not None and hasattr(self._core_v1, "api_client"):
            try:
                self._core_v1.api_client.close()
            except Exception:
                pass
