"""Prometheus metrics for multi-cluster agent connections and MCP routing."""

from prometheus_client import Counter, Gauge, Histogram

AGENT_CONNECTIONS_ACTIVE = Gauge(
    "kube_insightai_remote_agent_connections_active",
    "Number of currently connected remote cluster agents",
)

AGENT_CONNECTION_ATTEMPTS = Counter(
    "kube_insightai_remote_agent_connection_attempts_total",
    "Total number of remote agent WebSocket connection attempts",
    ["outcome"],
)

AGENT_AUTH_FAILURES = Counter(
    "kube_insightai_remote_agent_auth_failures_total",
    "Total number of remote agent mTLS authentication failures",
    ["reason"],
)

AGENT_DISCONNECTIONS = Counter(
    "kube_insightai_remote_agent_disconnections_total",
    "Total number of remote agent disconnections",
    ["reason"],
)

AGENT_HEARTBEAT_AGE_SECONDS = Gauge(
    "kube_insightai_remote_agent_heartbeat_age_seconds",
    "Seconds since the last heartbeat received from a connected cluster agent",
    ["cluster_id"],
)

CLUSTER_MCP_REQUESTS = Counter(
    "kube_insightai_cluster_mcp_requests_total",
    "Total cluster-routed MCP inspection requests",
    ["target", "operation", "status"],
)

CLUSTER_MCP_DURATION = Histogram(
    "kube_insightai_cluster_mcp_duration_seconds",
    "Latency of cluster-routed MCP inspection requests in seconds",
    ["target", "operation"],
)

AGENT_PROTOCOL_ERRORS = Counter(
    "kube_insightai_remote_agent_protocol_errors_total",
    "Total protocol validation errors on the remote agent WebSocket channel",
    ["error_type"],
)
