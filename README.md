# Kube-InsightAI-Agentv2.0

**An AI-powered Kubernetes troubleshooting assistant that combines
LangGraph orchestration, LangChain retrieval, MCP-based live cluster
investigation, and evidence-based root-cause analysis.**

Kube-InsightAI helps users ask Kubernetes and DevOps questions through a
web interface. The FastAPI backend routes requests into specialized
workflows: Kubernetes documentation retrieval, live cluster queries
through a Model Context Protocol (MCP) server, general responses,
investigation and remediation proposals.

> **Safety boundary:** Remediation requests produce proposals and
> recommendations only. The documented remediation workflow does not
> execute Kubernetes changes.

> **Mermaid diagrams in VS Code:** Install the **Markdown Preview
> Mermaid Support** extension, open `README.md`, and press
> `Ctrl + Shift + V`. To preview beside the editor, press `Ctrl + K`,
> then `V`.

------------------------------------------------------------------------

# Kube-InsightAI-Agentv2.0

**An AI-powered Kubernetes troubleshooting, investigation, and intelligence platform built with LangGraph, LangChain, MCP, FastAPI, and evidence-based root-cause analysis.**

Kube-InsightAI helps DevOps engineers, platform engineers, and Kubernetes administrators investigate infrastructure issues using natural language, live Kubernetes information, AI-powered analysis, and knowledge retrieval.

The platform combines a centralized web dashboard, a FastAPI application backend, LangGraph investigation workflows, Kubernetes MCP integration, PostgreSQL persistence, and a separate remediation executor.

Its architecture is designed to support multiple Kubernetes environments through a centralized cluster registry.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Key Features](#2-key-features)
3. [Platform Architecture](#3-platform-architecture)
4. [Architecture Diagram Color Legend](#4-architecture-diagram-color-legend)
5. [Technology Stack](#5-technology-stack)
6. [Application Components](#6-application-components)
7. [AI Investigation Workflow](#7-ai-investigation-workflow)
8. [MCP Integration](#8-mcp-integration)
9. [Retrieval-Augmented Generation](#9-retrieval-augmented-generation)
10. [Multi-Cluster Architecture](#10-multi-cluster-architecture)
11. [Remote Cluster Enrollment](#11-remote-cluster-enrollment)
12. [Remediation and Approval Workflow](#12-remediation-and-approval-workflow)
13. [Frontend Dashboard](#13-frontend-dashboard)
14. [Database Architecture](#14-database-architecture)
15. [Repository Structure](#15-repository-structure)
16. [Prerequisites](#16-prerequisites)
17. [Configuration](#17-configuration)
18. [Local Development](#18-local-development)
19. [Kubernetes Deployment](#19-kubernetes-deployment)
20. [Database Migrations](#20-database-migrations)
21. [Multi-Cluster Management](#21-multi-cluster-management)
22. [Monitoring and Observability](#22-monitoring-and-observability)
23. [Testing](#23-testing)
24. [Security](#24-security)
25. [Troubleshooting](#25-troubleshooting)
26. [Current Implementation Status](#26-current-implementation-status)
27. [Roadmap](#27-roadmap)
28. [Contributing](#28-contributing)
29. [Project Vision](#29-project-vision)

---

## 1. Project Overview

Kubernetes environments generate large amounts of operational information across pods, deployments, nodes, events, metrics, and application logs.

When an application fails or a Kubernetes workload becomes unhealthy, engineers often need to investigate several resources and correlate information before identifying the underlying cause.

Kube-InsightAI simplifies this process by combining live Kubernetes investigation with AI-assisted reasoning.

### What Kube-InsightAI does

- Connects to Kubernetes environments.
- Collects live cluster information through MCP tools.
- Investigates pods, deployments, nodes, events, and logs.
- Uses AI workflows to analyze collected evidence.
- Retrieves relevant Kubernetes knowledge through RAG.
- Presents operational information through a web dashboard.
- Maintains a centralized cluster registry.
- Provides controlled remediation proposals and approval workflows.
- Maintains investigation history and audit records.

### Core design principles

| Principle | Description |
|---|---|
| Evidence first | AI conclusions should be grounded in collected Kubernetes information. |
| Human approval | Destructive remediation requires authorized approval. |
| Modular architecture | Frontend, backend, MCP, and executor responsibilities are separated. |
| Multi-cluster ready | Cluster identity and connection metadata are centrally managed. |
| Secure by design | Credentials, access controls, and audit records are treated as platform requirements. |
| Operational visibility | Cluster health and investigation results are available through one interface. |

---

## 2. Key Features

### Kubernetes intelligence

- Cluster overview and health information.
- Node readiness visibility.
- Namespace discovery.
- Pod status and workload investigation.
- Deployment information.
- Kubernetes events and container logs.
- Pod and cluster metrics where supported.

### AI-powered investigation

- Natural-language Kubernetes questions.
- LangGraph-based workflow orchestration.
- MCP-powered live cluster investigation.
- Evidence-based troubleshooting.
- Kubernetes knowledge retrieval.
- Context-aware investigation responses.

### Multi-cluster management

- Centralized cluster registry.
- Local cluster registration.
- Cluster metadata and connection methods.
- Cluster selection through the dashboard.
- Namespace discovery for connected clusters.
- Foundation for remote agent enrollment.

### Controlled remediation

- Remediation proposal creation.
- Approval workflow.
- Authorized execution through a separate executor service.
- Audit events and decision history.
- Separation between AI recommendations and actual execution.

### Operational dashboard

- Pearl White / Light Spatial Liquid Glass interface.
- Cluster inventory.
- Monitoring and logs.
- AI recommendations.
- Remediation approvals.
- Investigation history.
- LLM configuration.
- AI assistant.

---

## 3. Platform Architecture

Kube-InsightAI uses a modular architecture.

The frontend communicates with the FastAPI backend. The backend coordinates AI workflows, retrieval, authentication, cluster management, and MCP-based Kubernetes investigation.

The MCP server provides structured Kubernetes information to the investigation layer. A separate executor handles approved remediation operations.

### High-level architecture

```mermaid
flowchart TB
    USER["DevOps Engineer / Administrator"]

    subgraph FRONTEND["Frontend Layer"]
        UI["Kube-InsightAI Dashboard"]
        CLUSTER_UI["Cluster Inventory"]
        MONITOR_UI["Monitoring and Logs"]
        AI_UI["AI Assistant"]
        REM_UI["Remediation Approvals"]
    end

    subgraph BACKEND["Application Layer"]
        API["FastAPI Backend"]
        AUTH["Authentication and Authorization"]
        REGISTRY["Cluster Registry"]
        WORKFLOW["LangGraph Orchestration"]
    end

    subgraph INTELLIGENCE["AI Intelligence Layer"]
        LLM["LLM Provider"]
        RAG["LangChain / RAG Retrieval"]
        ANALYSIS["Evidence-Based Analysis"]
    end

    subgraph KUBERNETES["Kubernetes Integration Layer"]
        MCP["Kubernetes MCP Server"]
        TOOLS["Kubernetes MCP Tools"]
        CLUSTER["Kubernetes Cluster"]
    end

    subgraph EXECUTION["Remediation Layer"]
        APPROVAL["Approval Workflow"]
        EXECUTOR["Remediation Executor"]
    end

    subgraph DATA["Persistence Layer"]
        DB[("PostgreSQL")]
        VECTOR[("Vector Store")]
    end

    USER --> UI
    UI --> CLUSTER_UI
    UI --> MONITOR_UI
    UI --> AI_UI
    UI --> REM_UI

    CLUSTER_UI --> API
    MONITOR_UI --> API
    AI_UI --> API
    REM_UI --> API

    API --> AUTH
    API --> REGISTRY
    API --> WORKFLOW

    WORKFLOW --> LLM
    WORKFLOW --> RAG
    WORKFLOW --> MCP

    LLM --> ANALYSIS
    RAG --> ANALYSIS

    MCP --> TOOLS
    TOOLS --> CLUSTER

    API --> APPROVAL
    APPROVAL --> EXECUTOR
    EXECUTOR --> CLUSTER

    REGISTRY --> DB
    AUTH --> DB
    APPROVAL --> DB
    API --> DB
    RAG --> VECTOR

    classDef frontend fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;
    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;
    classDef execution fill:#FEE2E2,stroke:#DC2626,color:#7F1D1D,stroke-width:2px;

    class USER,UI,CLUSTER_UI,MONITOR_UI,AI_UI,REM_UI frontend;
    class API,AUTH,REGISTRY,WORKFLOW backend;
    class LLM,RAG,ANALYSIS ai;
    class MCP,TOOLS,CLUSTER infrastructure;
    class DB,VECTOR database;
    class APPROVAL,EXECUTOR execution;

    style FRONTEND fill:#EFF6FF,stroke:#93C5FD,stroke-width:2px
    style BACKEND fill:#F5F3FF,stroke:#C4B5FD,stroke-width:2px
    style INTELLIGENCE fill:#ECFEFF,stroke:#67E8F9,stroke-width:2px
    style KUBERNETES fill:#ECFDF5,stroke:#6EE7B7,stroke-width:2px
    style EXECUTION fill:#FEF2F2,stroke:#FCA5A5,stroke-width:2px
    style DATA fill:#FFFBEB,stroke:#FCD34D,stroke-width:2px
```

### Typical request lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as Dashboard
    participant API as FastAPI
    participant LG as LangGraph
    participant MCP as MCP Server
    participant K8s as Kubernetes API
    participant LLM as LLM Provider
    participant DB as PostgreSQL

    User->>UI: Submit Kubernetes question
    UI->>API: Send authenticated request
    API->>LG: Start investigation workflow
    LG->>MCP: Request cluster information
    MCP->>K8s: Execute Kubernetes queries
    K8s-->>MCP: Return live cluster data
    MCP-->>LG: Return investigation evidence
    LG->>LLM: Analyze evidence and context
    LLM-->>LG: Generate findings
    LG-->>API: Return investigation result
    API->>DB: Store investigation history
    API-->>UI: Return response
    UI-->>User: Display findings and recommendations

    rect rgb(236, 254, 255)
        Note over LG,LLM: AI analysis is grounded in collected evidence
    end
```

---

## 4. Architecture Diagram Color Legend

All architecture diagrams use a consistent color scheme inspired by the Kube-InsightAI Pearl White / Light Spatial Liquid Glass dashboard.

Each color identifies a specific architectural responsibility. The colors are used consistently across the platform diagrams to make component relationships easier to understand.

### Color meanings

| Color | Category | What it represents | Examples |
|---|---|---|---|
| Blue | Frontend / User Interface | User-facing components and dashboard interactions | Dashboard, Cluster Inventory, AI Assistant |
| Purple | Backend / Application Services | API processing, authentication, orchestration, and business logic | FastAPI, Authentication, Cluster Registry, LangGraph |
| Cyan | AI Intelligence | AI reasoning, LLM processing, retrieval, and evidence analysis | LLM, LangChain, RAG, AI Analysis |
| Green | Kubernetes / Infrastructure | Kubernetes environments, cluster resources, and infrastructure integrations | Kubernetes API, MCP tools, Nodes, Pods |
| Amber / Gold | Database / Persistence | Persistent application data, configuration, and metadata | PostgreSQL, Vector Store, Cluster Registry |
| Red | Execution / Remediation | Controlled operations that can modify infrastructure | Remediation Executor, Approved Actions |
| Slate / Gray | External Systems | Third-party or externally managed services | External LLM Providers, External APIs |

### Exact color palette


## Exact color palette

The following color convention is used across all Mermaid architecture diagrams.

| Component         | Color         | Background     | Border    | Text      |
|:---               |:---           |:---            |:---       |:---       |
| Frontend          | 🟦 Blue       | `#DBEAFE`     | `#2563EB` | `#1E3A8A` |
| Backend           | 🟪 Purple     | `#EDE9FE`     | `#7C3AED` | `#4C1D95` |
| AI Intelligence   | 🟦 Cyan       | `#CFFAFE`     | `#0891B2` | `#164E63` |
| Kubernetes        | 🟩 Green      | `#D1FAE5`     | `#059669` | `#064E3B` |
| Database          | 🟨 Amber      | `#FEF3C7`     | `#D97706` | `#78350F` |
| Execution         | 🟥 Red        | `#FEE2E2`     | `#DC2626` | `#7F1D1D` |
| External Systems  | ⬜ Slate      | `#F1F5F9`     | `#64748B` | `#334155` |

### Color interpretation

- 🟦 Blue — User interface and frontend components.
- 🟪 Purple — Backend APIs and orchestration.
- 🟦 Cyan — AI agents, LLMs, and RAG.
- 🟩 Green — Kubernetes resources and cluster infrastructure.
- 🟨 Amber — PostgreSQL and persistent storage.
- 🟥 Red — Execution and remediation operations.
- ⬜ Slate — External services and integrations.

### How to interpret the colors

- **Blue:** Where users interact with the platform.
- **Purple:** Where application requests and business logic are processed.
- **Cyan:** Where AI-powered intelligence and reasoning occur.
- **Green:** Kubernetes infrastructure and cluster integrations.
- **Amber:** Where application data and configuration are persisted.
- **Red:** Operations that can execute changes against infrastructure.
- **Slate:** Services outside the platform's direct application boundary.

### Important distinction

These colors represent architectural responsibilities, not operational health or status.

For example, a red executor component does not indicate an error. It identifies a component that can perform controlled infrastructure-changing operations.

Similarly, a green Kubernetes component does not necessarily mean the cluster is healthy.

### Mermaid styling conventions

The diagrams use Mermaid `classDef` and `class` declarations to apply consistent node styling.

Example:

```mermaid
flowchart LR
    UI["Dashboard"]
    API["FastAPI Backend"]
    AI["AI Intelligence"]
    DB[("PostgreSQL")]
    K8S["Kubernetes Cluster"]

    UI --> API
    API --> AI
    API --> DB
    AI --> K8S

    classDef frontend fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;

    class UI frontend;
    class API backend;
    class AI ai;
    class DB database;
    class K8S infrastructure;
```

For sequence diagrams, participant and activation colors are configured through Mermaid theme variables where supported. The diagram's participant names and interaction labels still identify the same architectural responsibilities.

---

## 5. Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Frontend | HTML, CSS, JavaScript | Web dashboard |
| Backend | Python, FastAPI | REST APIs and application logic |
| AI orchestration | LangGraph | Stateful investigation workflows |
| AI framework | LangChain | Retrieval and LLM integration |
| Kubernetes integration | MCP | Structured access to cluster tools |
| Kubernetes client | Kubernetes Python Client | Kubernetes API interaction |
| Database | PostgreSQL | Application and operational metadata |
| ORM | SQLAlchemy | Database models and persistence |
| Migrations | Alembic | Database schema management |
| Vector retrieval | ChromaDB / configured vector store | Knowledge retrieval |
| Containerization | Docker | Application packaging |
| Orchestration | Kubernetes | Application deployment |
| CI/CD | Jenkins | Build and deployment automation |
| Web server | Nginx | Frontend hosting and API reverse proxy |
| Testing | Pytest | Automated testing |

---

## 6. Application Components

### 6.1 Frontend

The frontend provides the operational interface for engineers and administrators.

Responsibilities:

- Dashboard rendering.
- Cluster and namespace selection.
- Monitoring and log views.
- AI assistant interaction.
- LLM configuration.
- Remediation approval interface.
- Investigation history.
- Authentication-related UI.

The dashboard follows a Pearl White / Light Spatial Liquid Glass visual direction, using silver surfaces, translucent panels, and blue, lavender, and cyan accents.

### 6.2 FastAPI backend

The backend is the central application service.

Responsibilities:

- API request handling.
- Authentication and authorization.
- Cluster registry operations.
- AI workflow invocation.
- MCP integration.
- LLM configuration.
- Investigation persistence.
- Remediation proposal and approval management.
- Audit logging.

### 6.3 MCP server

The MCP server exposes structured Kubernetes operations to the application.

It separates Kubernetes data collection from AI reasoning.

### 6.4 Remediation executor

The executor is a separate service responsible for executing approved operations.

It is intentionally separated from the AI investigation service to prevent an AI-generated recommendation from directly modifying a cluster.

### 6.5 PostgreSQL

PostgreSQL stores application state, user information, cluster metadata, credentials, remediation records, and investigation history.

---

## 7. AI Investigation Workflow

The AI investigation layer uses LangGraph to coordinate investigation and analysis steps.

A typical investigation:

1. Receives a natural-language question.
2. Identifies the requested cluster and namespace context.
3. Determines which Kubernetes information is required.
4. Invokes relevant MCP tools.
5. Collects live Kubernetes evidence.
6. Retrieves relevant Kubernetes documentation or knowledge.
7. Passes evidence and context to the configured LLM.
8. Produces an explanation and recommendations.
9. Returns the result to the dashboard.
10. Persists investigation history.

### Investigation workflow

```mermaid
flowchart TD
    START(["User Question"])
    CONTEXT["Resolve Cluster and Namespace Context"]
    INTENT["Understand Investigation Intent"]
    PLAN["Select Investigation Steps"]
    MCP["Call Kubernetes MCP Tools"]
    EVIDENCE["Collect Live Kubernetes Evidence"]
    RETRIEVAL["Retrieve Relevant Knowledge"]
    ANALYZE["Analyze Evidence with LLM"]
    VALIDATE["Validate Evidence and Response"]
    RESULT["Generate Findings and Recommendations"]
    SAVE["Save Investigation History"]
    END(["Return Result"])

    START --> CONTEXT
    CONTEXT --> INTENT
    INTENT --> PLAN
    PLAN --> MCP
    MCP --> EVIDENCE
    EVIDENCE --> RETRIEVAL
    RETRIEVAL --> ANALYZE
    ANALYZE --> VALIDATE
    VALIDATE --> RESULT
    RESULT --> SAVE
    SAVE --> END

    classDef input fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;

    class START,END input;
    class CONTEXT,INTENT,PLAN backend;
    class MCP,EVIDENCE infrastructure;
    class RETRIEVAL,ANALYZE,VALIDATE ai;
    class RESULT,SAVE database;
```

### Example investigation questions

- Why is a pod in CrashLoopBackOff?
- Which pods are currently Pending?
- What is causing a deployment to fail?
- Which nodes are not Ready?
- Show recent warning events in a namespace.
- What happened to a workload during a specific time range?

The investigation response should distinguish between:

- Observed facts.
- Evidence collected from Kubernetes.
- Possible explanations.
- Recommended next steps.

The model should not present an unverified hypothesis as a confirmed root cause.

---

## 8. MCP Integration

The Kubernetes MCP server provides tools that allow the AI workflow to investigate a cluster using structured operations.

### MCP architecture

```mermaid
flowchart TB
    APP["Kube-InsightAI Backend"]
    CLIENT["MCP Client"]
    SERVER["Kubernetes MCP Server"]
    CONFIG["In-Cluster Kubernetes Configuration"]
    KAPI["Kubernetes API Server"]

    subgraph TOOLS["MCP Tool Categories"]
        PODS["Pod Information"]
        DEPLOY["Deployment Information"]
        EVENTS["Kubernetes Events"]
        LOGS["Container Logs"]
        METRICS["Cluster and Pod Metrics"]
        OWNERS["Pod Ownership"]
    end

    APP --> CLIENT
    CLIENT <-->|"Streamable HTTP"| SERVER
    SERVER --> TOOLS
    SERVER --> CONFIG
    CONFIG --> KAPI
    TOOLS --> KAPI

    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;

    class APP,CLIENT backend;
    class SERVER ai;
    class PODS,DEPLOY,EVENTS,LOGS,METRICS,OWNERS infrastructure;
    class CONFIG,KAPI infrastructure;

    style TOOLS fill:#ECFDF5,stroke:#6EE7B7,stroke-width:2px
```

### MCP tool capabilities

The project includes Kubernetes tools such as:

| Tool capability | Description |
|---|---|
| `get_cluster_metrics` | Collect cluster-level metrics where supported. |
| `get_pod_metrics` | Retrieve pod resource metrics where available. |
| `list_pods` | List pods and their status. |
| `get_pod_owner` | Identify the owning Kubernetes workload. |
| `list_deployments` | Retrieve deployment information. |
| Log retrieval | Collect container logs. |
| Time-based log retrieval | Investigate logs within a specified time range. |
| Event retrieval | Retrieve Kubernetes events. |

Tool availability and returned data depend on Kubernetes permissions, API availability, and installed metrics components.

### MCP communication

The backend uses the MCP endpoint configured through:

```bash
KUBERNETES_MCP_URL=http://kube-insightaiv2-mcp:8001/mcp
```

This is an example for an in-cluster deployment. Use the appropriate service name and endpoint for the actual environment.

The MCP server uses in-cluster Kubernetes configuration when running inside Kubernetes.

---

## 9. Retrieval-Augmented Generation

Kube-InsightAI combines live cluster investigation with knowledge retrieval.

Live Kubernetes information answers questions about the current environment. Retrieval provides relevant background information, documentation, and technical context.

These are complementary sources, not substitutes for one another.

### RAG architecture

```mermaid
flowchart TB
    QUESTION["User Question"]

    subgraph INGESTION["Knowledge Ingestion"]
        DOCS["Kubernetes Documentation"]
        CONTENT["Extract and Prepare Content"]
        CHUNK["Document Chunking"]
        EMBED["Generate Embeddings"]
        STORE[("Vector Store")]

        DOCS --> CONTENT
        CONTENT --> CHUNK
        CHUNK --> EMBED
        EMBED --> STORE
    end

    subgraph RETRIEVAL["Knowledge Retrieval"]
        QUERY["Create Search Query"]
        SEARCH["Similarity Search"]
        CONTEXT["Relevant Knowledge Context"]

        QUERY --> SEARCH
        SEARCH --> STORE
        SEARCH --> CONTEXT
    end

    subgraph GENERATION["Answer Generation"]
        LIVE["Live Kubernetes Evidence"]
        PROMPT["Combine Evidence and Retrieved Context"]
        LLM["Configured LLM"]
        RESPONSE["Grounded Response"]

        LIVE --> PROMPT
        CONTEXT --> PROMPT
        PROMPT --> LLM
        LLM --> RESPONSE
    end

    QUESTION --> QUERY
    QUESTION --> LIVE

    classDef frontend fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;

    class QUESTION frontend;
    class DOCS,CONTENT,CHUNK backend;
    class EMBED,QUERY,SEARCH,CONTEXT,PROMPT,LLM,RESPONSE ai;
    class STORE database;
    class LIVE infrastructure;

    style INGESTION fill:#F5F3FF,stroke:#C4B5FD,stroke-width:2px
    style RETRIEVAL fill:#ECFEFF,stroke:#67E8F9,stroke-width:2px
    style GENERATION fill:#ECFDF5,stroke:#6EE7B7,stroke-width:2px
```

### Retrieval components

The repository contains separate retrieval-related implementations and examples, including:

- LangChain retriever demonstrations.
- LangChain RAG chain examples.
- A custom ChromaDB-based RAG pipeline under `retrieval-augmented-generation/rag/`.

These should be treated as distinct implementations unless explicitly integrated into the same runtime workflow.

---

## 10. Multi-Cluster Architecture

Kube-InsightAI is designed to manage multiple Kubernetes environments through a centralized cluster registry.

The intended operational model allows administrators to register environments and users to select the appropriate cluster from the dashboard.

### Cluster registry architecture

```mermaid
flowchart TB
    ADMIN["Platform Administrator"]
    UI["Kube-InsightAI Dashboard"]
    API["Cluster Registry API"]

    subgraph REGISTRY["Central Cluster Registry"]
        CLUSTERS[("Clusters")]
        TOKENS[("Registration Tokens")]
        CREDS[("Agent Credentials")]
        CONNECTIONS[("Cluster Connections")]
    end

    subgraph ENVIRONMENTS["Managed Kubernetes Environments"]
        LOCAL["Local Cluster"]
        PROD["Production Cluster"]
        STAGE["Staging Cluster"]
    end

    ADMIN --> UI
    UI --> API

    API --> CLUSTERS
    API --> TOKENS
    API --> CREDS
    API --> CONNECTIONS

    CONNECTIONS -.-> LOCAL
    CONNECTIONS -.-> PROD
    CONNECTIONS -.-> STAGE

    classDef frontend fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;

    class ADMIN,UI frontend;
    class API backend;
    class CLUSTERS,TOKENS,CREDS,CONNECTIONS database;
    class LOCAL,PROD,STAGE infrastructure;

    style REGISTRY fill:#FFFBEB,stroke:#FCD34D,stroke-width:2px
    style ENVIRONMENTS fill:#ECFDF5,stroke:#6EE7B7,stroke-width:2px
```

### Cluster registry data

The multi-cluster database foundation includes:

| Table | Purpose |
|---|---|
| `clusters` | Stores registered cluster metadata. |
| `cluster_registration_tokens` | Stores registration token records. |
| `cluster_agent_credentials` | Stores agent credential metadata. |
| `cluster_connections` | Stores cluster connection information. |

The Local Cluster is seeded in the registry. Existing remediation proposals, audit events, and investigation history were associated with the local cluster during the initial migration.

### Cluster metadata

A registered cluster can include:

- Cluster name.
- Description.
- Connection method.
- Connection status.
- Registration information.
- Agent-related metadata.
- Creation and update timestamps.

A registered cluster record does not, by itself, prove that a remote Kubernetes agent is connected or healthy. Connection status should be based on verified communication and health checks.

---

## 11. Remote Cluster Enrollment

The intended remote-cluster model uses an agent installed in the target Kubernetes environment.

The central platform manages cluster registration, while the remote agent provides a controlled communication path to the target environment.

### Intended enrollment flow

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Platform Administrator
    participant UI as Dashboard
    participant API as Platform API
    participant DB as PostgreSQL
    participant Agent as Remote Agent
    participant K8s as Target Kubernetes Cluster

    Admin->>UI: Add remote cluster
    UI->>API: Submit cluster metadata
    API->>DB: Create cluster registration
    API->>DB: Create one-time registration token
    API-->>UI: Return enrollment instructions
    Admin->>Agent: Run enrollment command
    Agent->>API: Request registration
    API->>DB: Validate registration token
    API->>DB: Register agent credentials
    API-->>Agent: Return enrollment result
    Agent->>K8s: Initialize cluster access
    Agent->>API: Report agent health
    API->>DB: Update connection status

    rect rgb(255, 247, 237)
        Note over Admin,K8s: Intended workflow; remote end-to-end connectivity remains to be validated
    end
```

### Security requirements

A production-ready remote enrollment system should include:

- One-time registration tokens.
- Short token expiration periods.
- Secure token storage and validation.
- Token revocation.
- Agent identity and credential rotation.
- Authenticated agent communication.
- HTTPS for public enrollment endpoints.
- Least-privilege Kubernetes RBAC.
- Agent health reporting.
- Audit records for enrollment and revocation.

### Deployment considerations

Remote enrollment requires a reachable platform endpoint.

Example:

```bash
PUBLIC_PLATFORM_URL=https://your-platform.example.com
```

This is a configuration example, not an existing project URL.

A private HTTP NodePort address is not an appropriate public enrollment endpoint for remote environments outside the same reachable network.

**Implementation note:** The cluster registry and database foundation are implemented, but the complete remote Agent/Gateway enrollment and communication lifecycle has not yet been verified end to end. Treat remote enrollment as a development milestone until connectivity, authentication, health reporting, and remote cluster queries are successfully tested.

---

## 12. Remediation and Approval Workflow

Kube-InsightAI separates AI recommendations from Kubernetes execution.

The AI investigation workflow may identify a problem and recommend an action. The recommendation does not automatically execute the action.

Authorized users must follow the configured approval process.

### Remediation workflow

```mermaid
flowchart TD
    START(["Investigation Identifies Issue"])
    RECOMMEND["AI Generates Recommendation"]
    PROPOSAL["Create Remediation Proposal"]
    REVIEW["Authorized User Reviews Proposal"]
    DECISION{"Approved?"}
    REJECT["Reject Proposal"]
    AUDIT_REJECT["Record Rejection and Audit Event"]
    EXECUTE["Send Approved Request to Executor"]
    VALIDATE["Validate Request and Authorization"]
    ACTION["Execute Approved Kubernetes Operation"]
    RESULT["Capture Execution Result"]
    AUDIT["Record Execution and Audit Event"]
    END(["Complete"])

    START --> RECOMMEND
    RECOMMEND --> PROPOSAL
    PROPOSAL --> REVIEW
    REVIEW --> DECISION

    DECISION -->|No| REJECT
    REJECT --> AUDIT_REJECT
    AUDIT_REJECT --> END

    DECISION -->|Yes| EXECUTE
    EXECUTE --> VALIDATE
    VALIDATE --> ACTION
    ACTION --> RESULT
    RESULT --> AUDIT
    AUDIT --> END

    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef approval fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;
    classDef execution fill:#FEE2E2,stroke:#DC2626,color:#7F1D1D,stroke-width:2px;
    classDef database fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;

    class START,RECOMMEND ai;
    class PROPOSAL,REVIEW,DECISION,REJECT backend;
    class EXECUTE,VALIDATE,ACTION execution;
    class RESULT,AUDIT,AUDIT_REJECT,END database;
```

### Remediation components

| Component | Responsibility |
|---|---|
| AI investigation | Identifies issues and suggests actions. |
| Proposal service | Creates remediation proposals. |
| Approval workflow | Captures authorized decisions. |
| Executor service | Performs approved operations. |
| Audit service | Records decisions and execution events. |

### Executor endpoints

The executor service includes operations such as:

```text
/execute/pod-deletion
/execute/deployment-deletion
```

These operations must remain protected by authentication, authorization, and the configured execution policy.

The executor runs separately from the main agent and uses its own Kubernetes service account and permissions.

---

## 13. Frontend Dashboard

The dashboard is designed around a clean, modern operational experience.

### Visual direction

**Pearl White / Light Spatial Liquid Glass**

Design characteristics:

- Pearl white and silver surfaces.
- Soft glass-style panels.
- Electric blue accents.
- Lavender and cyan highlights.
- Deep charcoal typography.
- Subtle borders and shadows.
- Clear status indicators.
- Consistent spacing and component alignment.

### Main navigation

| Section | Purpose |
|---|---|
| Dashboard | Operational overview. |
| Clusters | Cluster inventory and registration. |
| Query | Natural-language Kubernetes questions. |
| Logs | Workload and container log investigation. |
| Recommendations | AI-generated operational recommendations. |
| Remediation Approvals | Review and approve remediation proposals. |
| History | Previous investigations and activity. |
| System Settings | Platform settings. |
| LLM Configuration | LLM provider and model configuration. |
| AI Assistant | Interactive AI investigation interface. |

### Cluster overview

The cluster inventory should provide clear visibility into:

- Cluster identity.
- Connection status.
- Kubernetes version where available.
- Node count.
- Ready and not-ready nodes.
- Namespace count.
- Workload health.

Node readiness should be based on Kubernetes node conditions rather than merely the existence of node records.

---

## 14. Database Architecture

PostgreSQL is the primary persistence layer.

SQLAlchemy provides the ORM layer, and Alembic manages database schema changes.

### Database domains

```mermaid
flowchart TB
    DB[("PostgreSQL Database")]

    subgraph IDENTITY["Identity and Access"]
        USERS["Users"]
        AUTH["Authentication Data"]
    end

    subgraph CLUSTER_DATA["Cluster Management"]
        CLUSTERS["Clusters"]
        TOKENS["Registration Tokens"]
        AGENT_CREDS["Agent Credentials"]
        CONNECTIONS["Cluster Connections"]
    end

    subgraph OPERATIONS["Operations and AI"]
        HISTORY["Investigation History"]
        NOTIFICATIONS["User Notifications"]
        LLM_CONFIG["LLM Configuration"]
    end

    subgraph GOVERNANCE["Remediation and Governance"]
        PROPOSALS["Remediation Proposals"]
        DECISIONS["Approval Decisions"]
        AUDIT["Audit Events"]
    end

    DB --- IDENTITY
    DB --- CLUSTER_DATA
    DB --- OPERATIONS
    DB --- GOVERNANCE

    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;
    classDef frontend fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef execution fill:#FEE2E2,stroke:#DC2626,color:#7F1D1D,stroke-width:2px;

    class DB,CLUSTERS,TOKENS,AGENT_CREDS,CONNECTIONS database;
    class USERS,AUTH frontend;
    class HISTORY,NOTIFICATIONS infrastructure;
    class LLM_CONFIG ai;
    class PROPOSALS,DECISIONS,AUDIT execution;

    style IDENTITY fill:#EFF6FF,stroke:#93C5FD,stroke-width:2px
    style CLUSTER_DATA fill:#FFFBEB,stroke:#FCD34D,stroke-width:2px
    style OPERATIONS fill:#ECFEFF,stroke:#67E8F9,stroke-width:2px
    style GOVERNANCE fill:#FEF2F2,stroke:#FCA5A5,stroke-width:2px
```

### Core data entities

The application includes data models and tables for:

- `User`
- `RemediationProposal`
- `ApprovalDecision`
- `AuditEvent`
- `UserNotification`
- `InvestigationHistory`
- `LLMConfig`

The multi-cluster foundation adds:

- `clusters`
- `cluster_registration_tokens`
- `cluster_agent_credentials`
- `cluster_connections`

The exact relationships and constraints are defined by the SQLAlchemy models and Alembic migrations.

### Database configuration

The application uses a PostgreSQL connection string in this format:

```bash
DATABASE_URL=postgresql+psycopg://USERNAME:PASSWORD@HOST:5432/DATABASE_NAME
```

SQLite is intended for testing when explicitly enabled:

```bash
KUBE_INSIGHTAI_TESTING=1
```

PostgreSQL is required for the normal deployed application configuration.

---

## 15. Repository Structure

The following is a high-level logical overview. Refer to the repository itself for the authoritative current file and directory names.

```text
Kube-InsightAI-Agentv2.0/
│
├── app/
│   ├── main.py
│   ├── api/
│   │   ├── auth/
│   │   ├── admin/
│   │   ├── remediation/
│   │   └── cluster_routes.py
│   ├── models/
│   ├── services/
│   └── ...
│
├── frontend/
│   ├── dashboard/
│   │   ├── dashboard.html
│   │   ├── dashboard.css
│   │   ├── dashboard.js
│   │   ├── dashboard-pearl-v2.css
│   │   └── multi-cluster.js
│   └── ...
│
├── mcp-server/
│   └── ...
│
├── executor/
│   └── ...
│
├── retrieval-augmented-generation/
│   └── rag/
│
├── lc_demos/
│   ├── langchain_retriever_demo.py
│   └── langchain_rag_chain.py
│
├── scripts/
│   └── install-agent.sh
│
├── alembic/
│   └── versions/
│
├── tests/
│
├── Dockerfile
├── Jenkinsfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

Some directories and filenames may differ between branches or deployment versions. Use the checked-out repository as the source of truth.

---

## 16. Prerequisites

### Development environment

- Python 3.10 or a compatible project-supported version.
- Docker.
- Git.
- PostgreSQL.
- Access to an LLM provider.
- Kubernetes cluster access for live investigation.

### Kubernetes environment

The deployment environment requires:

- A functioning Kubernetes cluster.
- A configured Kubernetes API.
- Appropriate service accounts and RBAC.
- Container image registry access.
- PostgreSQL connectivity.
- Network access between application components.
- Metrics Server or another supported metrics source if resource metrics are required.

### Example infrastructure versions

The development environment has used the following versions:

| Component | Example version |
|---|---|
| Ubuntu | 22.04.5 LTS |
| Kubernetes | v1.34.8 |
| Docker | 29.1.3 |
| Jenkins | 2.555.3 |
| Java | 21.0.13 |
| Python | 3.10.12 |

These are environment references, not universal minimum-version requirements.

---

## 17. Configuration

Configuration should be supplied through environment variables and Kubernetes Secrets.

### Application configuration

Example:

```bash
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@POSTGRES_HOST:5432/kube_insightai

KUBERNETES_MCP_URL=http://kube-insightaiv2-mcp:8001/mcp

LLMFOUNDRY_TOKEN=YOUR_LLM_TOKEN
PROJECT_NAME=YOUR_PROJECT_NAME

PUBLIC_PLATFORM_URL=https://your-platform.example.com
```

Only configure variables required by the selected deployment and LLM provider.

Do not commit real credentials, API tokens, database passwords, or private certificates to Git.

### LLM configuration

The platform supports an OpenAI-compatible LLM integration pattern.

A development example previously used:

```text
Base URL:
https://llmfoundry.straive.com/gemini/v1beta/openai

Model:
models/gemini-2.5-flash
```

Provider endpoints and model names should be verified against the selected provider's current documentation.

The LLM configuration interface allows administrators to configure and test the selected provider.

Relevant backend endpoints include:

```text
/api/llm/config
/api/llm/test
```

---

## 18. Local Development

### Clone the repository

```bash
git clone https://gitlab.com/ai-agent8610233/kube-insight-ai-agentv-2.git

cd Kube-InsightAI-Agentv2.0
```

Use the actual repository checkout directory if it differs from the example.

### Create a Python environment

```bash
python3 -m venv .venv

source .venv/bin/activate

python -m pip install --upgrade pip
```

### Install dependencies

```bash
pip install -r requirements.txt
```

### Configure environment variables

Set the database, MCP, and LLM configuration required by the selected development setup.

### Start the backend

For a development setup:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

The backend requires its configured dependencies, including PostgreSQL and MCP, to be reachable for full functionality.

---

## 19. Kubernetes Deployment

Kube-InsightAI is designed to run as separate Kubernetes workloads.

### Application workloads

| Workload | Responsibility |
|---|---|
| Agent | FastAPI backend and AI application logic. |
| MCP server | Kubernetes investigation tools. |
| Executor | Approved remediation operations. |
| Frontend | Dashboard and Nginx reverse proxy. |
| PostgreSQL | Application database, deployed separately. |

### Example namespace

```bash
kubectl create namespace kube-insightaiv2
```

PostgreSQL is maintained separately in the `postgresql` namespace in the current environment.

### Inspect deployments

```bash
kubectl get deployments -n kube-insightaiv2
```

### Inspect pods

```bash
kubectl get pods -n kube-insightaiv2 -o wide
```

### Inspect services

```bash
kubectl get svc -n kube-insightaiv2
```

### Inspect application logs

Agent:

```bash
kubectl logs deployment/kube-insightaiv2-agent \
  -n kube-insightaiv2
```

MCP server:

```bash
kubectl logs deployment/kube-insightaiv2-mcp \
  -n kube-insightaiv2
```

Executor:

```bash
kubectl logs deployment/kube-insightaiv2-executor \
  -n kube-insightaiv2
```

Frontend:

```bash
kubectl logs deployment/kube-insightaiv2-frontend \
  -n kube-insightaiv2
```

Deployment names should be checked against the active manifests before running commands.

### Container images

The project uses separate images for its main application components.

Example image naming:

```text
95337/kube-insightaiv2-agent
95337/kube-insightaiv2-execution-image
95337/kube-insightaiv2-frontend
95337/kube-insightaiv2-mcp-server
```

Use the image tags produced by the current CI/CD build rather than assuming a fixed tag.

### CI/CD

The Jenkins pipeline builds and deploys the application components using the build number as the image tag.

The pipeline is responsible for:

1. Checking out source code.
2. Building application images.
3. Tagging images.
4. Publishing images to the configured registry.
5. Updating Kubernetes workloads.
6. Verifying deployment results.

Actual deployment behavior is defined by the current `Jenkinsfile`.

---

## 20. Database Migrations

Alembic manages PostgreSQL schema changes.

### Inspect current migration state

```bash
alembic current
```

### Inspect migration history

```bash
alembic history
```

### Apply migrations

```bash
alembic upgrade head
```

### Multi-cluster migration

The initial multi-cluster registry migration is identified as:

```text
20261216_0001
```

It introduced the initial cluster registry tables and associated existing local-cluster records.

Before applying database migrations in a production environment:

1. Verify the database connection.
2. Create and validate a database backup.
3. Review the migration.
4. Apply the migration.
5. Confirm the Alembic revision.
6. Verify the affected tables and records.

Never assume a migration succeeded without checking its output and database state.

---

## 21. Multi-Cluster Management

The cluster registry provides the foundation for centralized cluster management.

### Local cluster

The existing local Kubernetes environment is represented as a registered cluster.

### Adding a cluster

The intended administrator workflow is:

1. Open the Clusters section.
2. Select Add Cluster.
3. Enter the cluster name and description.
4. Select the connection method.
5. Create the registration record.
6. Follow the enrollment instructions for the selected connection method.
7. Verify connectivity before treating the cluster as operational.

### Cluster selection

The dashboard provides cluster and namespace selection.

Cluster-specific requests should use the selected cluster context rather than silently falling back to the local environment.

### Important implementation distinction

Cluster metadata, registration credentials, agent connectivity, and live Kubernetes access are separate concerns.

A cluster can exist in the registry without being connected. The application should communicate this distinction clearly through its connection status and health reporting.

---

## 22. Monitoring and Observability

Kube-InsightAI exposes application and operational information for monitoring.

### Backend metrics

The backend includes:

```text
/metrics
```

### Application endpoints

The application includes API endpoints for cluster information and operational data, including:

```text
/api/cluster/namespaces
```

The exact API routes should be confirmed against the current FastAPI router definitions.

### Kubernetes diagnostics

Useful commands:

```bash
kubectl get nodes -o wide

kubectl get pods -A

kubectl get events -A --sort-by=.lastTimestamp

kubectl top nodes

kubectl top pods -A
```

The `kubectl top` commands require a functioning metrics pipeline.

### Health verification

Verify the following independently:

- Frontend responds.
- Backend responds.
- PostgreSQL is reachable.
- MCP server is reachable.
- Kubernetes API access works.
- Executor is healthy.
- LLM provider configuration is valid.

A running pod alone does not prove that the complete application workflow is functional.

---

## 23. Testing

The project uses automated tests to validate application behavior.

Run the test suite:

```bash
pytest
```

For more detailed output:

```bash
pytest -v
```

For coverage, if the coverage dependency is installed:

```bash
pytest --cov=app --cov-report=term-missing
```

### Suggested validation areas

| Area | Validation |
|---|---|
| Authentication | Login, permissions, and protected endpoints. |
| Cluster registry | Cluster creation, retrieval, and metadata. |
| Kubernetes integration | MCP tool responses and access permissions. |
| AI workflows | Investigation orchestration and evidence handling. |
| RAG | Retrieval and context generation. |
| LLM configuration | Provider configuration and connection tests. |
| Remediation | Proposal, approval, execution authorization, and audit. |
| Database | Models, migrations, and persistence. |
| Frontend | Navigation, dashboard data, and API integration. |

Live cluster integration tests should be run against a controlled Kubernetes environment.

---

## 24. Security

Security is a core requirement because Kube-InsightAI can access operational infrastructure and execute approved Kubernetes actions.

### Authentication and authorization

- Protect application APIs.
- Enforce role-based access.
- Restrict administrative configuration.
- Restrict remediation approval to authorized users.
- Validate user identity for protected operations.

### Kubernetes access

- Use dedicated service accounts.
- Apply least-privilege RBAC.
- Separate investigation permissions from remediation permissions.
- Avoid granting cluster-admin access unless strictly required and explicitly justified.

### Secrets

- Store database credentials in Kubernetes Secrets or an appropriate secrets manager.
- Protect LLM tokens.
- Do not commit secrets to source control.
- Avoid logging sensitive credentials.
- Rotate credentials when required.

### Remediation controls

- Do not execute AI recommendations automatically.
- Validate approval and authorization.
- Validate target cluster and namespace.
- Record execution results.
- Maintain audit history.

### Remote agent security

Remote enrollment must use authenticated communication and protected credentials. Registration tokens should be short-lived, one-time-use, and revocable.

---

## 25. Troubleshooting

### Backend is not starting

Inspect the agent logs:

```bash
kubectl logs deployment/kube-insightaiv2-agent \
  -n kube-insightaiv2
```

Check:

- Database URL.
- Database credentials.
- PostgreSQL availability.
- Required environment variables.
- Application import errors.

### PostgreSQL connection failure

Verify the database service and credentials:

```bash
kubectl get pods -n postgresql

kubectl get svc -n postgresql
```

Check that the application uses the expected PostgreSQL driver URL:

```text
postgresql+psycopg://
```

### MCP server unavailable

Check the MCP deployment:

```bash
kubectl get pods -n kube-insightaiv2

kubectl get svc -n kube-insightaiv2
```

Verify the configured endpoint:

```bash
KUBERNETES_MCP_URL=http://kube-insightaiv2-mcp:8001/mcp
```

Also verify:

- Service DNS.
- Service endpoints.
- MCP server logs.
- Network connectivity.
- Kubernetes service account permissions.

### Kubernetes metrics unavailable

Check:

```bash
kubectl top nodes

kubectl top pods -A
```

If metrics are unavailable, verify Metrics Server and its API registration.

### Pods cannot pull images

Inspect pod events:

```bash
kubectl describe pod POD_NAME \
  -n kube-insightaiv2
```

Check:

- Image name.
- Image tag.
- Registry credentials.
- DNS resolution.
- Network connectivity.
- Image pull policy.

### Node readiness is missing

Inspect node conditions:

```bash
kubectl get nodes

kubectl describe node NODE_NAME
```

The dashboard should use Kubernetes node conditions to determine Ready and NotReady counts.

### Frontend cannot reach the backend

Verify:

- Nginx API proxy configuration.
- Backend service name.
- Backend service port.
- Kubernetes service endpoints.
- Browser network requests.
- Frontend and backend logs.

### LLM request fails

Check:

- Provider endpoint.
- Model name.
- API token.
- Project name if required by the provider.
- Authorization header.
- Provider availability.
- Backend LLM configuration and test response.

---

## 26. Current Implementation Status

The following table distinguishes implemented foundations from functionality that still requires further validation.

| Area | Status |
|---|---|
| FastAPI application | Implemented |
| PostgreSQL integration | Implemented |
| Alembic migrations | Implemented |
| Kubernetes MCP integration | Implemented |
| AI investigation workflows | Implemented |
| LLM configuration | Implemented |
| RAG components | Present in repository |
| Pearl White dashboard | Implemented |
| Cluster registry database | Implemented |
| Local cluster registration | Implemented |
| Existing operational record association | Completed for initial migration |
| Cluster inventory interface | Implemented |
| Node readiness dashboard visibility | Implemented |
| Remediation proposal and approval foundation | Implemented |
| Separate executor service | Implemented |
| Remote Agent/Gateway enrollment | Requires end-to-end validation |
| Remote cluster connectivity | Pending validation |
| Production-grade remote agent lifecycle | Further development required |

### Multi-cluster migration result

The initial migration added the cluster registry tables and associated existing records with the seeded Local Cluster.

The migration was applied successfully in the current development environment.

Remote enrollment and remote Kubernetes connectivity should not be considered production-validated until tested across separate reachable environments.

---

## 27. Roadmap

### Phase 1 — Core platform

- [x] FastAPI backend.
- [x] PostgreSQL persistence.
- [x] Kubernetes MCP integration.
- [x] AI investigation workflow foundation.
- [x] LLM configuration.
- [x] Dashboard foundation.
- [x] Initial remediation workflow.

### Phase 2 — Multi-cluster foundation

- [x] Cluster registry database models.
- [x] Initial Alembic migration.
- [x] Local cluster registration.
- [x] Cluster inventory UI foundation.
- [x] Existing record association with Local Cluster.
- [x] Cluster and namespace selection foundation.

### Phase 3 — Remote cluster connectivity

- [ ] Complete remote agent enrollment lifecycle.
- [ ] Validate secure one-time registration.
- [ ] Implement and validate agent health reporting.
- [ ] Validate remote cluster authentication.
- [ ] Validate remote MCP or gateway communication.
- [ ] Test remote namespace and workload discovery.
- [ ] Test credential rotation and revocation.

### Phase 4 — AI intelligence improvements

- [ ] More advanced investigation planning.
- [ ] Improved evidence correlation.
- [ ] Stronger root-cause validation.
- [ ] Investigation confidence and evidence presentation.
- [ ] Expanded Kubernetes knowledge coverage.

### Phase 5 — Enterprise readiness

- [ ] Comprehensive role and permission model.
- [ ] Production-grade secret management.
- [ ] Improved audit reporting.
- [ ] Resilience and recovery testing.
- [ ] Multi-cluster operational testing.
- [ ] Performance and scalability testing.

---

## 28. Contributing

Contributions should follow the project's modular architecture and security principles.

### Development guidelines

1. Keep frontend, backend, MCP, and executor responsibilities separated.
2. Use database migrations for schema changes.
3. Add tests for new backend behavior.
4. Validate Kubernetes permissions before introducing new tools.
5. Keep secrets out of source control.
6. Preserve approval requirements for destructive remediation.
7. Document new environment variables and deployment requirements.
8. Update architecture diagrams when component relationships change.
9. Follow the architecture color legend when creating new diagrams.

### Suggested contribution workflow

```bash
git checkout -b feature/your-feature-name

git add .

git commit -m "Add: describe your change"

git push origin feature/your-feature-name
```

Open a merge request and include relevant tests and deployment notes.

---

## 29. Project Vision

Kube-InsightAI aims to evolve into an intelligent Kubernetes operations platform that helps teams understand, investigate, and manage complex Kubernetes environments.

The long-term direction is to combine:

- Centralized multi-cluster management.
- Live Kubernetes intelligence.
- AI-assisted root-cause analysis.
- Knowledge-grounded troubleshooting.
- Controlled remediation.
- Operational auditability.
- Secure remote cluster connectivity.

The guiding principle is simple:

**Understand the evidence. Explain the problem. Recommend the action. Require authorization before execution.**

---

## License

Add the project's selected license and copyright information here before publishing or distributing the repository.