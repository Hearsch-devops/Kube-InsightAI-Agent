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

## Table of Contents

-   [Overview](#overview)
-   [Key Features](#key-features)
-   [Architecture](#architecture)
-   [Request Workflow](#request-workflow)
-   [Technology Stack](#technology-stack)
-   [Repository Structure](#repository-structure)
-   [Master LLM Configuration](#master-llm-configuration)
-   [RAG and Knowledge Retrieval](#rag-and-knowledge-retrieval)
-   [MCP and Live Kubernetes
    Investigation](#mcp-and-live-kubernetes-investigation)
-   [Observability, Grafana and
    Monitoring](#observability-grafana-and-monitoring)
-   [Remediation Safety](#remediation-safety)
-   [Running Locally](#running-locally)
-   [Kubernetes Deployment](#kubernetes-deployment)
-   [Testing](#testing)
-   [Security Notes](#security-notes)
-   [Troubleshooting](#troubleshooting)

------------------------------------------------------------------------

## Overview

Kubernetes troubleshooting often requires moving between cluster state,
pod logs, Kubernetes events, operational documentation, and possible
corrective actions. Kube-InsightAI brings these activities into a
conversational workflow.

The main LangGraph workflow is defined in `app/langgraph/graph.py`. It
analyzes a user's question, routes it based on intent, and invokes the
appropriate response path.

### Main workflows

  -----------------------------------------------------------------------
  Workflow                            What it does
  ----------------------------------- -----------------------------------
  Kubernetes documentation            Retrieves relevant Kubernetes SOP
                                      content through the configured
                                      LangChain retriever and generates
                                      an answer using that context.

  Live cluster query                  Calls Kubernetes tools through an
                                      MCP client and the deployed
                                      Kubernetes MCP server.

  Root-cause analysis (RCA)           Uses live investigation evidence to
                                      generate an evidence-based
                                      explanation, confidence level,
                                      recommendations, and verification
                                      steps.

  General DevOps response             Generates a response for questions
                                      routed to the general workflow.

  Remediation proposal                Describes a proposed action and
                                      target resource without executing
                                      the operation.
  -----------------------------------------------------------------------

## Key Features

-   **Intent-based routing with LangGraph** for documentation,
    live-cluster, general, investigation, and remediation requests.
-   **LangChain-based retrieval** of Kubernetes SOP content for
    documentation-focused answers.
-   **MCP integration** for retrieving live Kubernetes information
    through a dedicated server.
-   **Dynamic Master LLM Configuration** supporting multiple providers
    through LangChain's `ChatOpenAI` interface and OpenAI-compatible
    APIs.
-   **Admin LLM Configuration UI** for selecting providers, models, API
    credentials, base URLs, authentication headers, and temperature.
-   **Encrypted credential storage** using Fernet encryption before
    persisting LLM configuration in the application database.
-   **LLM connection testing** to validate provider configuration.
-   **Prometheus-based observability** for LLM requests, agent runs,
    LangGraph nodes, RAG retrievals, and MCP tool executions.
-   **Grafana Cloud dashboards** for visualizing application and
    retrieval/tool-level metrics.
-   **Evidence-based RCA** that distinguishes confirmed evidence, likely
    causes, possible contributing factors, and uncertainty.
-   **Remediation proposals** that clearly state that no Kubernetes
    operation was executed.
-   **FastAPI backend** with separate main, authentication,
    administration, and remediation routers.
-   **Kubernetes manifests** for deploying application components and
    configuring cluster access.
-   **Automated tests** in the `tests/` and `scripts/` directories.

------------------------------------------------------------------------

## Architecture

### High-level application architecture

``` mermaid
flowchart TB
    USER([User])
    UI[Web Dashboard and Assistant]
    API[FastAPI Application]
    ROUTES[API Routers<br/>Main · Authentication · Admin · Remediation]
    GRAPH[LangGraph Workflow]

    LLM[Dynamic Master LLM]
    CONFIG[LLM Configuration Service]
    DB[(Application Database)]
    PROVIDER[Configured LLM Provider]

    RETRIEVER[LangChain Retriever]
    SOP[(Kubernetes SOP Knowledge Base)]

    MCPCLIENT[MCP Client<br/>Streamable HTTP]
    SERVICE[Kubernetes MCP ClusterIP Service]
    MCP[MCP Server Deployment]
    K8SAPI[Kubernetes API Server]
    RESOURCES[Pods · Logs · Events · Deployments · Services]

    USER --> UI --> API
    API --> ROUTES
    ROUTES --> GRAPH
    API <--> DB

    GRAPH --> LLM
    LLM --> CONFIG
    CONFIG <--> DB
    LLM --> PROVIDER

    GRAPH --> RETRIEVER
    SOP --> RETRIEVER

    GRAPH --> MCPCLIENT
    MCPCLIENT <--> SERVICE
    SERVICE <--> MCP
    MCP <--> K8SAPI
    K8SAPI <--> RESOURCES
```

This is a component-level overview, not a literal trace of every
request. Individual workflows use only the components needed for the
request. The exact database engine and schema depend on the active
database configuration.

### Main LangGraph request flow

``` mermaid
flowchart TD
    START([User Question]) --> ANALYZE[Analyze Question with LLM]
    ANALYZE --> ROUTER{Intent Router}

    ROUTER -->|Kubernetes documentation| RETRIEVE[Retrieve SOP Context]
    RETRIEVE --> K8S[Generate Kubernetes Answer]
    K8S --> END1([End])

    ROUTER -->|Live cluster query or investigation| MCP[Query Kubernetes through MCP]
    MCP --> CHECK{Investigation Intent?}
    CHECK -->|Yes| RCA[Analyze Live Evidence and Recommend Actions]
    RCA --> END2([End])
    CHECK -->|No| END3([End])

    ROUTER -->|General question| GENERAL[Generate General Response]
    GENERAL --> END4([End])

    ROUTER -->|Remediation proposal| REM[Create Proposal Only]
    REM --> END5([End])
```

The router is intent-based and uses phrase/keyword checks in the current
implementation. It is not a general-purpose classifier model. The
graph's MCP branch proceeds to RCA when `investigation_intent` is true;
ordinary MCP requests can end after the MCP workflow.

## Request Workflow

1.  **Receive a request:** The user interacts with the web frontend,
    which sends requests to the FastAPI backend.
2.  **Analyze the question:** The main graph invokes the active chat
    model to create a short analysis of the question.
3.  **Route by intent:** The router selects the Kubernetes
    documentation, MCP, general-response, or remediation-proposal path.
4.  **Retrieve information:** Documentation requests retrieve relevant
    SOP content; live requests call MCP tools to query Kubernetes.
5.  **Generate a response:** The relevant response node uses the
    configured LLM and available context.
6.  **Return the answer:** The API returns the workflow result to the
    frontend.

For investigation requests, the RCA prompt instructs the model to avoid
inventing cluster facts, distinguish confirmed evidence from hypotheses,
state confidence, recommend prioritized actions, and provide manual
verification steps.

------------------------------------------------------------------------

## Technology Stack

  ---------------------------------------------------------------------------
  Area                                Technology / implementation
  ----------------------------------- ---------------------------------------
  Frontend                            HTML, CSS, JavaScript

  Backend API                         FastAPI

  Workflow orchestration              LangGraph

  LLM integration                     LangChain `ChatOpenAI`

  LLM configuration                   Database-backed Master LLM
                                      Configuration

  Supported LLM providers             OpenAI, NVIDIA, DeepSeek, Hugging Face,
                                      OpenRouter, Ollama/vLLM, LLMFoundry,
                                      custom OpenAI-compatible APIs

  Credential encryption               Fernet

  Retrieval                           LangChain retriever imported by the
                                      main graph

  Separate RAG implementation         Custom Python pipeline with ChromaDB
                                      under
                                      `retrieval-augmented-generation/rag/`

  Tool integration                    Model Context Protocol (MCP),
                                      Streamable HTTP client

  Cluster integration                 Kubernetes Python client in the MCP
                                      server

  Database                            Initialized through `app/database.py`;
                                      verify the active configuration for the
                                      selected database engine

  Containerization                    Docker

  Orchestration                       Kubernetes

  CI/CD                               Jenkins pipeline (`Jenkinsfile`)

  Testing                             pytest and API/security test scripts

  Monitoring                          Prometheus and Grafana Cloud
  ---------------------------------------------------------------------------

------------------------------------------------------------------------

## Repository Structure

The following is a curated view of the main repository areas. It omits
generated databases, local vector-store contents, and experimental files
to keep the overview readable.

``` text
Kube-InsightAI-Agentv2.0/
├── app/
│   ├── agent/
│   │   ├── graph.py
│   │   └── state.py
│   ├── api/
│   │   ├── admin_routes.py
│   │   ├── auth_routes.py
│   │   ├── remediation_routes.py
│   │   └── routes.py
│   ├── langgraph/
│   │   ├── graph.py
│   │   └── state.py
│   ├── llm/
│   │   ├── llm.py
│   │   ├── crypto.py
│   │   └── config_service.py
│   ├── mcp/
│   │   ├── remediation.py
│   │   ├── client.py
│   │   └── server.py
│   ├── main.py
│   ├── mcp_client.py
│   ├── auth.py
│   ├── database.py
│   └── recommendations.py
├── frontend/
│   ├── assistant/
│   │   ├── assistant.html
│   │   ├── assistant.css
│   │   └── assistant.js
│   ├── dashboard/
│   │   ├── dashboard.html
│   │   ├── dashboard.css
│   │   ├── dashboard.js
│   │   └── auth.js
│   └── nginx.conf
├── kubernetes-manifests/
│   ├── agent.yaml
│   ├── frontend.yaml
│   ├── mcp.yaml
│   ├── namespace.yaml
│   ├── kube-insightai-pv.yaml
│   ├── kube-insightai-rbac.yaml
│   ├── app-admin-rbac.yaml
│   ├── approval-rbac.yaml
│   └── testing-files/
├── retrieval-augmented-generation/
│   ├── knowledge_base/
│   │   └── kubernetes/
│   ├── rag/
│   │   ├── document_loader.py
│   │   ├── text_splitter.py
│   │   ├── embeddings.py
│   │   ├── vector_store.py
│   │   ├── retriever.py
│   │   ├── generator.py
│   │   └── pipeline.py
│   ├── experiments/
│   └── Info.md
├── lc_demos/
│   ├── langchain_retriever_demo.py
│   ├── langchain_rag_chain.py
│   └── other LangChain learning/demo scripts
├── scripts/
│   ├── create_admin.py
│   ├── switch-to-gemini.sh
│   ├── switch-to-llmfoundry.sh
│   └── API and integration test scripts
├── tests/
├── Dockerfile
├── Dockerfile.frontend
├── Dockerfile.mcp
├── Jenkinsfile
├── requirements.txt
├── requirements-mcp.txt
├── pytest.ini
├── .env.example
└── README.md
```

### Important implementation distinction

The main application graph imports its retriever from
`lc_demos/langchain_retriever_demo.py` and document formatting from
`lc_demos/langchain_rag_chain.py`.

The custom pipeline in `retrieval-augmented-generation/rag/` has its own
document loading, splitting, embedding, ChromaDB, retrieval, and
generation modules. Treat it as a separate RAG implementation unless it
is explicitly wired into the main graph.

The repository also contains `app/agent/graph.py`, which is a separate
graph from the primary workflow in `app/langgraph/graph.py`. Do not
assume the two graphs are connected without checking the relevant call
sites.

------------------------------------------------------------------------

## Master LLM Configuration

Kube-InsightAI uses a dynamically configurable Master LLM to power its
LangGraph workflows. The active model is created through LangChain's
`ChatOpenAI` interface, allowing the application to communicate with
OpenAI and compatible provider APIs.

The implementation is located in `app/llm/`.

### Supported providers

The Master LLM Configuration interface supports the following provider
choices:

  Provider        Description
  --------------- -----------------------------------------
  OpenAI          OpenAI models and API
  NVIDIA          NVIDIA-hosted model APIs
  DeepSeek        DeepSeek models and API
  Hugging Face    Hugging Face inference endpoints
  OpenRouter      Models available through OpenRouter
  Ollama / vLLM   Self-hosted OpenAI-compatible endpoints
  LLMFoundry      LLMFoundry-hosted models
  Custom          Other OpenAI-compatible APIs

Provider availability and compatibility depend on the provider's API
endpoint, model identifier, authentication requirements, and supported
request format.

### Configuration options

Administrators can configure:

-   **Provider:** LLM service provider.
-   **Model Name:** Model identifier sent to the provider.
-   **API Token:** Provider authentication credential.
-   **API Base URL:** Provider API endpoint.
-   **Authentication Header:** Authentication header format, such as
    `Authorization: Bearer` or a provider-specific header.
-   **Temperature:** Model response-generation temperature.

When updating a configuration, the API token can be left blank to retain
the previously saved credential, where supported by the configuration
service.

### Administration interface

Navigate to **LLM Configuration** under the **SYSTEM** section of the
dashboard.

The page provides:

1.  Master LLM Settings.
2.  Provider and model selection.
3.  API token and endpoint configuration.
4.  Authentication header configuration.
5.  Temperature adjustment.
6.  Test Connection functionality.
7.  Save Configuration functionality.
8.  Active LLM Configuration summary, including provider, model, base
    URL, temperature, and last-updated information.

Access to the configuration API is restricted to administrators.

### Backend implementation

  -----------------------------------------------------------------------
  Component                           Responsibility
  ----------------------------------- -----------------------------------
  `app/llm/llm.py`                    Creates and provides the configured
                                      `ChatOpenAI` model; manages
                                      reusable HTTP clients and LLM
                                      metrics callbacks

  `app/llm/crypto.py`                 Encrypts and decrypts stored
                                      credentials using Fernet

  `app/llm/config_service.py`         Reads and persists the active LLM
                                      configuration

  `LLMConfig` database model          Stores the active configuration and
                                      encrypted credential data

  `app/api/routes.py`                 Exposes LLM configuration and
                                      connection-testing endpoints

  FastAPI lifespan                    Initializes application resources
                                      and closes reusable LLM HTTP
                                      clients during shutdown
  -----------------------------------------------------------------------

### API endpoints

  Method   Endpoint            Purpose
  -------- ------------------- ----------------------------------------
  `GET`    `/api/llm/config`   Retrieve the active LLM configuration
  `PUT`    `/api/llm/config`   Create or update the LLM configuration
  `POST`   `/api/llm/test`     Test the configured LLM connection

These endpoints require administrator authorization. The API should not
expose plaintext stored credentials when returning configuration
details.

### Credential security and encryption key

API credentials are encrypted using Fernet before being persisted in the
application database.

The encryption key is supplied through the `LLM_ENCRYPTION_KEY`
environment variable.

Generate a Fernet key for a new environment with:

``` bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Configure the generated key securely in the local environment or
deployment Secret. Do not commit the key, API tokens, or other
credentials to source control.

**Important:** Back up the encryption key securely. Existing encrypted
credentials cannot be decrypted without the corresponding key. Do not
casually rotate or replace the key after credentials have been stored;
plan a controlled credential re-encryption or reconfiguration procedure
first.

### LLM observability

The LLM implementation includes request metrics for monitoring model
activity, including request counts, token usage where available, and
request duration. Token usage may not be reported by every provider or
model.

The configured Master LLM is used by the application's LangGraph
workflows rather than requiring a provider to be hardcoded into the main
graph.

### Legacy provider-switching scripts

The repository may contain scripts such as:

-   `scripts/switch-to-llmfoundry.sh`
-   `scripts/switch-to-gemini.sh`

Treat these as legacy or environment-specific utilities. The
dashboard-backed Master LLM Configuration is the primary provider
configuration mechanism in the current implementation. Review a script
before running it, and do not assume it updates the database-backed
active configuration.

------------------------------------------------------------------------

## RAG and Knowledge Retrieval

The main graph's documentation workflow uses a LangChain retriever to
find relevant Kubernetes SOP content.

### Main application path

``` mermaid
flowchart LR
    Q[User Kubernetes Question]
    R[LangChain Retriever]
    DOCS[Retrieved SOP Documents]
    FORMAT[Format Document Context]
    PROMPT[Question + Analysis + Context]
    LLM[Configured Master LLM]
    A[Markdown Answer]

    Q --> R --> DOCS --> FORMAT --> PROMPT --> LLM --> A
```

The `retrieve_context()` node:

1.  Extracts the user's question.
2.  Invokes the configured retriever.
3.  Formats the returned documents.
4.  Stores the context and source metadata in graph state.
5.  Handles retrieval errors by returning empty context and an error
    message.

The `kubernetes_response()` node uses the retrieved context as its
primary information source and instructs the model not to invent
live-cluster details.

### Separate custom RAG pipeline

The `retrieval-augmented-generation/rag/` directory contains a separate
implementation with modules for:

-   Loading Kubernetes knowledge-base documents.
-   Splitting Markdown content into chunks.
-   Creating embeddings.
-   Persisting vectors in ChromaDB.
-   Retrieving relevant documents.
-   Generating an answer from retrieved content.
-   Running the pipeline through `pipeline.py`.

The directory also includes retrieval experiments such as basic
retrieval, structure-aware retrieval, hybrid retrieval, MMR, and LLM
reranking. These are repository experiments; do not assume every
experiment is enabled in the production request path.

------------------------------------------------------------------------

## MCP and Live Kubernetes Investigation

The main application's MCP client is `app/mcp_client.py`. It uses the
MCP Python client with **Streamable HTTP** and connects to the
configured Kubernetes MCP endpoint.

The Kubernetes manifest `kubernetes-manifests/mcp.yaml` defines a
Kubernetes MCP server Deployment and a ClusterIP Service on port `8001`
in the `kube-insightaiv2` namespace.

### Live investigation path

``` mermaid
flowchart LR
    GRAPH[LangGraph MCP Workflow]
    CLIENT[app/mcp_client.py]
    SVC[ClusterIP Service<br/>Port 8001]
    SERVER[MCP Server]
    PYCLIENT[Kubernetes Python Client]
    API[Kubernetes API Server]
    OBJECTS[Cluster Resources]

    GRAPH <--> CLIENT
    CLIENT <--> SVC
    SVC <--> SERVER
    SERVER <--> PYCLIENT
    PYCLIENT <--> API
    API <--> OBJECTS
```

The MCP server exposes tools for retrieving Kubernetes information. The
exact set of available operations and access scope depend on
`app/mcp/server.py`, the Kubernetes Python client configuration, and the
applicable RBAC manifests.

### Namespace behavior

The shared `mcp_response()` implementation attempts to extract a
namespace from the question. When none is specified, it defaults to:

``` text
kube-insightaiv2
```

For requests involving logs, health checks, ownership, or investigation,
the workflow first retrieves pods from the selected namespace and uses
that information to resolve the requested pod or component.

------------------------------------------------------------------------

## Observability, Grafana and Monitoring

Kube-InsightAI includes Prometheus instrumentation across the main
AI-agent execution path. The metrics help make LLM usage, graph
execution, knowledge retrieval, and live Kubernetes tool calls
measurable.

The application exposes its Prometheus metrics through the `/metrics`
endpoint. Prometheus can scrape the application metrics, and the
collected data can be visualized in Grafana. The monitoring setup also
uses Grafana Cloud dashboards.

### Observability coverage

  ----------------------------------------------------------------------------------------------------
  Layer                   What is measured          Example Prometheus metrics
  ----------------------- ------------------------- --------------------------------------------------
  LLM                     Request counts by model   `kube_insightai_llm_requests_total`,
                          and status, input/output  `kube_insightai_llm_input_tokens_total`,
                          token usage,              `kube_insightai_llm_output_tokens_total`,
                          token-usage-unavailable   `kube_insightai_llm_request_duration_seconds`
                          events, and request       
                          duration                  

  Agent                   Agent run counts by       `kube_insightai_agent_runs_total`,
                          status, run duration, and `kube_insightai_agent_run_duration_seconds`,
                          errors by error type      `kube_insightai_agent_errors_total`

  LangGraph               Execution counts,         `kube_insightai_agent_node_executions_total`,
                          duration, and errors for  `kube_insightai_agent_node_duration_seconds`,
                          individual graph nodes    `kube_insightai_agent_node_errors_total`

  RAG                     Retrieval outcomes,       `kube_insightai_rag_retrievals_total`,
                          retrieval duration,       `kube_insightai_rag_retrieval_duration_seconds`,
                          number of retrieved       `kube_insightai_rag_documents_retrieved`,
                          documents, and            `kube_insightai_rag_errors_total`
                          retrieval/processing      
                          errors                    

  MCP                     Tool invocation counts by `kube_insightai_mcp_tool_calls_total`,
                          server/tool/status,       `kube_insightai_mcp_tool_duration_seconds`,
                          invocation duration, and  `kube_insightai_mcp_tool_errors_total`
                          errors                    
  ----------------------------------------------------------------------------------------------------

The LangGraph node metrics identify activity in the instrumented nodes,
including `analyze`, `router`, `retrieve_context`, `kubernetes`, `mcp`,
`rca`, `general`, and `remediation`.

MCP duration measures the complete client-side invocation, including
session initialization, the tool call, and session cleanup. It should
therefore be interpreted as end-to-end MCP client invocation time rather
than only the remote tool's internal processing time.

### Monitoring architecture

``` mermaid
flowchart LR
    APP[Kube-InsightAI FastAPI Agent]
    METRICS["/metrics endpoint"]
    PROM[Prometheus]
    CLOUD[Grafana Cloud]
    DASH[Observability Dashboards]

    APP --> METRICS
    PROM -->|Scrapes metrics| METRICS
    PROM -->|Remote write| CLOUD
    CLOUD --> DASH
```

------------------------------------------------------------------------

## Remediation Safety

Kube-InsightAI currently has two distinct remediation-related behaviors:

1.  **Standalone proposal workflow:** Builds a remediation proposal from
    the request and returns the action, resource kind, resource name,
    namespace, and reason. It explicitly states that no Kubernetes
    operation was executed.
2.  **Evidence-based remediation request:** When the request explicitly
    asks for remediation based on live evidence, the router sends it
    through MCP investigation and RCA so recommendations can be based on
    collected evidence.

The RCA prompt directs the model to:

-   Avoid inventing resource state, events, logs, timestamps, or
    configuration.
-   Distinguish confirmed evidence from likely causes and possible
    contributing factors.
-   State a confidence level and explain uncertainty.
-   Prioritize targeted diagnostics and low-risk checks before
    disruptive changes.
-   Flag risky operations and provide manual verification steps.

**No automatic remediation execution is established by the reviewed
graph code.** Any future execution feature should include explicit
authorization, least-privilege RBAC, approval gates where appropriate,
audit logging, and post-action verification.

------------------------------------------------------------------------

## Running Locally

The exact dependency set and startup command should match your current
environment and `requirements.txt`. The following is a general local
setup for the FastAPI application.

### 1. Clone the repository

``` bash
git clone <your-repository-url>
cd <your-repository-directory>
```

Replace the placeholders with your repository URL and directory name.

### 2. Create and activate a virtual environment

Linux/macOS:

``` bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows PowerShell:

``` powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

``` bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If you are developing or running the MCP server separately, review
`requirements-mcp.txt` and install the dependencies required for that
component.

### 4. Configure environment variables

Create `.env` from `.env.example` if it contains the settings for your
current environment.

The Master LLM credential encryption key must be available to the
backend:

``` dotenv
LLM_ENCRYPTION_KEY=your_fernet_encryption_key
```

Generate a key with:

``` bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Also configure the database, authentication, MCP endpoint, and other
application settings required by your local environment. The LLM
provider, model, token, base URL, authentication header, and temperature
are configured through the administrator dashboard after the application
is running.

Do not commit `.env`, encryption keys, API tokens, or real credentials
to source control.

### 5. Start the API

From the repository root:

``` bash
uvicorn app.main:app --reload
```

The FastAPI application defines a root health endpoint at `/` that
returns a simple service status. With the default Uvicorn port, it is
available at:

``` text
http://127.0.0.1:8000/
```

FastAPI's interactive API documentation is normally available at `/docs`
when enabled by the application configuration.

> The API process alone does not guarantee that the frontend, database,
> LLM provider, or MCP server is configured and reachable. Configure and
> start each required dependency for the workflows you want to test.

------------------------------------------------------------------------

## Kubernetes Deployment

Kubernetes manifests are stored in `kubernetes-manifests/`.

Relevant files include:

  -----------------------------------------------------------------------
  Manifest                            Purpose indicated by the filename
  ----------------------------------- -----------------------------------
  `namespace.yaml`                    Application namespace

  `agent.yaml`                        Agent/backend deployment resources

  `frontend.yaml`                     Frontend deployment/service
                                      resources

  `mcp.yaml`                          Kubernetes MCP server Deployment
                                      and ClusterIP Service

  `kube-insightai-rbac.yaml`          Kubernetes access permissions for
                                      the application

  `app-admin-rbac.yaml`               Application administration-related
                                      RBAC resources

  `approval-rbac.yaml`                Approval-related RBAC resources

  `kube-insightai-pv.yaml`            Persistent volume resources
  -----------------------------------------------------------------------

Before deploying:

1.  Review image names and tags in the manifests.
2.  Confirm the namespace and Service names match the application
    configuration.
3.  Create or update Kubernetes Secrets for database credentials,
    `LLM_ENCRYPTION_KEY`, and other sensitive configuration.
4.  Verify ServiceAccount bindings and RBAC permissions grant only the
    required access.
5.  Confirm storage configuration matches your cluster's available
    storage.
6.  Apply manifests in the order required by their dependencies.
7.  Verify pod readiness, Services, and logs after deployment.

Example inspection commands:

``` bash
kubectl get namespaces
kubectl get pods -n kube-insightaiv2
kubectl get services -n kube-insightaiv2
kubectl get deployments -n kube-insightaiv2
kubectl logs deployment/kube-insightaiv2-mcp -n kube-insightaiv2
```

The final command assumes the MCP Deployment is named
`kube-insightaiv2-mcp`, as shown in the supplied manifest. Confirm
actual resource names before running commands in a different
environment.

The repository includes a `Jenkinsfile` and Dockerfiles for the
application, frontend, and MCP server. Review those files for the
current build, image-tagging, and deployment pipeline details.

------------------------------------------------------------------------

## Testing

The repository contains tests under `tests/` and additional
API/integration scripts under `scripts/`.

Run the configured pytest suite from the repository root:

``` bash
pytest
```

You can also run an individual test file, for example:

``` bash
pytest tests/test_remediation.py
pytest tests/test_remediation_api.py
pytest tests/test_remediation_persistence.py
pytest tests/test_database_migration.py
```

Additional scripts cover areas such as authentication,
authorization/RBAC, administration APIs, audit APIs, MCP clients,
LangGraph, and remediation. Inspect each script before running it
because some may require a live API, a Kubernetes cluster, configured
credentials, or other services.

For CI/CD, configure the pipeline to fail when the required automated
tests fail. Run tests before building and publishing deployment images.

------------------------------------------------------------------------

## Security Notes

-   Keep `.env`, API tokens, passwords, encryption keys, and Kubernetes
    Secret values out of Git.
-   Use `.env.example` for placeholder values only.
-   Protect `LLM_ENCRYPTION_KEY` and retain a secure backup. Losing the
    key can make previously encrypted LLM credentials unusable.
-   Restrict Kubernetes access through least-privilege RBAC and a
    dedicated ServiceAccount.
-   Review the exact permissions granted to the agent and MCP server
    before exposing them to a cluster.
-   Protect authentication and administrative endpoints.
-   Avoid logging credentials or sensitive application data.
-   Treat live-cluster output and logs as operationally sensitive.
-   Validate remediation targets and require appropriate authorization
    before any future execution capability.
-   Do not grant broad permissions or remove control-plane taints just
    to make a workload schedule.
-   Use image tags that can be traced to a specific build and follow
    your organization's image-scanning and deployment practices.

------------------------------------------------------------------------

## Troubleshooting

### LLM configuration or connection failure

1.  Confirm that the application database is reachable.
2.  Verify that `LLM_ENCRYPTION_KEY` is configured in the backend
    environment.
3.  Confirm that the selected provider, model name, and API Base URL are
    correct.
4.  Verify that the provider API token is valid and has the required
    permissions.
5.  Use the dashboard's **Test Connection** function.
6.  Inspect backend logs for provider, network, TLS, or authentication
    errors.

If encrypted credentials cannot be decrypted, verify that the
application is using the same Fernet encryption key that was used to
encrypt them. Do not replace the key casually after credentials have
been stored.

Do not paste tokens or encryption keys into logs, issue trackers, or
public repositories.

### MCP connection failure

1.  Confirm the MCP Deployment is ready.
2.  Check the ClusterIP Service name and port.
3.  Confirm the configured `KUBERNETES_MCP_URL` matches the in-cluster
    Service and MCP endpoint path.
4.  Inspect MCP server logs.
5.  Verify the ServiceAccount and RBAC permissions allow the requested
    operation.

### RAG returns no useful context

1.  Confirm the configured main retriever is available.
2.  Verify the Kubernetes SOP documents are present and indexed as
    expected.
3.  Inspect retrieval logs and document metadata.
4.  Remember that the main graph uses the retriever from `lc_demos/`;
    the separate custom pipeline under
    `retrieval-augmented-generation/rag/` is not automatically the
    active main-graph retriever.

### Live investigation lacks enough evidence

The RCA workflow is designed to acknowledge insufficient evidence
instead of inventing a cause. Check that the MCP tool call succeeded and
that the returned context includes relevant pod state, owner
information, events, and logs.

### Kubernetes resource not found

1.  Confirm the requested namespace.
2.  Remember that the MCP workflow defaults to `kube-insightaiv2` if no
    namespace is detected.
3.  Verify the resource name against the actual cluster.
4.  Check that the MCP server's Kubernetes identity has permission to
    list or inspect the resource.

------------------------------------------------------------------------

**Project:** Kube-InsightAI-Agent v2.0\
**Documentation:** This README describes the documented application
architecture and configuration. Verify implementation details against
the current source code and deployment manifests before applying
operational changes.
