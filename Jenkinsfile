
pipeline {

    agent any

    environment {
        IMAGE_NAME      = "95337/kube-insightaiv2-agent"
        FRONTEND_IMAGE  = "95337/kube-insightaiv2-frontend"
        MCP_IMAGE       = "95337/kube-insightaiv2-mcp-server"
        EXECUTION_IMAGE = "95337/kube-insightaiv2-execution-image"
        IMAGE_TAG       = "${BUILD_NUMBER}"
        PROJECT_NAME    = "kube-insight-ai"
    }

    stages {

        stage('Checkout') {
            steps {
                echo 'Checking out Kube-InsightAI source code...'
                checkout scm
            }
        }

        stage('Install Dependencies') {
            steps {
                echo 'Installing Python dependencies...'

                sh '''
                    set -eu

                    python3 -m venv .venv
                    . .venv/bin/activate

                    python -m pip install --upgrade pip
                    python -m pip install -r requirements.txt
                '''
            }
        }

        stage('Test') {
            steps {
                echo 'Running tests against isolated PostgreSQL 17...'

                sh '''
                    set -eu
                    . .venv/bin/activate

                    PG_CONTAINER="kube-insightai-pg-test-${BUILD_NUMBER}"
                    PG_DB="kube_insightai_test"
                    PG_USER="kube_insightai_test"
                    PG_PASSWORD="$(openssl rand -hex 24)"

                    # Always remove the temporary database container.
                    trap 'docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true' EXIT

                    # Start an isolated PostgreSQL 17 + pgvector instance.
                    docker run -d \
                        --name "$PG_CONTAINER" \
                        -p 127.0.0.1::5432 \
                        -e POSTGRES_DB="$PG_DB" \
                        -e POSTGRES_USER="$PG_USER" \
                        -e POSTGRES_PASSWORD="$PG_PASSWORD" \
                        pgvector/pgvector:pg17

                    # Discover the dynamically assigned host port.
                    PG_PORT="$(docker port "$PG_CONTAINER" 5432/tcp | awk -F: 'NR==1 {print $NF}')"

                    if [ -z "$PG_PORT" ]; then
                        echo "ERROR: Could not determine PostgreSQL host port."
                        exit 1
                    fi

                    # Wait for PostgreSQL readiness.
                    READY=0
                    for attempt in $(seq 1 60); do
                        if docker exec "$PG_CONTAINER" \
                            pg_isready -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
                            READY=1
                            break
                        fi
                        sleep 2
                    done

                    if [ "$READY" -ne 1 ]; then
                        echo "ERROR: PostgreSQL did not become ready."
                        docker logs "$PG_CONTAINER" || true
                        exit 1
                    fi

                    export DATABASE_URL="postgresql+psycopg://${PG_USER}:${PG_PASSWORD}@127.0.0.1:${PG_PORT}/${PG_DB}"
                    export KUBE_INSIGHTAI_TESTING="1"

                    echo "PostgreSQL test database is ready."

                    if [ -d "tests" ] && [ "$(find tests -name "*.py" | wc -l)" -gt 0 ]; then
                        pytest -v
                    else
                        echo "No tests found. Skipping pytest."
                    fi
                '''
            }
        }

        stage('Build RAG Knowledge Base') {
            steps {
                echo 'Building Kubernetes RAG knowledge base...'

                withCredentials([
                    string(
                        credentialsId: 'llmfoundry_token',
                        variable: 'LLMFOUNDRY_TOKEN'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu

                        . .venv/bin/activate
                        export PROJECT_NAME="$PROJECT_NAME"

                        cd retrieval-augmented-generation
                        python -m rag.vector_store
                    '''
                }
            }
        }

        stage('Build Application Image') {
            steps {
                echo "Building backend image: ${IMAGE_NAME}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker build -t ${IMAGE_NAME}:${IMAGE_TAG} .
                '''
            }
        }

        stage('Build Frontend Image') {
            steps {
                echo "Building dashboard image: ${FRONTEND_IMAGE}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker build -f Dockerfile.frontend -t ${FRONTEND_IMAGE}:${IMAGE_TAG} .
                '''
            }
        }

        stage('Build Mcp-Server Image') {
            steps {
                echo "Building Mcp-Server image: ${MCP_IMAGE}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker build -f Dockerfile.mcp -t ${MCP_IMAGE}:${IMAGE_TAG} .
                '''
            }
        }

        stage('Build Execution Image') {
            steps {
                echo "Building Execution image: ${EXECUTION_IMAGE}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker build -f Dockerfile.executor -t ${EXECUTION_IMAGE}:${IMAGE_TAG} .
                '''
            }
        }

        stage('Docker Login') {
            steps {
                echo 'Logging into Docker Hub...'

                withCredentials([
                    usernamePassword(
                        credentialsId: 'docker_login',
                        usernameVariable: 'DOCKER_USER',
                        passwordVariable: 'DOCKER_PASS'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu

                        echo "$DOCKER_PASS" | docker login \
                            --username "$DOCKER_USER" \
                            --password-stdin
                    '''
                }
            }
        }

        stage('Push Application Image') {
            steps {
                echo "Pushing backend image: ${IMAGE_NAME}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker push ${IMAGE_NAME}:${IMAGE_TAG}
                '''
            }
        }

        stage('Push Frontend Image') {
            steps {
                echo "Pushing dashboard image: ${FRONTEND_IMAGE}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker push ${FRONTEND_IMAGE}:${IMAGE_TAG}
                '''
            }
        }

        stage('Push Mcp Server') {
            steps {
                echo "Pushing Mcp-Server image: ${MCP_IMAGE}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker push ${MCP_IMAGE}:${IMAGE_TAG}
                '''
            }
        }

        stage('Push Execution image') {
            steps {
                echo "Pushing Execution image: ${EXECUTION_IMAGE}:${IMAGE_TAG}"

                sh '''
                    set -eu
                    docker push ${EXECUTION_IMAGE}:${IMAGE_TAG}
                '''
            }
        }

        stage('Deploy to Kubernetes') {
            steps {
                echo 'Deploying Kube-InsightAI V2 to Kubernetes...'

                // Replace image placeholders and create namespace.
                sh '''
                    set -eu

                    sed -i "s|BUILD_TAG|${IMAGE_TAG}|g" \
                        kubernetes-manifests/agent.yaml \
                        kubernetes-manifests/frontend.yaml \
                        kubernetes-manifests/mcp.yaml \
                        kubernetes-manifests/execution-service.yaml

                    kubectl apply -f kubernetes-manifests/namespace.yaml
                '''

                // Provision Agent CA, public CA certificate,
                // and Gateway authentication.
                withCredentials([
                    file(
                        credentialsId: 'AGENT_CA_CERT',
                        variable: 'AGENT_CA_CERT_FILE'
                    ),
                    file(
                        credentialsId: 'AGENT_CA_KEY',
                        variable: 'AGENT_CA_KEY_FILE'
                    ),
                    string(
                        credentialsId: 'GATEWAY_AUTH_TOKEN',
                        variable: 'GATEWAY_AUTH_TOKEN'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu

                        # Verify Jenkins credential files exist.
                        test -s "$AGENT_CA_CERT_FILE"
                        test -s "$AGENT_CA_KEY_FILE"
                        test -n "$GATEWAY_AUTH_TOKEN"

                        # Agent CA: certificate and private signing key.
                        kubectl create secret generic kube-insightai-agent-ca \
                            -n kube-insightaiv2 \
                            --from-file=ca.crt="$AGENT_CA_CERT_FILE" \
                            --from-file=ca.key="$AGENT_CA_KEY_FILE" \
                            --dry-run=client -o yaml | kubectl apply -f -

                        # Gateway trust: public CA certificate only.
                        kubectl create secret generic kube-insightai-agent-ca-public \
                            -n kube-insightaiv2 \
                            --from-file=ca.crt="$AGENT_CA_CERT_FILE" \
                            --dry-run=client -o yaml | kubectl apply -f -

                        # Gateway authentication token.
                        kubectl create secret generic kube-insightai-gateway-auth \
                            -n kube-insightaiv2 \
                            --from-literal=GATEWAY_AUTH_TOKEN="$GATEWAY_AUTH_TOKEN" \
                            --dry-run=client -o yaml | kubectl apply -f -

                        echo "Agent CA and Gateway authentication Secrets provisioned."
                    '''
                }

                // Create/update LLM credentials Secret.
                withCredentials([
                    string(
                        credentialsId: 'llmfoundry_token',
                        variable: 'LLMFOUNDRY_TOKEN'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu
                        umask 077

                        SECRET_DIR=$(mktemp -d)
                        trap 'rm -rf "$SECRET_DIR"' EXIT

                        printf '%s' "$LLMFOUNDRY_TOKEN" \
                            > "$SECRET_DIR/LLMFOUNDRY_TOKEN"

                        kubectl create secret generic kube-insightai-llm \
                            -n kube-insightaiv2 \
                            --from-file=LLMFOUNDRY_TOKEN="$SECRET_DIR/LLMFOUNDRY_TOKEN" \
                            --from-literal=PROJECT_NAME="$PROJECT_NAME" \
                            --dry-run=client -o yaml | kubectl apply -f -
                    '''
                }

                // Create/update database application credentials Secret.
                withCredentials([
                    string(
                        credentialsId: 'DB_USERNAME_APP',
                        variable: 'DB_USERNAME_APP'
                    ),
                    string(
                        credentialsId: 'DB_PASSWORD_APP',
                        variable: 'DB_PASSWORD_APP'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu
                        umask 077

                        SECRET_DIR=$(mktemp -d)
                        trap 'rm -rf "$SECRET_DIR"' EXIT

                        printf '%s' "$DB_USERNAME_APP" \
                            > "$SECRET_DIR/DB_USERNAME"

                        printf '%s' "$DB_PASSWORD_APP" \
                            > "$SECRET_DIR/DB_PASSWORD"

                        kubectl create secret generic kube-insightai-db-credentials \
                            -n kube-insightaiv2 \
                            --from-file=DB_USERNAME="$SECRET_DIR/DB_USERNAME" \
                            --from-file=DB_PASSWORD="$SECRET_DIR/DB_PASSWORD" \
                            --dry-run=client -o yaml | kubectl apply -f -
                    '''
                }

                // Create/update application authentication Secret.
                withCredentials([
                    string(
                        credentialsId: 'AUTH_SECRET_KEY',
                        variable: 'AUTH_SECRET_KEY'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu
                        umask 077

                        SECRET_DIR=$(mktemp -d)
                        trap 'rm -rf "$SECRET_DIR"' EXIT

                        printf '%s' "$AUTH_SECRET_KEY" \
                            > "$SECRET_DIR/AUTH_SECRET_KEY"

                        kubectl create secret generic kube-insightai-auth \
                            -n kube-insightaiv2 \
                            --from-file=AUTH_SECRET_KEY="$SECRET_DIR/AUTH_SECRET_KEY" \
                            --dry-run=client -o yaml | kubectl apply -f -
                    '''
                }

                // Create Executor authentication Secret.
                withCredentials([
                    string(
                        credentialsId: 'executor_token',
                        variable: 'EXECUTOR_TOKEN'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu
                        umask 077

                        printf '%s' "$EXECUTOR_TOKEN" | \
                            kubectl create secret generic kube-insightaiv2-executor-auth \
                                -n kube-insightaiv2 \
                                --from-file=EXECUTOR_TOKEN=/dev/stdin \
                                --dry-run=client -o yaml | kubectl apply -f -
                    '''
                }

                // Create LLM encryption Secret.
                withCredentials([
                    string(
                        credentialsId: 'LLM_ENCRYPTION_KEY',
                        variable: 'LLM_ENCRYPTION_KEY'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu
                        umask 077

                        printf '%s' "$LLM_ENCRYPTION_KEY" | \
                            kubectl create secret generic kube-insightai-llm-encryption \
                                -n kube-insightaiv2 \
                                --from-file=LLM_ENCRYPTION_KEY=/dev/stdin \
                                --dry-run=client -o yaml | kubectl apply -f -
                    '''
                }

                // Deploy application resources.
                sh '''
                    set -eu

                    # Apply ServiceAccount and RBAC permissions.
                    kubectl apply -f kubernetes-manifests/kube-insightai-rbac.yaml

                    # Deploy MCP.
                    kubectl apply -f kubernetes-manifests/mcp.yaml

                    # Deploy Executor.
                    kubectl apply -f kubernetes-manifests/execution-service.yaml

                    # Deploy Agent.
                    kubectl apply -f kubernetes-manifests/agent.yaml

                    # Deploy Frontend.
                    kubectl apply -f kubernetes-manifests/frontend.yaml

                    # Wait for rollouts.
                    kubectl rollout status deployment/kube-insightaiv2-executor \
                        -n kube-insightaiv2 --timeout=180s

                    kubectl rollout status deployment/kube-insightaiv2-agent \
                        -n kube-insightaiv2 --timeout=180s

                    kubectl rollout status deployment/kube-insightaiv2-frontend \
                        -n kube-insightaiv2 --timeout=180s
                '''
            }
        }
    }

    post {

        success {
            echo "========================================"
            echo "Kube-InsightAI CI/CD completed!"
            echo "Backend:  ${IMAGE_NAME}:${IMAGE_TAG}"
            echo "Frontend: ${FRONTEND_IMAGE}:${IMAGE_TAG}"
            echo "Mcp-Server: ${MCP_IMAGE}:${IMAGE_TAG}"
            echo "Execution: ${EXECUTION_IMAGE}:${IMAGE_TAG}"
            echo "========================================"
        }

        failure {
            echo "Kube-InsightAI pipeline failed."
        }

        always {
            sh '''
                docker logout || true
                rm -f ca-certificates.crt || true
            '''
        }
    }
}
