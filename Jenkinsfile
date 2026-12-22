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
                echo 'Running Python syntax checks and pytest...'

                sh '''
                    set -eu
                    . .venv/bin/activate

                    export DATABASE_URL="sqlite:////tmp/kube-insightai-ci-${BUILD_NUMBER}.db"
                    export KUBE_INSIGHTAI_TESTING="1"

                    python -m compileall -q app/api/routes.py app/database.py

                    if [ -d "tests" ] && [ "$(find tests -name "*.py" | wc -l)" -gt 0 ]; then
                        pytest -v
                    else
                        echo "No tests found. Skipping pytest."
                    fi
                '''
            }
        }

        stage('Frontend Tests') {
            steps {
                echo 'Running frontend syntax checks and Phase 6E race-condition tests...'

                sh '''
                    set -eu

                    if ! command -v node >/dev/null 2>&1; then
                        echo "ERROR: node is required to run frontend regression tests." >&2
                        exit 1
                    fi

                    NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
                    echo "Detected Node.js version: $(node -v) (major: ${NODE_MAJOR})"

                    if [ "${NODE_MAJOR}" -lt 14 ]; then
                        echo "WARNING: Node.js >= 14 is required for optional chaining syntax checks (found $(node -v)). Skipping node --check."
                    else
                        node --check frontend/dashboard/dashboard.js
                    fi

                    if [ -f "tests/test_batch6_phase6e_frontend_races.mjs" ]; then
                        if [ "${NODE_MAJOR}" -lt 18 ]; then
                            echo "WARNING: Node.js >= 18 is required for node --test (found $(node -v)). Skipping frontend race tests."
                        else
                            node --test tests/test_batch6_phase6e_frontend_races.mjs
                        fi
                    else
                        echo "No frontend race tests found. Skipping node --test."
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

                // Create/update dedicated executor database credentials Secret.
                withCredentials([
                    string(
                        credentialsId: 'DB_USERNAME_EXECUTOR',
                        variable: 'DB_USERNAME_EXECUTOR'
                    ),
                    string(
                        credentialsId: 'DB_PASSWORD_EXECUTOR',
                        variable: 'DB_PASSWORD_EXECUTOR'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu
                        umask 077

                        SECRET_DIR=$(mktemp -d)
                        trap 'rm -rf "$SECRET_DIR"' EXIT

                        printf '%s' "$DB_USERNAME_EXECUTOR" \
                            > "$SECRET_DIR/DB_USERNAME"

                        printf '%s' "$DB_PASSWORD_EXECUTOR" \
                            > "$SECRET_DIR/DB_PASSWORD"

                        kubectl create secret generic kube-insightai-executor-db-credentials \
                            -n kube-insightaiv2 \
                            --from-file=DB_USERNAME="$SECRET_DIR/DB_USERNAME" \
                            --from-file=DB_PASSWORD="$SECRET_DIR/DB_PASSWORD" \
                            --dry-run=client -o yaml | kubectl apply -f -

                        echo "Dedicated executor database credentials Secret provisioned."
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
                    kubectl rollout status deployment/kube-insightaiv2-mcp \
                        -n kube-insightaiv2 --timeout=180s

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
            echo "Backend:    ${IMAGE_NAME}:${IMAGE_TAG}"
            echo "Frontend:   ${FRONTEND_IMAGE}:${IMAGE_TAG}"
            echo "Mcp-Server: ${MCP_IMAGE}:${IMAGE_TAG}"
            echo "Execution:  ${EXECUTION_IMAGE}:${IMAGE_TAG}"
            echo "========================================"
        }

        failure {
            echo "Kube-InsightAI pipeline failed."
        }

        always {
            sh '''
                docker logout || true
                rm -f ca-certificates.crt || true
                rm -f "/tmp/kube-insightai-ci-${BUILD_NUMBER}.db" || true
            '''
        }
    }
}
