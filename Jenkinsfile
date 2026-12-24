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
                    # Offline Alembic migration-chain integrity check (no database connection).
                    python scripts/check_migration_chain.py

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
                    echo "Detected Node.js version: $(node -v) (major:${NODE_MAJOR})"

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
                        kubernetes-manifests/ca-signer/deployment.yaml \
                            kubernetes-manifests/agent.yaml \
                        kubernetes-manifests/frontend.yaml \
                        kubernetes-manifests/mcp.yaml \
                        kubernetes-manifests/execution-service.yaml

                    kubectl apply -f kubernetes-manifests/namespace.yaml
                    kubectl apply -f kubernetes-manifests/ca-signer/namespace.yaml
                    kubectl apply -f kubernetes-manifests/ca-signer/rbac.yaml
                '''

                    // Provision isolated CA signing key strictly in kube-insightai-ca-signer.
                    // NEVER distribute ca.key into kube-insightaiv2.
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
                            umask 077

                            test -s "$AGENT_CA_CERT_FILE"
                            test -s "$AGENT_CA_KEY_FILE"
                            test -n "$GATEWAY_AUTH_TOKEN"

                            SECRET_DIR=$(mktemp -d)
                            trap 'rm -rf "$SECRET_DIR"' EXIT

                            printf '%s' "$GATEWAY_AUTH_TOKEN" \
                                > "$SECRET_DIR/GATEWAY_AUTH_TOKEN"

                            # Isolated CA Signer ONLY: Agent CA certificate and private signing key.
                            kubectl create secret generic kube-insightai-ca-private-key \
                                -n kube-insightai-ca-signer \
                                --from-file=ca.crt="$AGENT_CA_CERT_FILE" \
                                --from-file=ca.key="$AGENT_CA_KEY_FILE" \
                                --dry-run=client -o yaml | kubectl apply -f -

                            # Application namespace: public Agent CA certificate ONLY (no ca.key).
                            kubectl create secret generic kube-insightai-agent-ca-public \
                                -n kube-insightaiv2 \
                                --from-file=ca.crt="$AGENT_CA_CERT_FILE" \
                                --dry-run=client -o yaml | kubectl apply -f -

                            # Gateway authentication token.
                            kubectl create secret generic kube-insightai-gateway-auth \
                                -n kube-insightaiv2 \
                                --from-file=GATEWAY_AUTH_TOKEN="$SECRET_DIR/GATEWAY_AUTH_TOKEN" \
                                --dry-run=client -o yaml | kubectl apply -f -

                            echo "Isolated Agent CA key, public CA cert, and Gateway auth Secrets provisioned."
                        '''
                    }

                    // Provision CA signer server mTLS TLS Secret in kube-insightai-ca-signer.
                    withCredentials([
                        file(
                            credentialsId: 'SIGNER_SERVER_CERT',
                            variable: 'SIGNER_SERVER_CERT_FILE'
                        ),
                        file(
                            credentialsId: 'SIGNER_SERVER_KEY',
                            variable: 'SIGNER_SERVER_KEY_FILE'
                        ),
                        file(
                            credentialsId: 'SIGNER_CLIENT_CA_CERT',
                            variable: 'SIGNER_CLIENT_CA_CERT_FILE'
                        )
                    ]) {
                        sh '''
                            set +x
                            set -eu
                            umask 077

                            test -s "$SIGNER_SERVER_CERT_FILE"
                            test -s "$SIGNER_SERVER_KEY_FILE"
                            test -s "$SIGNER_CLIENT_CA_CERT_FILE"

                            kubectl create secret generic kube-insightai-signer-server-tls \
                                -n kube-insightai-ca-signer \
                                --from-file=tls.crt="$SIGNER_SERVER_CERT_FILE" \
                                --from-file=tls.key="$SIGNER_SERVER_KEY_FILE" \
                                --from-file=client-ca.crt="$SIGNER_CLIENT_CA_CERT_FILE" \
                                --dry-run=client -o yaml | kubectl apply -f -

                            echo "CA signer server mTLS Secret provisioned."
                        '''
                    }

                    // Provision dedicated CA signer PostgreSQL credentials in kube-insightai-ca-signer.
                    withCredentials([
                        string(
                            credentialsId: 'DB_USERNAME_SIGNER',
                            variable: 'DB_USERNAME_SIGNER'
                        ),
                        string(
                            credentialsId: 'DB_PASSWORD_SIGNER',
                            variable: 'DB_PASSWORD_SIGNER'
                        )
                    ]) {
                        sh '''
                            set +x
                            set -eu
                            umask 077

                            test -n "$DB_USERNAME_SIGNER"
                            test -n "$DB_PASSWORD_SIGNER"

                            SECRET_DIR=$(mktemp -d)
                            trap 'rm -rf "$SECRET_DIR"' EXIT

                            printf '%s' "$DB_USERNAME_SIGNER" \
                                > "$SECRET_DIR/DB_USERNAME"

                            printf '%s' "$DB_PASSWORD_SIGNER" \
                                > "$SECRET_DIR/DB_PASSWORD"

                            kubectl create secret generic kube-insightai-signer-db-credentials \
                                -n kube-insightai-ca-signer \
                                --from-file=DB_USERNAME="$SECRET_DIR/DB_USERNAME" \
                                --from-file=DB_PASSWORD="$SECRET_DIR/DB_PASSWORD" \
                                --dry-run=client -o yaml | kubectl apply -f -

                            echo "Dedicated CA signer database credentials Secret provisioned."
                        '''
                    }

                    // Provision central agent signer-client mTLS identity in kube-insightaiv2.
                    withCredentials([
                        file(
                            credentialsId: 'SIGNER_CLIENT_CERT',
                            variable: 'SIGNER_CLIENT_CERT_FILE'
                        ),
                        file(
                            credentialsId: 'SIGNER_CLIENT_KEY',
                            variable: 'SIGNER_CLIENT_KEY_FILE'
                        ),
                        file(
                            credentialsId: 'SIGNER_SERVER_CA_CERT',
                            variable: 'SIGNER_SERVER_CA_CERT_FILE'
                        )
                    ]) {
                        sh '''
                            set +x
                            set -eu
                            umask 077

                            test -s "$SIGNER_CLIENT_CERT_FILE"
                            test -s "$SIGNER_CLIENT_KEY_FILE"
                            test -s "$SIGNER_SERVER_CA_CERT_FILE"

                            kubectl create secret generic kube-insightai-signer-client-tls \
                                -n kube-insightaiv2 \
                                --from-file=tls.crt="$SIGNER_CLIENT_CERT_FILE" \
                                --from-file=tls.key="$SIGNER_CLIENT_KEY_FILE" \
                                --from-file=ca.crt="$SIGNER_SERVER_CA_CERT_FILE" \
                                --dry-run=client -o yaml | kubectl apply -f -

                            echo "Central agent signer-client mTLS Secret provisioned."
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

                // Create/update dedicated central agent database URL Secret (svc_central_agent).
                withCredentials([
                    string(
                        credentialsId: 'CENTRAL_AGENT_DATABASE_URL',
                        variable: 'CENTRAL_AGENT_DATABASE_URL'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu
                        umask 077

                        test -n "$CENTRAL_AGENT_DATABASE_URL"

                        SECRET_DIR=$(mktemp -d)
                        trap 'rm -rf "$SECRET_DIR"' EXIT

                        printf '%s' "$CENTRAL_AGENT_DATABASE_URL" \
                            > "$SECRET_DIR/CENTRAL_AGENT_DATABASE_URL"

                        kubectl create secret generic kube-insightai-central-agent-db \
                            -n kube-insightaiv2 \
                            --from-file=CENTRAL_AGENT_DATABASE_URL="$SECRET_DIR/CENTRAL_AGENT_DATABASE_URL" \
                            --dry-run=client -o yaml | kubectl apply -f -

                        echo "Dedicated central agent database URL Secret provisioned."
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

                    # Deploy isolated CA Signer (NetworkPolicy + Deployment + Service).
                    kubectl apply -f kubernetes-manifests/ca-signer/networkpolicy.yaml
                    kubectl apply -f kubernetes-manifests/ca-signer/deployment.yaml

                    # Deploy MCP.
                    kubectl apply -f kubernetes-manifests/mcp.yaml

                    # Deploy Executor.
                    kubectl apply -f kubernetes-manifests/execution-service.yaml

                    # Deploy Agent.
                    kubectl apply -f kubernetes-manifests/agent.yaml

                    # Deploy Frontend.
                    kubectl apply -f kubernetes-manifests/frontend.yaml

                    # Wait for rollouts.
                    kubectl rollout status deployment/kube-insightai-ca-signer \
                        -n kube-insightai-ca-signer --timeout=180s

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