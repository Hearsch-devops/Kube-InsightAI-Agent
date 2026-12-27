# Contributing to Kube-InsightAI-Agent

Thank you for your interest in contributing to Kube-InsightAI-Agent!

Kube-InsightAI-Agent is an AI-powered Kubernetes troubleshooting and operations platform. Contributions that improve reliability, security, scalability, documentation, and developer experience are welcome.

## 1. How to Contribute

You can contribute by:

- Reporting bugs and unexpected behaviour.
- Suggesting new features and improvements.
- Improving documentation and installation guides.
- Adding automated tests.
- Improving AI agents, MCP integrations, and RAG capabilities.
- Improving Kubernetes troubleshooting and remediation workflows.
- Identifying and fixing security issues.

## 2. Development Guidelines

Please follow these guidelines when making changes:

- Respect existing modular architecture and component boundaries.
- Keep frontend, agent, MCP, signer, and executor components isolated.
- Follow existing coding conventions and project structure.
- Avoid unnecessary dependencies.
- Never commit API keys, credentials, tokens, private certificates, or other secrets.
- Preserve explicit approval and execution separation for remediation operations.
- Use offline DBA-reviewed Alembic migrations for schema changes.
- Add automated tests for every change.

## 3. Submitting Changes

1. Fork the repository.
2. Clone your fork locally.
3. Create a separate branch for your changes.
4. Implement your changes.
5. Run the relevant automated tests.
6. Update documentation where necessary.
7. Submit a Pull Request against the main repository.

Please include:

- A clear description of the change.
- The problem being addressed.
- Testing performed.
- Relevant screenshots or logs, where applicable.
- Any security or compatibility considerations.

## 4. Pull Request Guidelines

- Keep pull requests focused and reasonably small.
- Avoid unrelated changes.
- Ensure existing functionality is not broken.
- Do not include secrets or sensitive information.
- Explain any architectural changes.
- Be responsive to review feedback.

## 5. Reporting Bugs

Please use GitHub Issues to report bugs and include:

- A clear description of the problem.
- Steps to reproduce the issue.
- Expected and actual behaviour.
- Relevant error messages or sanitized logs.
- Environment details, where applicable.

Do not publicly disclose security vulnerabilities. Follow SECURITY.md instead.

## 6. License

By submitting a contribution, you agree that your contribution will be licensed under the project's Apache License 2.0.

Please ensure that you have the right to submit the code and that third-party material complies with its applicable licensing terms.

Thank you for helping improve Kube-InsightAI-Agent!
