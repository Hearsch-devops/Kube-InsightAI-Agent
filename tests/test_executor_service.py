from types import SimpleNamespace

import pytest

from app.executor.service import (
    ExecutionValidationError,
    claim_proposal_for_execution,
    complete_proposal_execution,
    load_approved_deployment_deletion_proposal,
    load_approved_pod_deletion_proposal,
    load_approved_single_pod_deletion_proposal,
)


class FakeProposal:
    def __init__(
        self,
        action="delete_all_pods",
        status="approved",
        resource_kind="Pod",
        resource_name="*",
        namespace="testing-files",
        execution_enabled=False,
        label_selector=None,
        deployment=None,
        cluster_id="local-cluster-id",
    ):
        self.action = action
        self.status = status
        self.resource_kind = resource_kind
        self.resource_name = resource_name
        self.namespace = namespace
        self.execution_enabled = execution_enabled
        self.label_selector = label_selector
        self.deployment = deployment
        self.cluster_id = cluster_id


class FakeDB:
    def __init__(self, proposal, cluster=None):
        self.proposal = proposal
        self.cluster = cluster or SimpleNamespace(
            id="local-cluster-id",
            connection_method="local",
            status="connected",
            revoked_at=None,
        )

    def get(self, model, object_id):
        if model.__name__ == "RemediationProposal":
            return self.proposal
        if model.__name__ == "Cluster":
            if self.cluster is not None and self.cluster.id == object_id:
                return self.cluster
            return None
        return None


def test_valid_approved_proposal():
    proposal = FakeProposal()
    db = FakeDB(proposal)

    result = load_approved_pod_deletion_proposal(
        db, proposal_id=1, confirmed=True
    )

    assert result is proposal
    assert result.namespace == "testing-files"


@pytest.mark.parametrize(
    "proposal, cluster, message",
    [
        (
            FakeProposal(cluster_id=None),
            None,
            "missing its required cluster binding",
        ),
        (
            FakeProposal(cluster_id="unknown-cluster-id"),
            None,
            "unknown cluster",
        ),
        (
            FakeProposal(),
            SimpleNamespace(
                id="local-cluster-id",
                connection_method="local",
                status="revoked",
                revoked_at=None,
            ),
            "revoked cluster",
        ),
        (
            FakeProposal(),
            SimpleNamespace(
                id="local-cluster-id",
                connection_method="agent",
                status="connected",
                revoked_at=None,
            ),
            "Remote cluster remediation is disabled",
        ),
    ],
)
def test_proposal_with_invalid_cluster_binding_is_rejected(
    proposal, cluster, message
):
    db = FakeDB(proposal, cluster=cluster)

    with pytest.raises(ExecutionValidationError, match=message):
        load_approved_pod_deletion_proposal(
            db, proposal_id=1, confirmed=True
        )

@pytest.mark.parametrize(
    "proposal",
    [
        None,
        FakeProposal(status="proposed"),
        FakeProposal(status="rejected"),
        FakeProposal(action="restart_deployment"),
        FakeProposal(resource_kind="Deployment"),
        FakeProposal(resource_name="some-pod"),
        FakeProposal(namespace="Invalid_Namespace"),
        FakeProposal(execution_enabled=True),
        FakeProposal(label_selector=""),
    ],
)
def test_invalid_proposals_are_rejected(proposal):
    db = FakeDB(proposal)

    with pytest.raises(ExecutionValidationError):
        load_approved_pod_deletion_proposal(
            db, proposal_id=1, confirmed=True
        )

def test_confirmation_is_required():
    db = FakeDB(FakeProposal())

    with pytest.raises(ExecutionValidationError):
        load_approved_pod_deletion_proposal(
            db, proposal_id=1, confirmed=False
        )

def make_single_pod_proposal(**overrides):
    values = {
        "action": "delete_pod",
        "status": "approved",
        "resource_kind": "Pod",
        "resource_name": "scenario-3-crashloopbackoff",
        "namespace": "testing-files",
        "execution_enabled": False,
        "label_selector": None,
    }
    values.update(overrides)
    return FakeProposal(**values)

def make_deployment_deletion_proposal(**overrides):
    values = {
        "action": "delete_deployment",
        "status": "approved",
        "resource_kind": "Deployment",
        "resource_name": "executor-deployment-test",
        "namespace": "testing-files",
        "execution_enabled": False,
        "label_selector": None,
        "deployment": "executor-deployment-test",
    }
    values.update(overrides)
    return FakeProposal(**values)


def test_valid_approved_deployment_deletion_proposal():
    proposal = make_deployment_deletion_proposal()
    db = FakeDB(proposal)

    result = load_approved_deployment_deletion_proposal(
        db, proposal_id=1, confirmed=True
    )

    assert result is proposal
    assert result.action == "delete_deployment"
    assert result.resource_kind == "Deployment"
    assert result.resource_name == "executor-deployment-test"
    assert result.deployment == "executor-deployment-test"
    assert result.namespace == "testing-files"


@pytest.mark.parametrize(
    "proposal",
    [
        None,
        make_deployment_deletion_proposal(status="proposed"),
        make_deployment_deletion_proposal(status="rejected"),
        make_deployment_deletion_proposal(action="restart_deployment"),
        make_deployment_deletion_proposal(resource_kind="Pod"),
        make_deployment_deletion_proposal(resource_name="*"),
        make_deployment_deletion_proposal(
            resource_name="Invalid_Name"
        ),
        make_deployment_deletion_proposal(
            deployment="another-deployment"
        ),
        make_deployment_deletion_proposal(
            namespace="Invalid_Namespace"
        ),
        make_deployment_deletion_proposal(execution_enabled=True),
        make_deployment_deletion_proposal(
            label_selector="app=executor-deployment-test"
        ),
    ],
)
def test_invalid_deployment_deletion_proposals_are_rejected(proposal):
    db = FakeDB(proposal)

    with pytest.raises(ExecutionValidationError):
        load_approved_deployment_deletion_proposal(
            db, proposal_id=1, confirmed=True
        )

def test_deployment_deletion_accepts_default_namespace():
    proposal = make_deployment_deletion_proposal(namespace="default")
    db = FakeDB(proposal)

    result = load_approved_deployment_deletion_proposal(
        db, proposal_id=1, confirmed=True
    )

    assert result is proposal
    assert result.namespace == "default"

def test_deployment_deletion_requires_confirmation():
    db = FakeDB(make_deployment_deletion_proposal())

    with pytest.raises(ExecutionValidationError):
        load_approved_deployment_deletion_proposal(
            db, proposal_id=1, confirmed=False
        )

def test_valid_approved_single_pod_proposal():
    proposal = make_single_pod_proposal()
    db = FakeDB(proposal)

    result = load_approved_single_pod_deletion_proposal(
        db, proposal_id=1, confirmed=True
    )

    assert result is proposal
    assert result.action == "delete_pod"
    assert result.resource_name == "scenario-3-crashloopbackoff"
    assert result.namespace == "testing-files"


@pytest.mark.parametrize(
    "proposal",
    [
        None,
        make_single_pod_proposal(status="proposed"),
        make_single_pod_proposal(status="rejected"),
        make_single_pod_proposal(action="delete_all_pods"),
        make_single_pod_proposal(resource_kind="Deployment"),
        make_single_pod_proposal(resource_name="*"),
        make_single_pod_proposal(resource_name="Invalid_Pod"),
        make_single_pod_proposal(namespace="Invalid_Namespace"),
        make_single_pod_proposal(execution_enabled=True),
        make_single_pod_proposal(
            label_selector="purpose=executor-deletion-test"
        ),
    ],
)
def test_invalid_single_pod_proposals_are_rejected(proposal):
    db = FakeDB(proposal)

    with pytest.raises(ExecutionValidationError):
        load_approved_single_pod_deletion_proposal(
            db, proposal_id=1, confirmed=True
        )

def test_single_pod_deletion_accepts_default_namespace():
    proposal = make_single_pod_proposal(namespace="default")
    db = FakeDB(proposal)

    result = load_approved_single_pod_deletion_proposal(
        db, proposal_id=1, confirmed=True
    )

    assert result is proposal
    assert result.namespace == "default"

def test_single_pod_deletion_requires_confirmation():
    db = FakeDB(make_single_pod_proposal())

    with pytest.raises(ExecutionValidationError):
        load_approved_single_pod_deletion_proposal(
            db, proposal_id=1, confirmed=False
        )

class FakeClaimResult:
    def __init__(self, rowcount):
        self.rowcount = rowcount

class FakeClaimDB:
    def __init__(self, rowcount):
        self.rowcount = rowcount
        self.committed = False
        self.rolled_back = False

    def execute(self, statement):
        return FakeClaimResult(self.rowcount)

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


def test_claim_proposal_for_execution_succeeds():
    db = FakeClaimDB(rowcount=1)

    result = claim_proposal_for_execution(db, proposal_id=1)

    assert result is None
    assert db.committed is True
    assert db.rolled_back is False

def test_claim_proposal_for_execution_rejects_duplicate_claim():
    db = FakeClaimDB(rowcount=0)

    with pytest.raises(ExecutionValidationError):
        claim_proposal_for_execution(db, proposal_id=1)

    assert db.committed is False
    assert db.rolled_back is True

@pytest.mark.parametrize("status", ["succeeded", "failed"])
def test_complete_proposal_execution_succeeds(status):
    db = FakeClaimDB(rowcount=1)

    result = complete_proposal_execution(
        db,
        proposal_id=1,
        execution_status=status,
    )

    assert result is None
    assert db.committed is True
    assert db.rolled_back is False

def test_complete_proposal_execution_rejects_invalid_status():
    db = FakeClaimDB(rowcount=1)

    with pytest.raises(ExecutionValidationError):
        complete_proposal_execution(
            db,
            proposal_id=1,
            execution_status="running",
        )

    assert db.committed is False
    assert db.rolled_back is False

def test_complete_proposal_execution_rejects_non_running_proposal():
    db = FakeClaimDB(rowcount=0)

    with pytest.raises(ExecutionValidationError):
        complete_proposal_execution(
            db,
            proposal_id=1,
            execution_status="succeeded",
        )

    assert db.committed is False
    assert db.rolled_back is True
