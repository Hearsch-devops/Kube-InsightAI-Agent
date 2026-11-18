import pytest

from app.executor.service import claim_proposal_for_execution

from app.executor.service import (
    ExecutionValidationError,
    load_approved_pod_deletion_proposal,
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
        label_selector="purpose=executor-deletion-test",
    ):
        self.action = action
        self.status = status
        self.resource_kind = resource_kind
        self.resource_name = resource_name
        self.namespace = namespace
        self.execution_enabled = execution_enabled
        self.label_selector = label_selector


class FakeDB:
    def __init__(self, proposal):
        self.proposal = proposal

    def get(self, model, proposal_id):
        return self.proposal


def test_valid_approved_proposal():
    proposal = FakeProposal()
    db = FakeDB(proposal)

    result = load_approved_pod_deletion_proposal(
        db, proposal_id=1, confirmed=True
    )

    assert result is proposal
    assert result.namespace == "testing-files"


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
