
from unittest.mock import MagicMock

from app.executor.service import record_execution_audit


def test_record_execution_audit():
    db = MagicMock()

    proposal = MagicMock()
    proposal.id = 15
    proposal.action = "delete_all_pods"
    proposal.namespace = "testing-files"
    proposal.resource_kind = "Pod"
    proposal.resource_name = "*"

    record_execution_audit(
        db=db,
        proposal=proposal,
        actor="admin",
        event_type="execution_succeeded",
        outcome="success",
        details={"deleted_pods": 3},
    )

    db.add.assert_called_once()

    audit_event = db.add.call_args.args[0]

    assert audit_event.proposal_id == 15
    assert audit_event.actor == "admin"
    assert audit_event.event_type == "execution_succeeded"
    assert audit_event.details["action"] == "delete_all_pods"
    assert audit_event.details["namespace"] == "testing-files"
    assert audit_event.details["outcome"] == "success"
    assert audit_event.details["deleted_pods"] == 3

    db.commit.assert_called_once()
