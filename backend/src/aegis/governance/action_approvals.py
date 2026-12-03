"""Apply governance separation of duties to the gateway's action approvals."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.db.models import GovernanceDecision, GovernanceGatewayCheck, GovernanceReview
from aegis.errors import Forbidden
from aegis.governance.approvals import OPEN_STATUSES, profile_owner_ids, verify_review_anchored
from aegis.governance.assets import load_state_for_update
from aegis.governance.engine.enforcement import Verdict
from aegis.governance.gateway_check import GatewayOutcome
from aegis.governance.roles import holds_reviewer


def require_action_approver(
    session: Session, user_id: UUID | None, policy_decision_id: UUID, *,
    current: GatewayOutcome | None = None,
) -> None:
    """Check applied holds recorded at submission or identified during re-evaluation."""
    original = session.execute(select(GovernanceGatewayCheck).where(
        GovernanceGatewayCheck.decision_id == policy_decision_id,
        GovernanceGatewayCheck.verdict == Verdict.HOLD.value,
    )).scalar_one_or_none()
    current_hold = (
        current if current is not None and current.check.verdict == Verdict.HOLD else None
    )
    holds = [hold for hold in (original, current_hold) if hold is not None]
    if not holds:
        return
    if user_id is None or not holds_reviewer(session, user_id):
        raise Forbidden(
            "A governance reviewer must approve this action.", code="GOVERNANCE_REVIEWER_REQUIRED",
        )

    asset_id = holds[0].asset_id
    state = load_state_for_update(session, asset_id) if asset_id is not None else None
    if state is None or state.current_profile_version_id is None:
        raise Forbidden("The governing profile is unavailable.", code="GOVERNANCE_INTEGRITY_FAILED")
    excluded = profile_owner_ids(session, state.current_profile_version_id)
    decision_ids = {hold.governance_decision_id for hold in holds} - {None}
    if state.current_decision_id is not None:
        decision_ids.add(state.current_decision_id)
    linked_review_ids = select(GovernanceDecision.review_id).where(
        GovernanceDecision.id.in_(decision_ids),
    )
    reviews = session.scalars(select(GovernanceReview).where(
        GovernanceReview.asset_id == asset_id,
        (GovernanceReview.id.in_(linked_review_ids) | GovernanceReview.status.in_(OPEN_STATUSES)),
    ))
    for review in reviews:
        verify_review_anchored(session, review)
        excluded.add(review.submitted_by)
        excluded.update(profile_owner_ids(session, review.profile_version_id))
    if user_id in excluded:
        raise Forbidden(
            "Asset owners and review submitters cannot approve this action.",
            code="SELF_APPROVAL_REFUSED",
        )
