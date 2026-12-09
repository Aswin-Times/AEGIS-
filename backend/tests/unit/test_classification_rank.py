"""The classification scale has one source, so policy and governance cannot drift
(REMEDIATION_PLAN risk 36)."""

from aegis import classifications
from aegis.governance import gateway_check
from aegis.governance.engine import enforcement
from aegis.policy import engine


def test_every_call_site_uses_the_shared_table():
    assert engine.CLASSIFICATION_RANK is classifications.CLASSIFICATION_RANK
    assert enforcement.CLASSIFICATION_RANK is classifications.CLASSIFICATION_RANK
    assert gateway_check.CLASSIFICATION_RANK is classifications.CLASSIFICATION_RANK


def test_the_scale_is_ordered_from_least_to_most_sensitive():
    assert sorted(classifications.CLASSIFICATION_RANK.items(), key=lambda item: item[1]) == [
        ("public", 0),
        ("internal", 1),
        ("sensitive", 2),
    ]
