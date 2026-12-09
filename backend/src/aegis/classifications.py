"""The resource classification scale, defined once.

The policy engine, the governance condition check, and the gateway all rank the same three
classifications. They share this one table so no copy can drift: a copy that drifted upward would
deny, but a copy that drifted downward would grant. Callers still decide for themselves how to
treat a value the table does not know, because only the caller knows whether one is possible; the
gateway and the governance check rank such a value above every limit, so they fail closed.
"""

from typing import Final

CLASSIFICATION_RANK: Final[dict[str, int]] = {"public": 0, "internal": 1, "sensitive": 2}
