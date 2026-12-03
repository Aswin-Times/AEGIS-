"""Reserve a login attempt before authenticating the account."""

from sqlalchemy import text

from aegis.canonical import canonical_hash, sha256_hex
from aegis.db.session import Database
from aegis.errors import LoginThrottled


def admit_login(
    db: Database, *, source: str, tenant_slug: str, email: str,
    source_limit: int, account_limit: int,
) -> None:
    keys = {
        "source_key": sha256_hex(source),
        "account_key": canonical_hash([tenant_slug, email.lower()]),
        "source_limit": source_limit,
        "account_limit": account_limit,
    }
    with db.engine.begin() as connection:
        allowed = connection.execute(text(
            "SELECT public.aegis_admit_login_attempt("
            ":source_key, :account_key, :source_limit, :account_limit)"
        ), keys).scalar_one()
    if not allowed:
        raise LoginThrottled()
