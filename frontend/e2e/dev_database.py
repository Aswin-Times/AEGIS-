"""Connect browser-test provisioning to the development stack's PostgreSQL."""

import json
import os
from pathlib import Path

from sqlalchemy.engine import make_url

DEV = Path(__file__).resolve().parents[2] / "backend" / ".dev"


def dev_owner_url() -> str:
    passwords = json.loads((DEV / "db-passwords.json").read_text(encoding="utf-8"))
    admin_url = os.environ.get("AEGIS_ADMIN_DATABASE_URL")
    if admin_url is None:
        import pgserver

        # Attach to the server started by dev_stack.py. It owns the server lifecycle.
        admin_url = pgserver.get_server(DEV / "pgdata", cleanup_mode=None).get_uri()
    url = make_url(admin_url).set(
        drivername="postgresql+psycopg",
        username="aegis_owner",
        password=passwords["owner"],
        database="aegis",
    )
    return url.render_as_string(hide_password=False)
