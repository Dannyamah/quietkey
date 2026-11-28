"""End-to-end check of the sandbox: real subprocess services against the fake vault."""

import socket

from quietkey.deployer import Deployer
from quietkey.vault import FakeVault


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_rotate_rollout_and_revoke_breaks_straggler(tmp_path):
    vault = FakeVault(tmp_path / "vault.db")
    old = vault.put("db/main")
    d = Deployer(tmp_path, vault, interval=0.2)
    try:
        for name in ("api", "cron"):
            d.add(name, free_port(), "db/main", old.version)
            d.start(name)
        assert d.health("api") and d.health("cron")

        new = vault.issue("db/main")
        d.set_secret("api", new.version)
        d.restart("api")
        assert d.health("api")

        # cron is still on the old key: the access log shows it, and revoking breaks it.
        assert any(c == "cron" for c, _ in vault.uses("db/main", old.version, since=0))
        vault.revoke("db/main", old.version)
        assert d.health("api")
        assert not d.health("cron")

        assert d.rollback("api") == old.version
    finally:
        d.stop_all()
