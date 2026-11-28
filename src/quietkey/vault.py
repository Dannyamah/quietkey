"""Fake secrets vault backed by SQLite, so sandbox service subprocesses can share it.

It models the small part of a real vault that matters here: versioned secrets,
issue, disable/enable (reversible), revoke, a per-version source fence (the old key
only works from inside our network, like an IP-conditioned policy), value
validation, and an access log of which consumer used which version, from where,
and whether it was accepted. A real HashiCorp Vault dev-server adapter can implement the same
methods later.
"""

from __future__ import annotations

import json
import secrets as _secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from .fingerprint import fingerprint
from .network import inside

SCHEMA = """
CREATE TABLE IF NOT EXISTS secrets (
    path TEXT NOT NULL,
    version INTEGER NOT NULL,
    value TEXT NOT NULL,
    fp TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'disabled', 'revoked')),
    created_ts REAL NOT NULL,
    revoked_ts REAL,
    PRIMARY KEY (path, version)
);
CREATE INDEX IF NOT EXISTS secrets_fp ON secrets (fp);
CREATE TABLE IF NOT EXISTS access_log (
    path TEXT NOT NULL,
    version INTEGER NOT NULL,
    consumer TEXT NOT NULL,
    ts REAL NOT NULL,
    ok INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '10.0.0.1'
);
CREATE INDEX IF NOT EXISTS access_pv ON access_log (path, version, ts);
CREATE TABLE IF NOT EXISTS fences (
    path TEXT NOT NULL,
    version INTEGER NOT NULL,
    cidrs TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY (path, version)
);
"""


class VaultError(Exception):
    pass


@dataclass(frozen=True)
class SecretRef:
    path: str
    version: int
    fp: str
    state: str


class FakeVault:
    def __init__(self, db_path: Path, clock=time.time):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path, timeout=5, isolation_level=None)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    # ---- write side -------------------------------------------------------
    def put(self, path: str, value: str | None = None) -> SecretRef:
        """Create a new active version of a secret (used by seeding and by issue())."""
        value = value or f"qk_live_{_secrets.token_hex(16)}"
        with self._conn() as c:
            row = c.execute("SELECT COALESCE(MAX(version), 0) FROM secrets WHERE path=?", (path,)).fetchone()
            version = row[0] + 1
            fp = fingerprint(value)
            c.execute(
                "INSERT INTO secrets VALUES (?,?,?,?, 'active', ?, NULL)",
                (path, version, value, fp, self._clock()),
            )
        return SecretRef(path, version, fp, "active")

    def issue(self, path: str) -> SecretRef:
        if not self.versions(path):
            raise VaultError(f"unknown secret path {path!r}")
        return self.put(path)

    def _set_state(self, path: str, version: int, frm: tuple[str, ...], to: str) -> SecretRef:
        with self._conn() as c:
            q = ",".join("?" * len(frm))
            cur = c.execute(
                f"UPDATE secrets SET state=?, revoked_ts=CASE WHEN ?='revoked' THEN ? ELSE revoked_ts END "
                f"WHERE path=? AND version=? AND state IN ({q})",
                (to, to, self._clock(), path, version, *frm),
            )
            if cur.rowcount != 1:
                raise VaultError(f"no {'/'.join(frm)} version {version} at {path!r}")
        return self.ref(path, version)

    def disable(self, path: str, version: int) -> SecretRef:
        """Reversible: the version stops authenticating but can be re-enabled."""
        return self._set_state(path, version, ("active",), "disabled")

    def enable(self, path: str, version: int) -> SecretRef:
        return self._set_state(path, version, ("disabled",), "active")

    def fence(self, path: str, version: int, cidrs: list[str]) -> list[str]:
        """Accept this version only from these source ranges. Non-breaking for consumers
        inside them; everyone else (the attacker holding the leaked value) is refused."""
        self.ref(path, version)
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO fences VALUES (?,?,?,?)",
                      (path, version, json.dumps(sorted(set(cidrs))), self._clock()))
        return sorted(set(cidrs))

    def fence_of(self, path: str, version: int) -> list[str] | None:
        with self._conn() as c:
            row = c.execute("SELECT cidrs FROM fences WHERE path=? AND version=?", (path, version)).fetchone()
        return json.loads(row[0]) if row else None

    def revoke(self, path: str, version: int) -> SecretRef:
        with self._conn() as c:
            cur = c.execute(
                "UPDATE secrets SET state='revoked', revoked_ts=? WHERE path=? AND version=? AND state IN ('active', 'disabled')",
                (self._clock(), path, version),
            )
            if cur.rowcount != 1:
                raise VaultError(f"no active version {version} at {path!r}")
        return self.ref(path, version)

    # ---- read side --------------------------------------------------------
    def ref(self, path: str, version: int) -> SecretRef:
        with self._conn() as c:
            row = c.execute(
                "SELECT path, version, fp, state FROM secrets WHERE path=? AND version=?", (path, version)
            ).fetchone()
        if not row:
            raise VaultError(f"no version {version} at {path!r}")
        return SecretRef(*row)

    def versions(self, path: str) -> list[SecretRef]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT path, version, fp, state FROM secrets WHERE path=? ORDER BY version", (path,)
            ).fetchall()
        return [SecretRef(*r) for r in rows]

    def lookup_fp(self, fp: str) -> SecretRef | None:
        with self._conn() as c:
            row = c.execute("SELECT path, version, fp, state FROM secrets WHERE fp=?", (fp,)).fetchone()
        return SecretRef(*row) if row else None

    def value(self, path: str, version: int) -> str:
        """Secret material. Only the deployer may call this; never pass it to the model."""
        with self._conn() as c:
            row = c.execute("SELECT value FROM secrets WHERE path=? AND version=?", (path, version)).fetchone()
        if not row:
            raise VaultError(f"no version {version} at {path!r}")
        return row[0]

    # ---- usage ------------------------------------------------------------
    def authenticate(self, path: str, value: str, consumer: str, source: str = "10.0.0.1") -> bool:
        """What a consumer does when it uses the secret. Every attempt is access-logged
        with where it came from and whether it was accepted."""
        with self._conn() as c:
            row = c.execute(
                "SELECT version, state FROM secrets WHERE path=? AND value=?", (path, value)
            ).fetchone()
            if not row:
                return False
            version, state = row
            ok = state == "active"
            if ok:
                f = c.execute("SELECT cidrs FROM fences WHERE path=? AND version=?", (path, version)).fetchone()
                if f and not inside(source, json.loads(f[0])):
                    ok = False
            c.execute(
                "INSERT INTO access_log VALUES (?,?,?,?,?,?)",
                (path, version, consumer, self._clock(), int(ok), source),
            )
        return ok

    def attempts(self, path: str, version: int, since: float, exclude: tuple[str, ...] = ()) -> list[dict]:
        """Every attempt on one version since a timestamp: consumer, ts, source, accepted."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT consumer, ts, source, ok FROM access_log WHERE path=? AND version=? AND ts>=? ORDER BY ts",
                (path, version, since),
            ).fetchall()
        return [{"consumer": r[0], "ts": r[1], "source": r[2], "ok": bool(r[3])} for r in rows if r[0] not in exclude]

    def uses(
        self, path: str, version: int, since: float, exclude: tuple[str, ...] = ()
    ) -> list[tuple[str, float]]:
        """Uses of one version since a timestamp. `exclude` drops our own probe traffic."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT consumer, ts FROM access_log WHERE path=? AND version=? AND ts>=? ORDER BY ts",
                (path, version, since),
            ).fetchall()
        return [(r[0], r[1]) for r in rows if r[0] not in exclude]

    def access_since(self, since: float) -> list[tuple[str, int, str, float, str, int]]:
        """(path, version, consumer, ts, source, ok) rows since a timestamp, for the live monitor."""
        with self._conn() as c:
            return c.execute(
                "SELECT path, version, consumer, ts, source, ok FROM access_log WHERE ts>=? ORDER BY ts", (since,)
            ).fetchall()

    def paths(self) -> list[str]:
        with self._conn() as c:
            return [r[0] for r in c.execute("SELECT DISTINCT path FROM secrets ORDER BY path")]

    def last_use(self, path: str, version: int) -> float | None:
        with self._conn() as c:
            row = c.execute(
                "SELECT MAX(ts) FROM access_log WHERE path=? AND version=?", (path, version)
            ).fetchone()
        return row[0]
