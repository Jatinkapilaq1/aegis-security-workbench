"""Backend-owned Local Agent registry and job ledger.

Stores agent binding metadata and immutable job envelopes. The enrollment secret is
per-agent and random; it is never a hardcoded installation-wide value. The secret must
remain recoverable so the server can sign jobs and verify results across restarts, so it
is wrapped by :mod:`aegis.local_agent.secretstore` before it reaches SQLite. On Windows
the default backend is per-user DPAPI; the honest backend status (including the explicit
development-only plaintext fallback) is exposed through :meth:`AgentStore.secret_status`
and the ``/api/agents`` response. Nothing here claims hardware-backed protection.

No tenancy database is opened here. Organization ids are supplied only by server-side
authorization and are stored as opaque normalized strings.
"""
import hmac
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import settings
from aegis.local_agent import secretstore
from aegis.observability.log import get_logger

_log = get_logger(__name__)


class AgentStore:
    def __init__(self, db_path: Optional[Path] = None,
                 protector: Optional[secretstore.SecretProtector] = None):
        if db_path is None:
            db_path = Path(settings.DATA_DIR) / "local_agents.db"
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.protector = protector or secretstore.default_protector()
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30.0,
                               check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_db(self):
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    secret TEXT NOT NULL,
                    allowed_capabilities TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    revoked_at REAL
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    org_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    capability TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    envelope TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    result TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    UNIQUE(org_id, nonce)
                );
                CREATE TABLE IF NOT EXISTS result_nonces (
                    nonce TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    seen_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    event TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_session
                    ON jobs(org_id, session_id, owner);
                """
            )

    def _audit(self, conn, event, detail):
        conn.execute("INSERT INTO audit(ts, event, detail) VALUES(?,?,?)",
                     (time.time(), event, json.dumps(detail, sort_keys=True)))

    def register(self, org_id: str, label: str, allowed_capabilities: List[str],
                 secret: str) -> Dict[str, Any]:
        if not org_id or not secret:
            raise ValueError("org_id and secret are required")
        agent_id = f"agt_{uuid.uuid4().hex}"
        now = time.time()
        caps = sorted({str(c) for c in (allowed_capabilities or []) if str(c)})
        stored = self.protector.wrap(str(secret))
        with self._lock, self._connect() as conn:
            conn.execute(
                """INSERT INTO agents(agent_id, org_id, label, secret,
                                      allowed_capabilities, status, created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (agent_id, org_id, str(label or "Local Agent")[:120], stored,
                 json.dumps(caps), "active", now))
            self._audit(conn, "agent.registered",
                        {"agent_id": agent_id, "org_id": org_id,
                         "capabilities": caps,
                         "secret_backend": self.protector.status()["backend"]})
        return {"agent_id": agent_id, "org_id": org_id, "secret": secret,
                "label": str(label or "Local Agent")[:120],
                "allowed_capabilities": caps, "status": "active"}

    @staticmethod
    def _public_agent(row) -> Dict[str, Any]:
        return {
            "agent_id": row["agent_id"],
            "org_id": row["org_id"],
            "label": row["label"],
            "allowed_capabilities": json.loads(row["allowed_capabilities"] or "[]"),
            "status": row["status"],
            "created_at": row["created_at"],
            "revoked_at": row["revoked_at"],
        }

    def get(self, agent_id: str, org_id: Optional[str] = None,
            include_secret: bool = False) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM agents WHERE agent_id=?",
                               (agent_id,)).fetchone()
        if row is None or (org_id and row["org_id"] != org_id):
            return None
        result = self._public_agent(row)
        if include_secret:
            result["secret"] = self.protector.unwrap(row["secret"])
        return result

    def verify_credential(self, agent_id: str, secret: str,
                          org_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM agents WHERE agent_id=?",
                               (agent_id,)).fetchone()
            if row is None or (org_id and row["org_id"] != org_id):
                return None
            if row["status"] != "active":
                return None
            stored = row["secret"]
            try:
                plain = self.protector.unwrap(stored)
            except secretstore.SecretProtectionError as exc:
                _log.warning("local_agent.secret_unwrap_failed",
                             "stored agent secret could not be recovered",
                             {"agent_id": agent_id, "error": type(exc).__name__})
                return None
            if not hmac.compare_digest(str(plain), str(secret or "")):
                return None
            # Lazy, non-destructive re-wrap of legacy plaintext rows: the credential
            # value is unchanged, only its at-rest representation is upgraded.
            if self.protector.protected and not self.protector.is_wrapped(stored):
                try:
                    conn.execute("UPDATE agents SET secret=? WHERE agent_id=?",
                                 (self.protector.wrap(plain), agent_id))
                    self._audit(conn, "agent.secret.rewrapped",
                                {"agent_id": agent_id, "org_id": row["org_id"],
                                 "backend": self.protector.status()["backend"]})
                except (secretstore.SecretProtectionError, sqlite3.Error):
                    _log.warning("local_agent.secret_rewrap_failed",
                                 "legacy agent secret remains unwrapped",
                                 {"agent_id": agent_id})
        record = self._public_agent(row)
        record["secret"] = plain
        return record

    def secret_status(self, org_id: Optional[str] = None) -> Dict[str, Any]:
        """Honest at-rest backend status plus legacy-row counts (no secret material)."""
        status = dict(self.protector.status())
        sql = "SELECT secret FROM agents"
        params: tuple = ()
        if org_id:
            sql += " WHERE org_id=?"
            params = (org_id,)
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        wrapped = sum(1 for r in rows if self.protector.is_wrapped(r["secret"]))
        status.update({
            "agents_total": len(rows),
            "agents_wrapped": wrapped,
            "agents_legacy_plaintext": len(rows) - wrapped,
        })
        return status

    def list(self, org_id: str) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agents WHERE org_id=? ORDER BY created_at",
                (org_id,)).fetchall()
        return [self._public_agent(r) for r in rows]

    def revoke(self, agent_id: str, org_id: str, reason: str = "") -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT org_id, status FROM agents WHERE agent_id=?",
                (agent_id,)).fetchone()
            if row is None or row["org_id"] != org_id or row["status"] != "active":
                return False
            conn.execute(
                "UPDATE agents SET status='revoked', revoked_at=? WHERE agent_id=?",
                (time.time(), agent_id))
            self._audit(conn, "agent.revoked",
                        {"agent_id": agent_id, "org_id": org_id,
                         "reason": str(reason or "")[:200]})
            return True

    def save_job(self, job_dict: Dict[str, Any]) -> None:
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """INSERT INTO jobs(job_id, agent_id, org_id, session_id, owner,
                                    capability, target, status, envelope, nonce,
                                    created_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (job_dict["job_id"], job_dict["agent_id"], job_dict["org_id"],
                 job_dict["session_id"], job_dict["owner"], job_dict["capability"],
                 job_dict["target"], "dispatched",
                 json.dumps(job_dict, sort_keys=True), job_dict["nonce"], now, now))
            self._audit(conn, "agent.job.dispatched",
                        {"job_id": job_dict["job_id"], "agent_id": job_dict["agent_id"],
                         "org_id": job_dict["org_id"],
                         "session_id": job_dict["session_id"],
                         "capability": job_dict["capability"]})

    def get_job(self, job_id: str, org_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        if row is None or (org_id and row["org_id"] != org_id):
            return None
        return {
            "job_id": row["job_id"], "agent_id": row["agent_id"],
            "org_id": row["org_id"], "session_id": row["session_id"],
            "owner": row["owner"], "capability": row["capability"],
            "target": row["target"], "status": row["status"],
            "envelope": json.loads(row["envelope"]),
            "result": json.loads(row["result"]) if row["result"] else None,
            "created_at": row["created_at"], "updated_at": row["updated_at"],
        }

    def bind_result(self, job_id: str, org_id: str, result_dict: Dict[str, Any],
                    status: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT org_id, status FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if row is None or row["org_id"] != org_id:
                return False
            if row["status"] in ("completed", "failed", "canceled"):
                return False
            conn.execute(
                "UPDATE jobs SET status=?, result=?, updated_at=? WHERE job_id=?",
                (status, json.dumps(result_dict, sort_keys=True), time.time(), job_id))
            self._audit(conn, "agent.job.result",
                        {"job_id": job_id, "org_id": org_id, "status": status})
            return True

    def consume_result_nonce(self, nonce: str, org_id: str, agent_id: str,
                             job_id: str) -> bool:
        """Atomically reject replayed result nonces. Returns False on first use."""
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    """INSERT INTO result_nonces(nonce, org_id, agent_id, job_id, seen_at)
                       VALUES(?,?,?,?,?)""",
                    (nonce, org_id, agent_id, job_id, time.time()))
                self._audit(conn, "agent.result.nonce_accepted",
                            {"job_id": job_id, "org_id": org_id,
                             "agent_id": agent_id})
                return True
            except sqlite3.IntegrityError:
                self._audit(conn, "agent.result.replay_denied",
                            {"job_id": job_id, "org_id": org_id,
                             "agent_id": agent_id})
                return False

    def list_for_session(self, session_id: str, org_id: str,
                         owner: str) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """SELECT job_id, agent_id, capability, target, status,
                          created_at, updated_at, result
                   FROM jobs WHERE session_id=? AND org_id=? AND owner=?
                   ORDER BY created_at""",
                (session_id, org_id, owner)).fetchall()
        out = []
        for row in rows:
            result = json.loads(row["result"]) if row["result"] else None
            out.append({
                "job_id": row["job_id"], "agent_id": row["agent_id"],
                "capability": row["capability"], "target": row["target"],
                "status": row["status"], "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "observations": (result or {}).get("observations", []),
            })
        return out

    def list_for_agent(self, agent_id: str, org_id: str, *,
                       owner: Optional[str] = None, limit: int = 100
                       ) -> List[Dict[str, Any]]:
        """Client-safe job history for one enrolled agent in the caller's org.

        ``owner`` restricts the result to one operator's jobs (non-admin callers);
        an admin may pass ``None`` to see the organization's history for this agent.
        """
        capped = max(1, min(int(limit or 100), 500))
        sql = ("SELECT job_id, agent_id, session_id, owner, capability, target, "
               "status, created_at, updated_at, result FROM jobs "
               "WHERE agent_id=? AND org_id=?")
        params: List[Any] = [agent_id, org_id]
        if owner is not None:
            sql += " AND owner=?"
            params.append(owner)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(capped)
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        out = []
        for row in rows:
            result = json.loads(row["result"]) if row["result"] else None
            out.append({
                "job_id": row["job_id"], "agent_id": row["agent_id"],
                "session_id": row["session_id"], "owner": row["owner"],
                "capability": row["capability"], "target": row["target"],
                "status": row["status"], "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "observations": (result or {}).get("observations", []),
            })
        return out

    def pending_for_agent(self, agent_id: str, org_id: str, *,
                          now: Optional[float] = None, limit: int = 20
                          ) -> List[Dict[str, Any]]:
        """Signed, unexpired ``dispatched`` jobs the enrolled agent may execute.

        Read-only: retrieval does not change job state. A job stays visible until a
        result is accepted or it expires; the result nonce and terminal-state checks
        make duplicate submissions harmless.
        """
        now = time.time() if now is None else now
        capped = max(1, min(int(limit or 20), 100))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """SELECT envelope FROM jobs
                   WHERE agent_id=? AND org_id=? AND status='dispatched'
                   ORDER BY created_at LIMIT ?""",
                (agent_id, org_id, capped)).fetchall()
        out = []
        for row in rows:
            try:
                envelope = json.loads(row["envelope"])
            except (TypeError, json.JSONDecodeError):
                continue
            try:
                if float(envelope.get("expires_at") or 0) <= now:
                    continue
            except (TypeError, ValueError):
                continue
            out.append(envelope)
        return out
