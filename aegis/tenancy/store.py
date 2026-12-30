"""SQLite-backed persistent tenancy store.

Uses stdlib only. Transactions with rollback. Parameterized queries.
No raw API keys stored. Organizes by org_id/membership_id; membership keyed by
(identity_fingerprint, org_id). No default org created.
"""
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import settings
from aegis.tenancy.roles import DEFAULT_ROLE, validate_role, validate_status


SCHEMA_VERSION = 2


class TenancyStore:
    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            data_dir = Path(getattr(settings, "DATA_DIR", Path(".") / "data"))
            data_dir.mkdir(parents=True, exist_ok=True)
            db_path = data_dir / "tenancy.db"
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self):
        """Create or idempotently upgrade the tenancy schema.

        Mission 5 adds a first-class tenant entity and an optional tenant scope on
        memberships. Existing v1 stores are upgraded in place by this canonical store
        seam; no caller ever writes SQL directly.
        """
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS organizations (
                    org_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','disabled')),
                    created_at REAL NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','disabled')),
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    FOREIGN KEY(org_id) REFERENCES organizations(org_id) ON DELETE RESTRICT,
                    UNIQUE(org_id, display_name)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS memberships (
                    membership_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    identity_fingerprint TEXT NOT NULL,
                    role TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','disabled')),
                    tenant_id TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    FOREIGN KEY(org_id) REFERENCES organizations(org_id) ON DELETE RESTRICT,
                    UNIQUE(org_id, identity_fingerprint)
                )
                """
            )
            # Upgrade v1 stores without rewriting existing membership rows.
            columns = {row["name"] for row in cur.execute("PRAGMA table_info(memberships)")}
            if "tenant_id" not in columns:
                cur.execute("ALTER TABLE memberships ADD COLUMN tenant_id TEXT")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_memberships_identity ON memberships(identity_fingerprint)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_memberships_org ON memberships(org_id)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_memberships_tenant ON memberships(tenant_id)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_tenants_org ON tenants(org_id)")
            # P0-D: layered preferences and pins are tenant-owned, never process-global.
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS preferences (
                    scope TEXT NOT NULL CHECK(scope IN ('org','user','pin')),
                    org_id TEXT NOT NULL,
                    identity_fingerprint TEXT NOT NULL,
                    data TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY(scope, org_id, identity_fingerprint)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
                """
            )
            cur.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version',?)",
                        (str(SCHEMA_VERSION),))
            cur.execute("UPDATE meta SET value=? WHERE key='schema_version'",
                        (str(SCHEMA_VERSION),))
            conn.commit()
        finally:
            conn.close()

    def create_organization(self, display_name: str, status: str = "active") -> Dict[str, Any]:
        if status not in ("active", "disabled"):
            raise ValueError("invalid status")
        org_id = str(uuid.uuid4())
        now = time.time()
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO organizations(org_id, display_name, status, created_at) VALUES(?,?,?,?)",
                (org_id, display_name, status, now),
            )
            conn.commit()
            return {"org_id": org_id, "display_name": display_name, "status": status, "created_at": now}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get_organization(self, org_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM organizations WHERE org_id = ?", (org_id,))
            row = cur.fetchone()
            if not row:
                return None
            return dict(row)
        finally:
            conn.close()

    def create_tenant(self, org_id: str, display_name: str,
                      status: str = "active") -> Dict[str, Any]:
        """Create one tenant owned by an existing organization."""
        display_name = str(display_name or "").strip()
        if not display_name:
            raise ValueError("display_name must not be empty")
        status = validate_status(status)
        if not org_id:
            raise ValueError("missing org_id")
        tenant_id = str(uuid.uuid4())
        now = time.time()
        conn = self._connect()
        try:
            cur = conn.cursor()
            org = cur.execute("SELECT org_id FROM organizations WHERE org_id=?",
                              (org_id,)).fetchone()
            if org is None:
                raise ValueError("organization not found")
            cur.execute(
                "INSERT INTO tenants(tenant_id, org_id, display_name, status, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?)",
                (tenant_id, org_id, display_name, status, now, now),
            )
            conn.commit()
            return {"tenant_id": tenant_id, "org_id": org_id,
                    "display_name": display_name, "status": status,
                    "created_at": now, "updated_at": now}
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise ValueError("tenant display_name already exists") from exc
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get_tenant(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT t.*, o.status AS org_status FROM tenants t "
                "JOIN organizations o ON o.org_id=t.org_id WHERE t.tenant_id=?",
                (str(tenant_id or "").strip(),)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def list_tenants(self, org_id: Optional[str] = None,
                     status: Optional[str] = None) -> List[Dict[str, Any]]:
        if status is not None:
            status = validate_status(status)
        clauses: List[str] = []
        params: List[Any] = []
        if org_id:
            clauses.append("t.org_id = ?")
            params.append(org_id)
        if status is not None:
            clauses.append("t.status = ?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT t.*, o.display_name AS org_name FROM tenants t "
                "JOIN organizations o ON o.org_id=t.org_id" + where +
                " ORDER BY t.created_at", tuple(params)).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def _set_tenant_status(self, tenant_id: str, status: str) -> Dict[str, Any]:
        status = validate_status(status)
        if not tenant_id:
            raise ValueError("missing tenant_id")
        conn = self._connect()
        try:
            cur = conn.cursor()
            row = cur.execute("SELECT * FROM tenants WHERE tenant_id=?",
                              (tenant_id,)).fetchone()
            if row is None:
                raise ValueError("tenant not found")
            if row["status"] == status:
                return dict(row)
            cur.execute("UPDATE tenants SET status=?, updated_at=? WHERE tenant_id=?",
                        (status, time.time(), tenant_id))
            conn.commit()
            updated = cur.execute("SELECT * FROM tenants WHERE tenant_id=?",
                                  (tenant_id,)).fetchone()
            return dict(updated)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def disable_tenant(self, tenant_id: str) -> Dict[str, Any]:
        return self._set_tenant_status(tenant_id, "disabled")

    def activate_tenant(self, tenant_id: str) -> Dict[str, Any]:
        return self._set_tenant_status(tenant_id, "active")

    def create_membership(self, org_id: str, identity_fingerprint: str,
                          role: str = DEFAULT_ROLE, status: str = "active",
                          tenant_id: Optional[str] = None) -> Dict[str, Any]:
        role = validate_role(role)
        status = validate_status(status)
        if not org_id or not identity_fingerprint:
            raise ValueError("missing org_id or identity_fingerprint")
        membership_id = str(uuid.uuid4())
        now = time.time()
        conn = self._connect()
        try:
            cur = conn.cursor()
            # ensure org exists
            cur.execute("SELECT org_id, status FROM organizations WHERE org_id = ?", (org_id,))
            org = cur.fetchone()
            if not org:
                raise ValueError("organization not found")
            if tenant_id:
                tenant = cur.execute(
                    "SELECT tenant_id, status FROM tenants WHERE tenant_id=? AND org_id=?",
                    (tenant_id, org_id)).fetchone()
                if tenant is None:
                    raise ValueError("tenant not found")
                if tenant["status"] != "active":
                    raise ValueError("tenant is disabled")
            cur.execute(
                "INSERT INTO memberships(membership_id, org_id, identity_fingerprint, role, status, tenant_id, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (membership_id, org_id, identity_fingerprint, role, status, tenant_id or None,
                 now, now),
            )
            conn.commit()
            return {"membership_id": membership_id, "org_id": org_id,
                    "identity_fingerprint": identity_fingerprint, "role": role,
                    "status": status, "tenant_id": tenant_id or None,
                    "created_at": now, "updated_at": now}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get_memberships_for_identity(self, identity_fingerprint: str) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT m.*, o.status as org_status, o.display_name as org_name
                FROM memberships m
                JOIN organizations o ON o.org_id = m.org_id
                WHERE m.identity_fingerprint = ?
                """,
                (identity_fingerprint,),
            )
            rows = cur.fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_membership(self, membership_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT m.*, o.status as org_status, o.display_name as org_name
                FROM memberships m
                JOIN organizations o ON o.org_id = m.org_id
                WHERE m.membership_id = ?
                """,
                (membership_id,),
            )
            row = cur.fetchone()
            if not row:
                return None
            return dict(row)
        finally:
            conn.close()

    # ---- Lifecycle operations (canonical, audited through TenancyLifecycle) ----
    def list_organizations(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        if status is not None:
            status = validate_status(status)
        conn = self._connect()
        try:
            if status is None:
                rows = conn.execute(
                    "SELECT org_id, display_name, status, created_at "
                    "FROM organizations ORDER BY created_at").fetchall()
            else:
                rows = conn.execute(
                    "SELECT org_id, display_name, status, created_at "
                    "FROM organizations WHERE status=? ORDER BY created_at",
                    (status,)).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def list_memberships(self, org_id: Optional[str] = None,
                         status: Optional[str] = None,
                         tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if status is not None:
            status = validate_status(status)
        clauses = []
        params: List[Any] = []
        if org_id:
            clauses.append("m.org_id = ?")
            params.append(org_id)
        if status is not None:
            clauses.append("m.status = ?")
            params.append(status)
        if tenant_id:
            clauses.append("m.tenant_id = ?")
            params.append(tenant_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT m.*, o.status AS org_status, o.display_name AS org_name, "
                "t.display_name AS tenant_name "
                "FROM memberships m "
                "JOIN organizations o ON o.org_id = m.org_id "
                "LEFT JOIN tenants t ON t.tenant_id = m.tenant_id"
                + where + " ORDER BY m.created_at", tuple(params)).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def active_memberships(self) -> List[Dict[str, Any]]:
        """Active memberships in active organizations, used for role checks."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT m.membership_id, m.org_id, m.identity_fingerprint, m.role, "
                "m.status, o.status AS org_status "
                "FROM memberships m JOIN organizations o ON o.org_id = m.org_id "
                "WHERE m.status='active' AND o.status='active' ORDER BY m.created_at").fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def disable_membership(self, membership_id: str) -> Dict[str, Any]:
        """Disable one membership. Idempotent; returns the stored row."""
        if not membership_id:
            raise ValueError("missing membership_id")
        conn = self._connect()
        try:
            cur = conn.cursor()
            row = cur.execute("SELECT * FROM memberships WHERE membership_id=?",
                              (membership_id,)).fetchone()
            if row is None:
                raise ValueError("membership not found")
            if row["status"] == "disabled":
                return dict(row)
            cur.execute(
                "UPDATE memberships SET status='disabled', updated_at=? WHERE membership_id=?",
                (time.time(), membership_id),
            )
            conn.commit()
            updated = cur.execute("SELECT * FROM memberships WHERE membership_id=?",
                                  (membership_id,)).fetchone()
            return dict(updated)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def enable_membership(self, membership_id: str) -> Dict[str, Any]:
        """Reactivate one membership. Requires an active organization."""
        if not membership_id:
            raise ValueError("missing membership_id")
        conn = self._connect()
        try:
            cur = conn.cursor()
            row = cur.execute(
                "SELECT m.*, o.status AS org_status FROM memberships m "
                "JOIN organizations o ON o.org_id=m.org_id WHERE m.membership_id=?",
                (membership_id,)).fetchone()
            if row is None:
                raise ValueError("membership not found")
            if row["org_status"] != "active":
                raise ValueError("organization is disabled")
            if row["status"] == "active":
                return dict(row)
            cur.execute(
                "UPDATE memberships SET status='active', updated_at=? WHERE membership_id=?",
                (time.time(), membership_id),
            )
            conn.commit()
            updated = cur.execute("SELECT * FROM memberships WHERE membership_id=?",
                                  (membership_id,)).fetchone()
            return dict(updated)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def assign_membership_tenant(self, membership_id: str,
                                 tenant_id: Optional[str]) -> Dict[str, Any]:
        """Set or clear a membership's tenant scope inside its own organization."""
        if not membership_id:
            raise ValueError("missing membership_id")
        conn = self._connect()
        try:
            cur = conn.cursor()
            row = cur.execute("SELECT * FROM memberships WHERE membership_id=?",
                              (membership_id,)).fetchone()
            if row is None:
                raise ValueError("membership not found")
            if tenant_id:
                tenant = cur.execute(
                    "SELECT tenant_id, status FROM tenants WHERE tenant_id=? AND org_id=?",
                    (tenant_id, row["org_id"])).fetchone()
                if tenant is None:
                    raise ValueError("tenant not found")
                if tenant["status"] != "active":
                    raise ValueError("tenant is disabled")
            cur.execute(
                "UPDATE memberships SET tenant_id=?, updated_at=? WHERE membership_id=?",
                (tenant_id or None, time.time(), membership_id),
            )
            conn.commit()
            updated = cur.execute("SELECT * FROM memberships WHERE membership_id=?",
                                  (membership_id,)).fetchone()
            return dict(updated)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def disable_organization(self, org_id: str) -> Dict[str, Any]:
        """Disable one organization. Idempotent; returns the stored row."""
        if not org_id:
            raise ValueError("missing org_id")
        conn = self._connect()
        try:
            cur = conn.cursor()
            row = cur.execute("SELECT * FROM organizations WHERE org_id=?", (org_id,)).fetchone()
            if row is None:
                raise ValueError("organization not found")
            if row["status"] == "disabled":
                return dict(row)
            cur.execute(
                "UPDATE organizations SET status='disabled' WHERE org_id=?", (org_id,))
            conn.commit()
            updated = cur.execute("SELECT * FROM organizations WHERE org_id=?",
                                  (org_id,)).fetchone()
            return dict(updated)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def update_membership_role(self, membership_id: str, role: str) -> Dict[str, Any]:
        """Change one membership role using the canonical vocabulary."""
        role = validate_role(role)
        conn = self._connect()
        try:
            cur = conn.cursor()
            row = cur.execute("SELECT * FROM memberships WHERE membership_id=?",
                              (membership_id,)).fetchone()
            if row is None:
                raise ValueError("membership not found")
            cur.execute(
                "UPDATE memberships SET role=?, updated_at=? WHERE membership_id=?",
                (role, time.time(), membership_id),
            )
            conn.commit()
            updated = cur.execute("SELECT * FROM memberships WHERE membership_id=?",
                                  (membership_id,)).fetchone()
            return dict(updated)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ---- P0-D: tenant-owned preferences / pins --------------------------
    @staticmethod
    def _preference_identity(scope: str, identity_fingerprint: Optional[str]) -> str:
        if scope == "org":
            return ""
        if scope in ("user", "pin") and not identity_fingerprint:
            raise ValueError("identity_fingerprint required for user/pin scope")
        return str(identity_fingerprint)

    def get_preferences(self, scope: str, org_id: str,
                        identity_fingerprint: Optional[str] = None) -> Dict[str, Any]:
        """Read one preference layer. Unknown scope/org returns an empty layer."""
        if scope not in ("org", "user", "pin"):
            raise ValueError("invalid preference scope")
        if not org_id:
            return {}
        try:
            identity_key = self._preference_identity(scope, identity_fingerprint)
        except ValueError:
            return {}
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT data FROM preferences WHERE scope=? AND org_id=? AND identity_fingerprint=?",
                (scope, org_id, identity_key),
            )
            row = cur.fetchone()
            if not row:
                return {}
            data = json.loads(row["data"])
            return data if isinstance(data, dict) else {}
        except (OSError, sqlite3.Error, json.JSONDecodeError):
            return {}
        finally:
            conn.close()

    def set_preferences(self, scope: str, org_id: str, updates: Dict[str, Any],
                        identity_fingerprint: Optional[str] = None) -> Dict[str, Any]:
        """Merge and persist one preference layer with transactional rollback."""
        if scope not in ("org", "user", "pin"):
            raise ValueError("invalid preference scope")
        if not org_id:
            raise ValueError("missing org_id")
        if not isinstance(updates, dict) or not updates:
            raise ValueError("updates must be a non-empty dict")
        identity_key = self._preference_identity(scope, identity_fingerprint)
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT org_id FROM organizations WHERE org_id=?", (org_id,))
            if cur.fetchone() is None:
                raise ValueError("organization not found")
            # Every write still requires an active membership; role/admin authority is
            # checked by the caller before org-scope writes reach this store. Org rows
            # use a blank identity key, but membership validation uses the real caller.
            membership_identity = identity_fingerprint if scope == "org" else identity_key
            cur.execute(
                """SELECT m.membership_id FROM memberships m
                   WHERE m.org_id=? AND m.identity_fingerprint=? AND m.status='active'""",
                (org_id, membership_identity),
            )
            if cur.fetchone() is None:
                raise ValueError("active membership not found")
            cur.execute(
                "SELECT data FROM preferences WHERE scope=? AND org_id=? AND identity_fingerprint=?",
                (scope, org_id, identity_key),
            )
            row = cur.fetchone()
            current = {}
            if row:
                loaded = json.loads(row["data"])
                if isinstance(loaded, dict):
                    current = loaded
            current.update(updates)
            cur.execute(
                """INSERT INTO preferences(scope, org_id, identity_fingerprint, data, updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(scope, org_id, identity_fingerprint)
                   DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at""",
                (scope, org_id, identity_key,
                 json.dumps(current, ensure_ascii=False, separators=(",", ":")), time.time()),
            )
            conn.commit()
            return current
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def effective_preferences(self, org_id: str,
                              identity_fingerprint: Optional[str]) -> Dict[str, Any]:
        """Org defaults plus the identity's user overrides."""
        merged = self.get_preferences("org", org_id)
        merged.update(self.get_preferences("user", org_id, identity_fingerprint))
        return merged

    def get_pins(self, org_id: str, identity_fingerprint: Optional[str]) -> Dict[str, Any]:
        return self.get_preferences("pin", org_id, identity_fingerprint)

    def set_pins(self, org_id: str, identity_fingerprint: Optional[str],
                 updates: Dict[str, Any]) -> Dict[str, Any]:
        return self.set_preferences("pin", org_id, updates, identity_fingerprint)


_STORE = None


def get_store(db_path: Optional[Path] = None) -> TenancyStore:
    global _STORE
    if _STORE is None or db_path is not None:
        _STORE = TenancyStore(db_path=db_path)
    return _STORE
