"""SQLite database access layer for the File Integrity Monitor."""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Iterator

# Resolve schema.sql relative to this module so it works regardless of current working directory
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema.sql"


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    # SOC and DFIR logs standardize on UTC so timestamps sort cleanly and correlate across hosts
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DatabaseManager:
    """Manages SQLite connections, schema setup, and parameterized queries."""

    def __init__(
        self,
        db_path: str | Path,
        schema_path: str | Path = DEFAULT_SCHEMA_PATH,
    ) -> None:
        self.db_path = Path(db_path)
        self.schema_path = Path(schema_path)
        # Ensure parent directory (e.g., data/) exists before SQLite attempts to create the file
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def get_connection(self) -> Iterator[sqlite3.Connection]:
        """Open a configured SQLite connection with automatic commit/rollback."""
        # timeout=10.0 waits briefly instead of failing immediately if another thread is writing
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        # Return rows as dictionary-like objects (row["file_hash"]) instead of raw positional tuples
        conn.row_factory = sqlite3.Row
        try:
            # Must be enabled on EVERY new SQLite connection to enforce foreign keys
            conn.execute("PRAGMA foreign_keys = ON;")
            # Write-Ahead Logging lets Watchdog write events while CLI queries read concurrently
            conn.execute("PRAGMA journal_mode = WAL;")
            yield conn
            # Commit only if the entire `with` block completes without raising an exception
            conn.commit()
        except Exception:
            # Undo partial writes on error to keep database state consistent (ACID atomicity)
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize_database(self) -> None:
        """Create all tables and indexes defined in schema.sql."""
        if not self.schema_path.exists():
            raise FileNotFoundError(f"Schema file not found: {self.schema_path}")

        schema_sql = self.schema_path.read_text(encoding="utf-8")
        with self.get_connection() as conn:
            # executescript runs multi-statement SQL files (tables + indexes)
            conn.executescript(schema_sql)
            # Re-enable foreign_keys because executescript resets certain connection settings
            conn.execute("PRAGMA foreign_keys = ON;")

    # --- monitored_files operations ---

    def upsert_monitored_file(
        self,
        file_path: str,
        file_hash: str,
        file_size: int,
        last_modified: str,
        permissions: str,
        hash_algorithm: str = "sha256",
    ) -> int:
        """Insert a new baseline file or update an existing record."""
        now = utc_now_iso()
        # Parameterized (?) query prevents SQL injection from maliciously crafted filenames.
        # ON CONFLICT updates the existing row in place while preserving original baseline_created_at.
        sql = """
            INSERT INTO monitored_files (
                file_path, file_hash, hash_algorithm, file_size,
                last_modified, permissions, baseline_created_at, baseline_updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_path) DO UPDATE SET
                file_hash = excluded.file_hash,
                hash_algorithm = excluded.hash_algorithm,
                file_size = excluded.file_size,
                last_modified = excluded.last_modified,
                permissions = excluded.permissions,
                baseline_updated_at = excluded.baseline_updated_at
            RETURNING file_id;
        """
        with self.get_connection() as conn:
            row = conn.execute(
                sql,
                (
                    file_path,
                    file_hash,
                    hash_algorithm,
                    file_size,
                    last_modified,
                    permissions,
                    now,
                    now,
                ),
            ).fetchone()
            return int(row["file_id"])

    def get_monitored_file(self, file_path: str) -> dict[str, Any] | None:
        """Fetch a single baseline record by canonical file path."""
        sql = "SELECT * FROM monitored_files WHERE file_path = ?;"
        with self.get_connection() as conn:
            # Single-element tuple requires trailing comma: (file_path,)
            row = conn.execute(sql, (file_path,)).fetchone()
            return dict(row) if row else None

    def get_all_monitored_files(self) -> list[dict[str, Any]]:
        """Return all baseline records ordered deterministically by file_path."""
        # ORDER BY file_path ASC guarantees deterministic serialization for Phase 8 HMAC signing
        sql = "SELECT * FROM monitored_files ORDER BY file_path ASC;"
        with self.get_connection() as conn:
            rows = conn.execute(sql).fetchall()
            return [dict(row) for row in rows]

    def delete_monitored_file(self, file_path: str) -> bool:
        """Remove a file from the trusted baseline. Returns True if deleted."""
        sql = "DELETE FROM monitored_files WHERE file_path = ?;"
        with self.get_connection() as conn:
            cursor = conn.execute(sql, (file_path,))
            # rowcount tells us whether a matching baseline row was actually deleted
            return cursor.rowcount > 0

    def clear_monitored_files(self) -> int:
        """Delete all rows from monitored_files. Returns count removed."""
        with self.get_connection() as conn:
            cursor = conn.execute("DELETE FROM monitored_files;")
            return cursor.rowcount

    # --- scan_history operations ---

    def start_scan(
        self,
        scan_type: str,
        target_directory: str,
        notes: str | None = None,
    ) -> int:
        """Record the start of a scan or monitoring session and return scan_id."""
        sql = """
            INSERT INTO scan_history (
                scan_type, target_directory, started_at, status, notes
            )
            VALUES (?, ?, ?, 'RUNNING', ?);
        """
        with self.get_connection() as conn:
            cursor = conn.execute(
                sql,
                (scan_type, target_directory, utc_now_iso(), notes),
            )
            # lastrowid returns the AUTOINCREMENT primary key just inserted
            return int(cursor.lastrowid)

    def complete_scan(
        self,
        scan_id: int,
        files_scanned: int,
        changes_detected: int,
        status: str = "COMPLETED",
        notes: str | None = None,
    ) -> None:
        """Finalize a scan record with completion time, counts, and status."""
        # COALESCE(?, notes) keeps the original notes if no new notes were provided
        sql = """
            UPDATE scan_history
            SET completed_at = ?,
                files_scanned = ?,
                changes_detected = ?,
                status = ?,
                notes = COALESCE(?, notes)
            WHERE scan_id = ?;
        """
        with self.get_connection() as conn:
            conn.execute(
                sql,
                (
                    utc_now_iso(),
                    files_scanned,
                    changes_detected,
                    status,
                    notes,
                    scan_id,
                ),
            )

    def get_scan_history(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return the most recent scan sessions."""
        sql = "SELECT * FROM scan_history ORDER BY scan_id DESC LIMIT ?;"
        with self.get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(row) for row in rows]

    # --- security_events operations ---

    def log_security_event(
        self,
        file_path: str,
        event_type: str,
        severity: str,
        description: str,
        scan_id: int | None = None,
        file_id: int | None = None,
        original_hash: str | None = None,
        current_hash: str | None = None,
        resolved: int = 0,
    ) -> int:
        """Insert a timestamped security event and return its event_id."""
        sql = """
            INSERT INTO security_events (
                scan_id, file_id, timestamp, file_path, event_type,
                severity, original_hash, current_hash, description, resolved
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        with self.get_connection() as conn:
            cursor = conn.execute(
                sql,
                (
                    scan_id,
                    file_id,
                    utc_now_iso(),
                    file_path,
                    event_type,
                    severity,
                    original_hash,
                    current_hash,
                    description,
                    resolved,
                ),
            )
            return int(cursor.lastrowid)

    def has_unresolved_event(
        self,
        file_path: str,
        event_type: str,
        current_hash: str | None = None,
    ) -> bool:
        """Check whether an identical unresolved alert already exists."""
        # In SQL, `NULL = NULL` evaluates to UNKNOWN (false), so we must use `IS NULL`
        # when checking deleted-file alerts that have no current hash
        if current_hash is None:
            sql = """
                SELECT 1 FROM security_events
                WHERE file_path = ?
                  AND event_type = ?
                  AND current_hash IS NULL
                  AND resolved = 0
                LIMIT 1;
            """
            params: tuple[Any, ...] = (file_path, event_type)
        else:
            sql = """
                SELECT 1 FROM security_events
                WHERE file_path = ?
                  AND event_type = ?
                  AND current_hash = ?
                  AND resolved = 0
                LIMIT 1;
            """
            params = (file_path, event_type, current_hash)

        with self.get_connection() as conn:
            return conn.execute(sql, params).fetchone() is not None

    def resolve_events_for_path(self, file_path: str) -> int:
        """Mark all unresolved alerts for a file path as resolved."""
        sql = """
            UPDATE security_events
            SET resolved = 1
            WHERE file_path = ? AND resolved = 0;
        """
        with self.get_connection() as conn:
            cursor = conn.execute(sql, (file_path,))
            return cursor.rowcount

    def get_security_events(
        self,
        severity: str | None = None,
        event_type: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Fetch recent security events with optional severity/type filters."""
        # Build WHERE clauses from fixed literal templates while binding all user values via `?`
        clauses: list[str] = []
        params: list[Any] = []

        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT * FROM security_events
            {where_sql}
            ORDER BY event_id DESC
            LIMIT ?;
        """
        params.append(limit)

        with self.get_connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [dict(row) for row in rows]

    # --- baseline_integrity operations ---

    def save_baseline_signature(
        self,
        target_directory: str,
        hmac_signature: str,
        record_count: int,
        key_hint: str | None = None,
        hash_algorithm: str = "hmac-sha256",
    ) -> int:
        """Store a new active HMAC signature and retire previous ones atomically."""
        # Both UPDATE and INSERT run in one transaction so there is always exactly one active signature
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE baseline_integrity SET is_active = 0 WHERE is_active = 1;"
            )
            cursor = conn.execute(
                """
                INSERT INTO baseline_integrity (
                    target_directory, hmac_signature, hash_algorithm,
                    record_count, signed_at, key_hint, is_active
                )
                VALUES (?, ?, ?, ?, ?, ?, 1);
                """,
                (
                    target_directory,
                    hmac_signature,
                    hash_algorithm,
                    record_count,
                    utc_now_iso(),
                    key_hint,
                ),
            )
            return int(cursor.lastrowid)

    def get_active_baseline_signature(self) -> dict[str, Any] | None:
        """Return the currently active HMAC signature record, if any."""
        sql = """
            SELECT * FROM baseline_integrity
            WHERE is_active = 1
            ORDER BY integrity_id DESC
            LIMIT 1;
        """
        with self.get_connection() as conn:
            row = conn.execute(sql).fetchone()
            return dict(row) if row else None