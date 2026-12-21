"""Real-time filesystem monitoring using Watchdog for the File Integrity Monitor."""

from collections.abc import Callable, Sequence
from datetime import datetime, timezone
import hmac
from pathlib import Path
import threading
import time
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from fim.baseline import (
    DEFAULT_EXCLUDE_PATTERNS,
    collect_file_metadata,
    is_excluded,
    load_baseline,
    normalize_path,
)
from fim.database import DatabaseManager
from fim.hashing import DEFAULT_CHUNK_SIZE, calculate_file_hash

# Type alias for callbacks that consume real-time integrity event dictionaries
EventCallback = Callable[[dict[str, Any]], None]


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in standardized ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_event_printer(event: dict[str, Any]) -> None:
    """Fallback handler that prints real-time events cleanly to stdout."""
    event_type = event["event_type"]
    path_display = (
        f"{event['old_path']} -> {event['new_path']}"
        if event_type == "RENAMED"
        else event["file_path"]
    )
    print(f"[{event['detected_at']}] [{event_type}] {path_display}")


class FIMEventHandler(FileSystemEventHandler):
    """Watchdog event handler that verifies live file changes against the baseline."""

    def __init__(
        self,
        baseline: dict[str, dict[str, Any]],
        on_event: EventCallback | None = None,
        hash_algorithm: str = "sha256",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        exclude_patterns: Sequence[str] = DEFAULT_EXCLUDE_PATTERNS,
        debounce_seconds: float = 0.5,
        hash_retries: int = 3,
        retry_delay: float = 0.05,
    ) -> None:
        super().__init__()
        self._baseline = baseline
        self._on_event: EventCallback = on_event or _default_event_printer
        self._hash_algorithm = hash_algorithm
        self._chunk_size = chunk_size
        self._exclude_patterns = tuple(exclude_patterns)
        self._debounce_seconds = debounce_seconds
        self._hash_retries = hash_retries
        self._retry_delay = retry_delay

        # Thread-safe tracking of recent event timestamps to collapse OS burst noise
        self._lock = threading.Lock()
        self._recent_events: dict[tuple[str, str], float] = {}

    def _is_debounced(
        self,
        canonical_path: str,
        event_kind: str,
        suppress_if_recent: Sequence[str] = (),
    ) -> bool:
        """Return True if an equivalent or superseding event fired within the debounce window."""
        now = time.monotonic()
        with self._lock:
            # Prune expired entries so the cache stays bounded during long-running sessions
            expired = [
                key
                for key, timestamp in self._recent_events.items()
                if (now - timestamp) > self._debounce_seconds
            ]
            for key in expired:
                del self._recent_events[key]

            # Check whether this event kind (or a related event like CREATED before MODIFIED) just fired
            for kind in (event_kind, *suppress_if_recent):
                last_seen = self._recent_events.get((canonical_path, kind))
                if last_seen is not None and (now - last_seen) <= self._debounce_seconds:
                    return True

            self._recent_events[(canonical_path, event_kind)] = now
            return False

    def _read_file_state(
        self,
        file_path: Path,
        algorithm: str,
    ) -> tuple[str | None, dict[str, Any] | None, str | None]:
        """Compute hash and metadata with short retries for transient Windows file locks."""
        last_error: str | None = None

        for attempt in range(1, self._hash_retries + 1):
            try:
                metadata = collect_file_metadata(file_path)                         # <-- MOVE UP
                # Windows fires create/truncate events at 0 bytes before writers    # <-- ADD
                # flush content; pause briefly once to capture the real payload     # <-- ADD
                if metadata["file_size"] == 0 and attempt == 1:                     # <-- ADD
                    time.sleep(self._retry_delay)                                   # <-- ADD
                    metadata = collect_file_metadata(file_path)

                file_hash = calculate_file_hash(
                    file_path=file_path,
                    algorithm=algorithm,
                    chunk_size=self._chunk_size,
                )
                return file_hash, metadata, None
            except FileNotFoundError:
                # File vanished (e.g., short-lived temp file) before hashing could finish
                return None, None, "File vanished before verification"
            except (PermissionError, OSError) as exc:
                last_error = str(exc)
                if attempt < self._hash_retries:
                    time.sleep(self._retry_delay * attempt)

        return None, None, last_error

    def _emit(self, payload: dict[str, Any]) -> None:
        """Dispatch a verified event payload to the configured callback."""
        self._on_event(payload)

    def _should_ignore_path(self, raw_path: str | bytes) -> tuple[bool, str]:
        """Normalize a path and check exclusion rules and symlinks."""
        path_str = os_fsdecode(raw_path)
        canonical = normalize_path(path_str)
        target = Path(canonical)

        if is_excluded(target, self._exclude_patterns):
            return True, canonical

        # Ignore symlinks to keep real-time monitoring consistent with baseline scope
        if target.exists() and target.is_symlink():
            return True, canonical

        return False, canonical

    def _handle_file_write(self, canonical_path: str, trigger: str) -> None:
        """Evaluate a created or modified file against the trusted baseline."""
        baseline_record = self._baseline.get(canonical_path)
        algorithm = (
            baseline_record["hash_algorithm"]
            if baseline_record
            else self._hash_algorithm
        )

        current_hash, metadata, error = self._read_file_state(
            Path(canonical_path),
            algorithm=algorithm,
        )

        if error is not None or current_hash is None or metadata is None:
            # Skip silently if a transient file disappeared before we could inspect it
            if error == "File vanished before verification":
                return
            self._emit(
                {
                    "event_type": "READ_ERROR",
                    "detected_at": _utc_now_iso(),
                    "file_path": canonical_path,
                    "in_baseline": baseline_record is not None,
                    "error": error,
                }
            )
            return

        if baseline_record is not None:
            hash_matches = hmac.compare_digest(
                current_hash, baseline_record["file_hash"]
            )
            perms_changed = (
                metadata["permissions"] != baseline_record["permissions"]
            )

            # Suppress benign OS touches where neither content nor permissions changed
            if hash_matches and not perms_changed:
                return

            self._emit(
                {
                    "event_type": "MODIFIED",
                    "detected_at": _utc_now_iso(),
                    "file_id": baseline_record["file_id"],
                    "file_path": canonical_path,
                    "in_baseline": True,
                    "original_hash": baseline_record["file_hash"],
                    "current_hash": current_hash,
                    "original_size": baseline_record["file_size"],
                    "current_size": metadata["file_size"],
                    "original_modified": baseline_record["last_modified"],
                    "current_modified": metadata["last_modified"],
                    "original_permissions": baseline_record["permissions"],
                    "current_permissions": metadata["permissions"],
                    "permissions_changed": perms_changed,
                    "content_changed": not hash_matches,
                }
            )
        else:
            # File is not in the trusted baseline: distinguish new drop vs. repeat edit
            event_type = "ADDED" if trigger == "CREATED" else "MODIFIED"
            self._emit(
                {
                    "event_type": event_type,
                    "detected_at": _utc_now_iso(),
                    "file_id": None,
                    "file_path": canonical_path,
                    "in_baseline": False,
                    "original_hash": None,
                    "current_hash": current_hash,
                    "current_size": metadata["file_size"],
                    "current_modified": metadata["last_modified"],
                    "current_permissions": metadata["permissions"],
                }
            )

    def _handle_file_delete(self, canonical_path: str) -> None:
        """Emit a DELETED event with baseline forensic details if the file was tracked."""
        baseline_record = self._baseline.get(canonical_path)
        self._emit(
            {
                "event_type": "DELETED",
                "detected_at": _utc_now_iso(),
                "file_id": baseline_record["file_id"] if baseline_record else None,
                "file_path": canonical_path,
                "in_baseline": baseline_record is not None,
                "original_hash": (
                    baseline_record["file_hash"] if baseline_record else None
                ),
                "original_size": (
                    baseline_record["file_size"] if baseline_record else None
                ),
                "original_modified": (
                    baseline_record["last_modified"] if baseline_record else None
                ),
                "original_permissions": (
                    baseline_record["permissions"] if baseline_record else None
                ),
            }
        )

    def on_created(self, event: FileSystemEvent) -> None:
        """Handle real-time file creation events."""
        if event.is_directory:
            return

        ignored, canonical_path = self._should_ignore_path(event.src_path)
        if ignored or self._is_debounced(canonical_path, "CREATED"):
            return

        self._handle_file_write(canonical_path, trigger="CREATED")

    def on_modified(self, event: FileSystemEvent) -> None:
        """Handle real-time file modification events."""
        if event.is_directory:
            return

        ignored, canonical_path = self._should_ignore_path(event.src_path)
        # Suppress duplicate OS modified notifications right after a create or move
        if ignored or self._is_debounced(
            canonical_path,
            "MODIFIED",
            suppress_if_recent=("CREATED", "MOVED"),
        ):
            return

        self._handle_file_write(canonical_path, trigger="MODIFIED")

    def on_deleted(self, event: FileSystemEvent) -> None:
        """Handle real-time file deletion events."""
        if event.is_directory:
            return

        ignored, canonical_path = self._should_ignore_path(event.src_path)
        if ignored or self._is_debounced(canonical_path, "DELETED"):
            return

        # Windows atomic replaces (os.replace / MoveFileExW) emit a ghost DELETED
        # notification right before MOVED; skip if the target still exists on disk
        if Path(canonical_path).exists():
            return

        self._handle_file_delete(canonical_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        """Handle real-time file rename/move events, including atomic temp-file saves."""
        if event.is_directory:
            return

        src_ignored, src_canonical = self._should_ignore_path(event.src_path)
        dest_ignored, dest_canonical = self._should_ignore_path(event.dest_path)

        # Case 1: Both sides are excluded noise (e.g., temp file renamed to temp file)
        if src_ignored and dest_ignored:
            return

        # Case 2: Atomic save (excluded .tmp renamed over a monitored file)
        if src_ignored and not dest_ignored:
            if not self._is_debounced(dest_canonical, "MODIFIED"):
                self._handle_file_write(dest_canonical, trigger="CREATED")
            return

        # Case 3: Monitored file moved to an excluded location/name -> treat as deletion
        if not src_ignored and dest_ignored:
            if not self._is_debounced(src_canonical, "DELETED"):
                self._handle_file_delete(src_canonical)
            return

        # Case 4: Standard rename/move between two monitored paths
        if self._is_debounced(dest_canonical, "MOVED"):
            return

        src_record = self._baseline.get(src_canonical)
        algorithm = (
            src_record["hash_algorithm"] if src_record else self._hash_algorithm
        )
        current_hash, metadata, error = self._read_file_state(
            Path(dest_canonical),
            algorithm=algorithm,
        )

        if error is not None or current_hash is None or metadata is None:
            if error == "File vanished before verification":
                return
            self._emit(
                {
                    "event_type": "READ_ERROR",
                    "detected_at": _utc_now_iso(),
                    "file_path": dest_canonical,
                    "in_baseline": src_record is not None,
                    "error": error,
                }
            )
            return

        content_changed = (
            not hmac.compare_digest(current_hash, src_record["file_hash"])
            if src_record
            else False
        )

        self._emit(
            {
                "event_type": "RENAMED",
                "detected_at": _utc_now_iso(),
                "file_id": src_record["file_id"] if src_record else None,
                "old_path": src_canonical,
                "new_path": dest_canonical,
                "in_baseline": src_record is not None,
                "original_hash": src_record["file_hash"] if src_record else None,
                "current_hash": current_hash,
                "content_changed": content_changed,
                "current_size": metadata["file_size"],
                "current_modified": metadata["last_modified"],
                "current_permissions": metadata["permissions"],
            }
        )


def os_fsdecode(raw_path: str | bytes) -> str:
    """Safely convert Watchdog path values (str or bytes) to a standard str."""
    if isinstance(raw_path, bytes):
        return raw_path.decode("utf-8", errors="replace")
    return raw_path


class RealtimeMonitor:
    """High-level controller that watches a directory recursively in real time."""

    def __init__(
        self,
        db: DatabaseManager,
        target_directory: str | Path,
        on_event: EventCallback | None = None,
        hash_algorithm: str = "sha256",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        exclude_patterns: Sequence[str] = DEFAULT_EXCLUDE_PATTERNS,
        debounce_seconds: float = 0.5,
        recursive: bool = True,
    ) -> None:
        self.db = db
        self.target_directory = Path(normalize_path(target_directory))
        self.on_event = on_event
        self.hash_algorithm = hash_algorithm
        self.chunk_size = chunk_size
        self.exclude_patterns = tuple(exclude_patterns)
        self.debounce_seconds = debounce_seconds
        self.recursive = recursive

        self._observer: BaseObserver | None = None
        self._handler: FIMEventHandler | None = None

    @property
    def is_running(self) -> bool:
        """Return True while the background Watchdog observer thread is active."""
        return self._observer is not None and self._observer.is_alive()

    def start(self) -> None:
        """Load the trusted baseline and start the background Watchdog observer."""
        if self.is_running:
            return

        if not self.target_directory.exists():
            raise FileNotFoundError(
                f"Target directory not found: {self.target_directory}"
            )
        if not self.target_directory.is_dir():
            raise NotADirectoryError(
                f"Expected a directory, got a file: {self.target_directory}"
            )

        # Require a populated baseline before watching so every event has trusted context
        baseline = load_baseline(self.db)
        if not baseline:
            raise RuntimeError(
                "No trusted baseline found in database. "
                "Initialize a baseline before starting real-time monitoring."
            )

        self._handler = FIMEventHandler(
            baseline=baseline,
            on_event=self.on_event,
            hash_algorithm=self.hash_algorithm,
            chunk_size=self.chunk_size,
            exclude_patterns=self.exclude_patterns,
            debounce_seconds=self.debounce_seconds,
        )

        self._observer = Observer()
        self._observer.schedule(
            self._handler,
            path=str(self.target_directory),
            recursive=self.recursive,
        )
        self._observer.start()

    def stop(self) -> None:
        """Gracefully stop and join the Watchdog observer thread."""
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5.0)
            self._observer = None
            self._handler = None

    def run_forever(self, poll_interval: float = 0.5) -> None:
        """Start monitoring and block until interrupted with Ctrl+C."""
        self.start()
        try:
            while self.is_running:
                time.sleep(poll_interval)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def __enter__(self) -> "RealtimeMonitor":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()