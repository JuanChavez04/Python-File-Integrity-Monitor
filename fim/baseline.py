"""Trusted baseline creation and retrieval for the File Integrity Monitor."""

from collections import defaultdict
from datetime import datetime, timezone
import fnmatch
import hmac
import os
from pathlib import Path
import stat
from typing import Any, Sequence

from fim.database import DatabaseManager
from fim.hashing import DEFAULT_CHUNK_SIZE, calculate_file_hash

# Default noisy/temporary patterns skipped during recursive scans to reduce alert fatigue
DEFAULT_EXCLUDE_PATTERNS: tuple[str, ...] = (
    "*.tmp",
    "*.swp",
    "~$*",
    ".git",
    "__pycache__",
)

def normalize_path(path: str | Path) -> str:
    """Resolve a path to a canonical absolute string for consistent DB storage."""
    # Resolving paths eliminates relative segments (./, ../) and normalizes Windows slashes/casing
    return str(Path(path).resolve())


def _matches_any_pattern(name: str, patterns: Sequence[str]) -> bool:
    """Return True if a filename or folder name matches any exclusion glob."""
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def is_excluded(
    path: str | Path,
    exclude_patterns: Sequence[str] = DEFAULT_EXCLUDE_PATTERNS,
) -> bool:
    """Check whether a file path or any of its parent folders matches exclusion rules."""
    target = Path(path)
    # Check both the file name and parent directory segments (e.g., skipping anything inside .git)
    return any(_matches_any_pattern(part, exclude_patterns) for part in target.parts)


def discover_files(
    target_directory: str | Path,
    exclude_patterns: Sequence[str] = DEFAULT_EXCLUDE_PATTERNS,
) -> list[Path]:
    """Recursively collect non-excluded regular files under target_directory."""
    root = Path(target_directory).resolve()

    if not root.exists():
        raise FileNotFoundError(f"Target directory not found: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Expected a directory, got a file: {root}")

    discovered: list[Path] = []

    # followlinks=False prevents symlink loops and stops scans from escaping the target directory
    for current_dir, dirnames, filenames in os.walk(root, followlinks=False):
        # Prune excluded subdirectories in-place so os.walk never descends into them
        dirnames[:] = sorted(
            d for d in dirnames if not _matches_any_pattern(d, exclude_patterns)
        )

        # Sort filenames deterministically for repeatable scan order
        for filename in sorted(filenames):
            if _matches_any_pattern(filename, exclude_patterns):
                continue

            file_path = Path(current_dir) / filename

            # Skip symbolic links so external files cannot be pulled into the monitored scope
            if file_path.is_symlink():
                continue

            discovered.append(file_path.resolve())

    return discovered


def collect_file_metadata(file_path: str | Path) -> dict[str, Any]:
    """Extract forensic filesystem metadata (size, UTC mtime, octal permissions)."""
    path = Path(file_path)
    stat_result = path.stat()

    # Convert POSIX epoch mtime into a standardized UTC ISO-8601 string
    last_modified = datetime.fromtimestamp(
        stat_result.st_mtime, tz=timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Format permission mode bits as a 4-digit octal string (e.g., '0666' or '0644')
    permissions = f"{stat.S_IMODE(stat_result.st_mode):04o}"

    return {
        "file_size": stat_result.st_size,
        "last_modified": last_modified,
        "permissions": permissions,
    }


def create_baseline(
    db: DatabaseManager,
    target_directory: str | Path,
    hash_algorithm: str = "sha256",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    exclude_patterns: Sequence[str] = DEFAULT_EXCLUDE_PATTERNS,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Scan a directory and store its trusted file hashes and metadata in SQLite.

    Args:
        db: Initialized DatabaseManager instance.
        target_directory: Root directory to baseline recursively.
        hash_algorithm: Approved SHA-2 algorithm (defaults to 'sha256').
        chunk_size: Byte chunk size passed to the streaming hasher.
        exclude_patterns: Glob patterns for files/folders to ignore.
        overwrite: Must be True to replace an already populated baseline.

    Returns:
        Summary dictionary with scan_id, target_directory, files_baselined, and errors.

    Raises:
        RuntimeError: If a baseline already exists and overwrite is False.
        FileNotFoundError: If target_directory does not exist.
        NotADirectoryError: If target_directory is not a directory.
    """
    canonical_root = normalize_path(target_directory)

    # Guard against accidental baseline replacement that could trust tampered files
    existing_records = db.get_all_monitored_files()
    if existing_records and not overwrite:
        raise RuntimeError(
            f"Baseline already contains {len(existing_records)} file(s). "
            "Pass overwrite=True to intentionally replace the trusted baseline."
        )

    # Discover all eligible files before modifying the database
    files_to_baseline = discover_files(
        target_directory=canonical_root,
        exclude_patterns=exclude_patterns,
    )

    # Record the start of this initialization session in scan_history
    scan_id = db.start_scan(
        scan_type="INIT",
        target_directory=canonical_root,
        notes="Overwrite existing baseline" if overwrite else "Initial trusted baseline",
    )

    files_baselined = 0
    errors: list[dict[str, str]] = []

    try:
        # Only clear prior baseline entries once discovery succeeds and overwrite is authorized
        if overwrite and existing_records:
            db.clear_monitored_files()

        for file_path in files_to_baseline:
            canonical_file = normalize_path(file_path)
            try:
                # Compute cryptographic digest and collect metadata for each file
                file_hash = calculate_file_hash(
                    file_path=file_path,
                    algorithm=hash_algorithm,
                    chunk_size=chunk_size,
                )
                metadata = collect_file_metadata(file_path)

                db.upsert_monitored_file(
                    file_path=canonical_file,
                    file_hash=file_hash,
                    file_size=metadata["file_size"],
                    last_modified=metadata["last_modified"],
                    permissions=metadata["permissions"],
                    hash_algorithm=hash_algorithm,
                )
                files_baselined += 1
            except (FileNotFoundError, PermissionError, OSError) as exc:
                # Never crash an entire baseline scan because of one locked or vanishing file
                errors.append({"file_path": canonical_file, "error": str(exc)})

        note = f"Baselined {files_baselined} file(s); {len(errors)} error(s)."
        db.complete_scan(
            scan_id=scan_id,
            files_scanned=len(files_to_baseline),
            changes_detected=0,
            status="COMPLETED",
            notes=note,
        )
    except Exception as exc:
        # Mark the scan as FAILED if an unexpected error interrupts initialization
        db.complete_scan(
            scan_id=scan_id,
            files_scanned=files_baselined,
            changes_detected=0,
            status="FAILED",
            notes=f"Baseline creation failed: {exc}",
        )
        raise

    return {
        "scan_id": scan_id,
        "target_directory": canonical_root,
        "files_baselined": files_baselined,
        "errors": errors,
    }


def load_baseline(db: DatabaseManager) -> dict[str, dict[str, Any]]:
    """Load the persisted trusted baseline keyed by canonical file path."""
    # Dictionary keyed by file_path gives O(1) hash lookups for Phase 4 comparisons
    records = db.get_all_monitored_files()
    return {record["file_path"]: record for record in records}

def _detect_renames(
    raw_deleted: list[dict[str, Any]],
    raw_added: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Match deleted baseline files to newly added files that share an identical hash.

    Returns:
        Tuple of (renamed, remaining_deleted, remaining_added) lists.
    """
    # Group deleted entries by their original hash in a list to support duplicate identical files
    deleted_by_hash: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for deleted_entry in raw_deleted:
        deleted_by_hash[deleted_entry["original_hash"]].append(deleted_entry)

    renamed: list[dict[str, Any]] = []
    remaining_added: list[dict[str, Any]] = []

    # Pair each newly added file with a deleted file sharing the exact same digest (1-to-1)
    for added_entry in raw_added:
        matching_bucket = deleted_by_hash.get(added_entry["current_hash"])
        if matching_bucket:
            deleted_entry = matching_bucket.pop(0)
            renamed.append(
                {
                    "file_id": deleted_entry["file_id"],
                    "old_path": deleted_entry["file_path"],
                    "new_path": added_entry["file_path"],
                    "file_hash": added_entry["current_hash"],
                    "file_size": added_entry["file_size"],
                    "last_modified": added_entry["last_modified"],
                    "permissions": added_entry["permissions"],
                }
            )
        else:
            remaining_added.append(added_entry)

    # Any deleted entries left unmatched were genuinely deleted (or renamed + altered simultaneously)
    remaining_deleted = [
        entry for bucket in deleted_by_hash.values() for entry in bucket
    ]
    remaining_deleted.sort(key=lambda item: item["file_path"])

    return renamed, remaining_deleted, remaining_added


def verify_integrity(
    db: DatabaseManager,
    target_directory: str | Path,
    hash_algorithm: str = "sha256",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    exclude_patterns: Sequence[str] = DEFAULT_EXCLUDE_PATTERNS,
    scan_type: str = "MANUAL_SCAN",
    notes: str | None = None,
) -> dict[str, Any]:
    """Compare live files under target_directory against the trusted SQLite baseline.

    Classifies files into unchanged, modified, added, deleted, and hash-matched renamed.
    """
    canonical_root = normalize_path(target_directory)

    # Refuse to scan without a trusted baseline so we never flood alerts with every file as ADDED
    baseline = load_baseline(db)
    if not baseline:
        raise RuntimeError(
            "No trusted baseline found in database. "
            "Initialize a baseline before running an integrity verification scan."
        )

    # Discover all non-excluded files currently on disk before opening a scan record
    current_files = discover_files(
        target_directory=canonical_root,
        exclude_patterns=exclude_patterns,
    )

    scan_id = db.start_scan(
        scan_type=scan_type,
        target_directory=canonical_root,
        notes=notes,
    )

    unchanged: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    raw_added: list[dict[str, Any]] = []
    raw_deleted: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    seen_paths: set[str] = set()

    try:
        for file_path in current_files:
            canonical_file = normalize_path(file_path)

            # Mark path as present BEFORE hashing so a locked file (PermissionError)
            # is reported in `errors` rather than falsely flagged as DELETED
            seen_paths.add(canonical_file)

            baseline_record = baseline.get(canonical_file)
            # Reuse the baseline's recorded algorithm when verifying an existing file
            algo = (
                baseline_record["hash_algorithm"]
                if baseline_record
                else hash_algorithm
            )

            try:
                current_hash = calculate_file_hash(
                    file_path=file_path,
                    algorithm=algo,
                    chunk_size=chunk_size,
                )
                metadata = collect_file_metadata(file_path)
            except (FileNotFoundError, PermissionError, OSError) as exc:
                errors.append({"file_path": canonical_file, "error": str(exc)})
                continue

            if baseline_record is not None:
                # Constant-time comparison verifies integrity without timing side-channels
                if hmac.compare_digest(current_hash, baseline_record["file_hash"]):
                    unchanged.append(
                        {
                            "file_id": baseline_record["file_id"],
                            "file_path": canonical_file,
                            "file_hash": current_hash,
                            "permissions_changed": (
                                metadata["permissions"]
                                != baseline_record["permissions"]
                            ),
                        }
                    )
                else:
                    modified.append(
                        {
                            "file_id": baseline_record["file_id"],
                            "file_path": canonical_file,
                            "original_hash": baseline_record["file_hash"],
                            "current_hash": current_hash,
                            "original_size": baseline_record["file_size"],
                            "current_size": metadata["file_size"],
                            "original_modified": baseline_record["last_modified"],
                            "current_modified": metadata["last_modified"],
                            "original_permissions": baseline_record["permissions"],
                            "current_permissions": metadata["permissions"],
                        }
                    )
            else:
                raw_added.append(
                    {
                        "file_path": canonical_file,
                        "current_hash": current_hash,
                        "file_size": metadata["file_size"],
                        "last_modified": metadata["last_modified"],
                        "permissions": metadata["permissions"],
                    }
                )

        # Any baselined path not discovered on disk is a candidate deletion
        for baseline_path, baseline_record in baseline.items():
            if baseline_path not in seen_paths:
                raw_deleted.append(
                    {
                        "file_id": baseline_record["file_id"],
                        "file_path": baseline_path,
                        "original_hash": baseline_record["file_hash"],
                        "file_size": baseline_record["file_size"],
                        "last_modified": baseline_record["last_modified"],
                        "permissions": baseline_record["permissions"],
                    }
                )

        # Reclassify matching deleted + added hashes as RENAMED files
        renamed, deleted, added = _detect_renames(raw_deleted, raw_added)

        changes_detected = len(modified) + len(added) + len(deleted) + len(renamed)
        summary_note = (
            f"unchanged={len(unchanged)}, modified={len(modified)}, "
            f"added={len(added)}, deleted={len(deleted)}, "
            f"renamed={len(renamed)}, errors={len(errors)}"
        )

        db.complete_scan(
            scan_id=scan_id,
            files_scanned=len(current_files),
            changes_detected=changes_detected,
            status="COMPLETED",
            notes=notes or summary_note,
        )
    except Exception as exc:
        db.complete_scan(
            scan_id=scan_id,
            files_scanned=len(seen_paths),
            changes_detected=0,
            status="FAILED",
            notes=f"Integrity verification failed: {exc}",
        )
        raise

    return {
        "scan_id": scan_id,
        "scan_type": scan_type,
        "target_directory": canonical_root,
        "files_scanned": len(current_files),
        "changes_detected": changes_detected,
        "unchanged": unchanged,
        "modified": modified,
        "added": added,
        "deleted": deleted,
        "renamed": renamed,
        "errors": errors,
    }