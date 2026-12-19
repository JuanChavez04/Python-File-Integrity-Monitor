"""Trusted baseline creation and retrieval for the File Integrity Monitor."""

from datetime import datetime, timezone
import fnmatch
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