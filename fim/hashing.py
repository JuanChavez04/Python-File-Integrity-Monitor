"""Cryptographic file hashing utilities for the File Integrity Monitor."""

import hashlib
import hmac
from pathlib import Path

# Read 64 KiB per disk operation to balance I/O speed with flat, low RAM usage
DEFAULT_CHUNK_SIZE = 65536
# Explicitly allowlist SHA-2 algorithms so broken hashes (MD5, SHA-1) cannot be used
SUPPORTED_ALGORITHMS = frozenset({"sha256", "sha384", "sha512"})


def _validate_algorithm(algorithm: str) -> str:
    """Normalize and validate that the requested hash algorithm is approved."""
    # Strip spaces and lowercase so inputs like "SHA256" normalize cleanly
    normalized = algorithm.strip().lower()
    if normalized not in SUPPORTED_ALGORITHMS:
        allowed = ", ".join(sorted(SUPPORTED_ALGORITHMS))
        raise ValueError(
            f"Unsupported or insecure hash algorithm '{algorithm}'. "
            f"Allowed algorithms: {allowed}."
        )
    return normalized


def calculate_file_hash(
    file_path: str | Path,
    algorithm: str = "sha256",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Compute the cryptographic hex digest of a file using chunked reading.

    Args:
        file_path: Path to the target file.
        algorithm: Approved SHA-2 family algorithm (defaults to 'sha256').
        chunk_size: Number of bytes to read per disk chunk (defaults to 64 KiB).

    Returns:
        Lowercase hexadecimal hash digest string.

    Raises:
        ValueError: If the algorithm is not approved or chunk_size is not positive.
        FileNotFoundError: If the target file does not exist.
        IsADirectoryError: If the path points to a directory instead of a file.
        PermissionError: If the process lacks read permissions for the file.
        OSError: For other unexpected filesystem I/O errors.
    """
    # Validate algorithm and chunk size before touching the filesystem
    algo = _validate_algorithm(algorithm)

    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    path = Path(file_path)

    # Raise explicit, predictable errors so callers can log and recover safely
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if path.is_dir():
        raise IsADirectoryError(f"Expected a file, but got a directory: {path}")

    # Instantiate a streaming SHA-2 hasher object
    hasher = hashlib.new(algo)

    # Open in binary mode ("rb") to hash raw bytes without text-encoding or CRLF translation
    with path.open("rb") as file_handle:
        # Stream fixed-size chunks until EOF (empty bytes b"") to handle large files safely
        while chunk := file_handle.read(chunk_size):
            hasher.update(chunk)

    # Return the final 64-character (for SHA-256) lowercase hex digest
    return hasher.hexdigest()


def verify_file_hash(
    file_path: str | Path,
    expected_hash: str,
    algorithm: str = "sha256",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> bool:
    """Compare a file's current hash against a trusted expected hash.

    Uses constant-time comparison to avoid timing side-channels.
    """
    actual_hash = calculate_file_hash(
        file_path=file_path,
        algorithm=algorithm,
        chunk_size=chunk_size,
    )
    # compare_digest checks all characters in constant time rather than stopping at the first mismatch
    return hmac.compare_digest(actual_hash, expected_hash.strip().lower())