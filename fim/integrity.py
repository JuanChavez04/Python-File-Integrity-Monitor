"""HMAC-SHA256 baseline authentication and tamper-detection module."""

from collections.abc import Sequence
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
from typing import Any

from fim.alerts import AlertManager
from fim.baseline import normalize_path
from fim.database import DatabaseManager

# Key separation defaults: secrets stay outside SQLite and outside Git
DEFAULT_KEY_ENV_VAR = "FIM_HMAC_KEY"
DEFAULT_KEY_FILE = Path("secrets/fim_hmac.key")
HMAC_ALGORITHM = "hmac-sha256"
DEFAULT_KEY_BYTES = 32  # 256-bit cryptographic secret
MIN_KEY_BYTES = 16      # Reject weak/short secrets below 128 bits


class BaselineIntegrityError(RuntimeError):
    """Raised when the trusted baseline fails cryptographic HMAC verification."""


def generate_hmac_key(num_bytes: int = DEFAULT_KEY_BYTES) -> bytes:
    """Generate a cryptographically secure random HMAC secret key."""
    if num_bytes < MIN_KEY_BYTES:
        raise ValueError(f"HMAC key length must be at least {MIN_KEY_BYTES} bytes.")
    return secrets.token_bytes(num_bytes)


def _decode_key_material(raw_key: str | bytes) -> bytes:
    """Convert raw bytes, hex-encoded keys, or UTF-8 secrets into validated key bytes."""
    if isinstance(raw_key, bytes):
        key_bytes = raw_key
    else:
        cleaned = raw_key.strip()
        if not cleaned:
            raise ValueError("HMAC secret key cannot be empty.")
        # Decode hex-formatted key files/env vars back to exact raw bytes
        try:
            if len(cleaned) >= MIN_KEY_BYTES * 2 and len(cleaned) % 2 == 0:
                key_bytes = bytes.fromhex(cleaned)
            else:
                key_bytes = cleaned.encode("utf-8")
        except ValueError:
            key_bytes = cleaned.encode("utf-8")

    if len(key_bytes) < MIN_KEY_BYTES:
        raise ValueError(
            f"HMAC secret key is too short ({len(key_bytes)} bytes); "
            f"minimum required is {MIN_KEY_BYTES} bytes."
        )
    return key_bytes


def save_key_file(
    key: bytes,
    key_file: str | Path = DEFAULT_KEY_FILE,
    overwrite: bool = False,
) -> Path:
    """Persist an HMAC key as lowercase hex outside the database directory."""
    target = Path(key_file)
    if target.exists() and not overwrite:
        raise FileExistsError(
            f"HMAC key file already exists: {target}. "
            "Pass overwrite=True only if intentionally rotating keys."
        )

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(key.hex() + "\n", encoding="utf-8")

    # Lock down file permissions to owner read/write on POSIX systems
    # (On Windows, restrict NTFS ACLs to the FIM service account in production)
    if os.name != "nt":
        os.chmod(target, 0o600)

    return target


def load_or_create_hmac_key(
    key: str | bytes | None = None,
    key_file: str | Path = DEFAULT_KEY_FILE,
    env_var: str = DEFAULT_KEY_ENV_VAR,
    create_if_missing: bool = False,
) -> tuple[bytes, str]:
    """Load an HMAC key from explicit input, environment variable, or local key file.

    Returns:
        Tuple of (key_bytes, non_sensitive_key_hint).
    """
    # 1. Explicit caller-provided key (highest priority)
    if key is not None:
        return _decode_key_material(key), "explicit-key"

    # 2. Environment variable (ideal for production services / CI)
    env_value = os.environ.get(env_var)
    if env_value:
        return _decode_key_material(env_value), f"env:{env_var}"

    # 3. Dedicated local key file ignored by Git
    key_path = Path(key_file)
    if key_path.exists():
        raw_content = key_path.read_text(encoding="utf-8")
        return _decode_key_material(raw_content), f"file:{key_path.name}"

    if create_if_missing:
        new_key = generate_hmac_key(DEFAULT_KEY_BYTES)
        save_key_file(new_key, key_file=key_path, overwrite=False)
        return new_key, f"file:{key_path.name}"

    raise FileNotFoundError(
        f"HMAC key not found in environment variable '{env_var}' or file '{key_path}'. "
        "Provide a valid key to verify baseline integrity."
    )


def serialize_baseline_records(
    records: Sequence[dict[str, Any]],
    target_directory: str | Path,
) -> bytes:
    """Deterministically serialize baseline records for reproducible HMAC signing."""
    canonical_dir = normalize_path(target_directory)

    # Include every security-relevant column and sort by file_path so row order never drifts
    canonical_rows = sorted(
        (
            {
                "file_path": str(row["file_path"]),
                "file_hash": str(row["file_hash"]),
                "hash_algorithm": str(row["hash_algorithm"]),
                "file_size": int(row["file_size"]),
                "last_modified": str(row["last_modified"]),
                "permissions": str(row["permissions"]),
            }
            for row in records
        ),
        key=lambda item: item["file_path"],
    )

    payload = {
        "schema_version": 1,
        "target_directory": canonical_dir,
        "record_count": len(canonical_rows),
        "records": canonical_rows,
    }
    # Compact, sorted JSON ensures identical baselines always produce byte-identical input
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def compute_baseline_hmac(
    records: Sequence[dict[str, Any]],
    target_directory: str | Path,
    secret_key: bytes,
) -> str:
    """Compute a 64-character lowercase hex HMAC-SHA256 digest over the baseline."""
    canonical_bytes = serialize_baseline_records(records, target_directory)
    return hmac.new(secret_key, canonical_bytes, hashlib.sha256).hexdigest()


def sign_baseline(
    db: DatabaseManager,
    target_directory: str | Path,
    key: str | bytes | None = None,
    key_file: str | Path = DEFAULT_KEY_FILE,
    env_var: str = DEFAULT_KEY_ENV_VAR,
    create_key_if_missing: bool = True,
) -> dict[str, Any]:
    """Sign all current monitored_files rows with HMAC-SHA256 and store the active tag."""
    records = db.get_all_monitored_files()
    if not records:
        raise RuntimeError(
            "Cannot sign an empty baseline. Create a baseline in monitored_files first."
        )

    canonical_dir = normalize_path(target_directory)
    secret_key, key_hint = load_or_create_hmac_key(
        key=key,
        key_file=key_file,
        env_var=env_var,
        create_if_missing=create_key_if_missing,
    )

    signature = compute_baseline_hmac(
        records=records,
        target_directory=canonical_dir,
        secret_key=secret_key,
    )

    # Atomically retires any prior signature (is_active=0) and activates the new one
    integrity_id = db.save_baseline_signature(
        target_directory=canonical_dir,
        hmac_signature=signature,
        record_count=len(records),
        key_hint=key_hint,
        hash_algorithm=HMAC_ALGORITHM,
    )

    return {
        "integrity_id": integrity_id,
        "target_directory": canonical_dir,
        "hmac_signature": signature,
        "hash_algorithm": HMAC_ALGORITHM,
        "record_count": len(records),
        "key_hint": key_hint,
    }


def _fail_verification(
    reason: str,
    result: dict[str, Any],
    alert_manager: AlertManager | None,
    raise_on_failure: bool,
) -> dict[str, Any]:
    """Attach failure details, optionally emit a CRITICAL tamper alert, and fail closed."""
    result["valid"] = False
    result["reason"] = reason

    if alert_manager is not None:
        result["alert"] = alert_manager.log_lifecycle_event(
            event_type="BASELINE_TAMPERED",
            description=reason,
            target_path=result.get("target_directory") or "<baseline>",
            severity="CRITICAL",
        )

    if raise_on_failure:
        raise BaselineIntegrityError(reason)

    return result


def verify_baseline_integrity(
    db: DatabaseManager,
    target_directory: str | Path | None = None,
    key: str | bytes | None = None,
    key_file: str | Path = DEFAULT_KEY_FILE,
    env_var: str = DEFAULT_KEY_ENV_VAR,
    alert_manager: AlertManager | None = None,
    raise_on_failure: bool = False,
) -> dict[str, Any]:
    """Verify the active SQLite baseline against its stored HMAC-SHA256 signature."""
    active_sig = db.get_active_baseline_signature()
    records = db.get_all_monitored_files()

    result: dict[str, Any] = {
        "valid": False,
        "reason": "",
        "integrity_id": active_sig["integrity_id"] if active_sig else None,
        "target_directory": active_sig["target_directory"] if active_sig else None,
        "stored_signature": active_sig["hmac_signature"] if active_sig else None,
        "computed_signature": None,
        "stored_record_count": active_sig["record_count"] if active_sig else None,
        "actual_record_count": len(records),
        "key_hint": active_sig["key_hint"] if active_sig else None,
        "alert": None,
    }

    if active_sig is None:
        return _fail_verification(
            "No active HMAC baseline signature found in database.",
            result,
            alert_manager,
            raise_on_failure,
        )

    if active_sig["hash_algorithm"] != HMAC_ALGORITHM:
        return _fail_verification(
            f"Unsupported baseline signature algorithm: {active_sig['hash_algorithm']}",
            result,
            alert_manager,
            raise_on_failure,
        )

    signed_dir = normalize_path(active_sig["target_directory"])
    result["target_directory"] = signed_dir

    # Catch attempts to scan a different directory against an existing signed baseline
    if target_directory is not None:
        requested_dir = normalize_path(target_directory)
        if requested_dir != signed_dir:
            return _fail_verification(
                f"Baseline target directory mismatch: expected '{signed_dir}', "
                f"got '{requested_dir}'.",
                result,
                alert_manager,
                raise_on_failure,
            )

    try:
        secret_key, _ = load_or_create_hmac_key(
            key=key,
            key_file=key_file,
            env_var=env_var,
            create_if_missing=False,
        )
    except (FileNotFoundError, ValueError) as exc:
        return _fail_verification(
            f"Unable to load HMAC verification key: {exc}",
            result,
            alert_manager,
            raise_on_failure,
        )

    computed_signature = compute_baseline_hmac(
        records=records,
        target_directory=signed_dir,
        secret_key=secret_key,
    )
    result["computed_signature"] = computed_signature

    # Constant-time comparison prevents signature timing side channels
    signature_matches = hmac.compare_digest(
        computed_signature,
        str(active_sig["hmac_signature"]),
    )
    count_matches = len(records) == int(active_sig["record_count"])

    if not signature_matches or not count_matches:
        if not count_matches:
            reason = (
                "Baseline tampering detected: record count changed "
                f"(expected {active_sig['record_count']}, found {len(records)}) "
                "and HMAC signature verification failed."
            )
        else:
            reason = (
                "Baseline tampering detected: recomputed HMAC-SHA256 signature "
                "does not match the active database signature (modified baseline or wrong key)."
            )
        return _fail_verification(reason, result, alert_manager, raise_on_failure)

    result["valid"] = True
    result["reason"] = (
        f"Baseline HMAC-SHA256 verified ({len(records)} records, key_hint={active_sig['key_hint']})."
    )
    return result