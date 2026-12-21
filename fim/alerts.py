"""Alert normalization, context-aware severity triage, and console formatting."""

from collections import deque
from collections.abc import Sequence
from datetime import datetime, timezone
import fnmatch
from pathlib import Path
import threading
import time
from typing import Any

# Standardized severity levels matching the CHECK constraint in schema.sql
SEVERITY_LEVELS: tuple[str, ...] = ("INFO", "LOW", "WARNING", "HIGH", "CRITICAL")
SEVERITY_RANK: dict[str, int] = {
    level: index for index, level in enumerate(SEVERITY_LEVELS)
}

# Event types that represent active filesystem changes (counted toward burst detection)
CHANGE_EVENT_TYPES: frozenset[str] = frozenset(
    {"MODIFIED", "ADDED", "DELETED", "RENAMED"}
)

# High-risk code and binary extensions commonly used for payloads or persistence
DEFAULT_EXECUTABLE_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".dll",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".sh",
    ".py",
    ".msi",
    ".scr",
)

# Configuration and credential extensions where tampering alters system behavior
DEFAULT_SENSITIVE_EXTENSIONS: tuple[str, ...] = (
    ".conf",
    ".cfg",
    ".ini",
    ".env",
    ".key",
    ".pem",
    ".crt",
    ".pfx",
    ".json",
    ".yaml",
    ".yml",
    ".xml",
)

# Path glob patterns identifying sensitive directories or filenames (matched case-insensitively)
DEFAULT_CRITICAL_PATH_PATTERNS: tuple[str, ...] = (
    "*/configs/*",
    "*/scripts/*",
    "*/etc/*",
    "*auth*",
    "*passwd*",
    "*shadow*",
    "*sudoers*",
    "*secret*",
    "*.env",
)

# ANSI color codes for SOC-style terminal output
_ANSI_COLORS: dict[str, str] = {
    "CRITICAL": "\033[1;31m",  # Bold red
    "HIGH": "\033[31m",        # Red
    "WARNING": "\033[33m",     # Yellow
    "LOW": "\033[36m",         # Cyan
    "INFO": "\033[32m",        # Green
}
_ANSI_RESET = "\033[0m"


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in standardized ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_match_path(file_path: str | Path) -> str:
    """Convert path separators to forward slashes and lowercase for cross-platform globbing."""
    return str(file_path).replace("\\", "/").lower()


class AlertClassifier:
    """Classifies FIM events into schema-aligned severity tiers with burst detection."""

    def __init__(
        self,
        critical_path_patterns: Sequence[str] = DEFAULT_CRITICAL_PATH_PATTERNS,
        executable_extensions: Sequence[str] = DEFAULT_EXECUTABLE_EXTENSIONS,
        sensitive_extensions: Sequence[str] = DEFAULT_SENSITIVE_EXTENSIONS,
        burst_threshold: int = 5,
        burst_window_seconds: float = 10.0,
    ) -> None:
        self.critical_path_patterns = tuple(p.lower() for p in critical_path_patterns)
        self.executable_extensions = frozenset(e.lower() for e in executable_extensions)
        self.sensitive_extensions = frozenset(e.lower() for e in sensitive_extensions)
        self.burst_threshold = burst_threshold
        self.burst_window_seconds = burst_window_seconds

        # Thread-safe sliding window for detecting rapid ransomware-like file bursts
        self._lock = threading.Lock()
        self._change_timestamps: deque[float] = deque()

    def is_executable_file(self, file_path: str | Path) -> bool:
        """Return True if the file extension is executable or scriptable."""
        return Path(file_path).suffix.lower() in self.executable_extensions

    def is_sensitive_file(self, file_path: str | Path) -> bool:
        """Return True if the file extension holds configs, secrets, or keys."""
        return Path(file_path).suffix.lower() in self.sensitive_extensions

    def is_critical_path(self, file_path: str | Path) -> bool:
        """Return True if the path matches any critical directory/file pattern."""
        normalized = _normalize_match_path(file_path)
        filename = Path(file_path).name.lower()
        return any(
            fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(filename, pattern)
            for pattern in self.critical_path_patterns
        )

    def is_critical_asset(self, file_path: str | Path) -> bool:
        """Return True if the file is an executable, sensitive config, or in a critical path."""
        return (
            self.is_executable_file(file_path)
            or self.is_sensitive_file(file_path)
            or self.is_critical_path(file_path)
        )

    def _record_and_check_burst(self, event_type: str) -> tuple[bool, int]:
        """Track change-event velocity and flag bursts exceeding the configured threshold."""
        if event_type not in CHANGE_EVENT_TYPES or self.burst_threshold <= 0:
            return False, 0

        now = time.monotonic()
        cutoff = now - self.burst_window_seconds

        with self._lock:
            while self._change_timestamps and self._change_timestamps[0] < cutoff:
                self._change_timestamps.popleft()

            self._change_timestamps.append(now)
            recent_count = len(self._change_timestamps)

        return recent_count >= self.burst_threshold, recent_count

    def reset_burst_window(self) -> None:
        """Clear sliding-window timestamps (useful between independent runs or tests)."""
        with self._lock:
            self._change_timestamps.clear()

    def _determine_base_severity(
        self,
        event_type: str,
        file_path: str,
        in_baseline: bool,
        content_changed: bool,
        permissions_changed: bool,
        old_path: str | None = None,
    ) -> tuple[str, str]:
        """Apply Blue Team triage rules to determine (severity, reason)."""
        # System-level integrity failures always require immediate investigation
        if event_type in {"BASELINE_TAMPER", "INTEGRITY_FAILURE"}:
            return "CRITICAL", "Trusted baseline integrity check failed (possible tampering)"

        if event_type in {"SCAN_STARTED", "SCAN_COMPLETED", "BASELINE_CREATED"}:
            return "INFO", f"Informational lifecycle event: {event_type}"

        if event_type == "READ_ERROR":
            return "WARNING", "File could not be hashed due to lock or permission error"

        is_exec = self.is_executable_file(file_path)
        is_critical = self.is_critical_asset(file_path) or (
            old_path is not None and self.is_critical_asset(old_path)
        )

        if event_type == "MODIFIED":
            if in_baseline and content_changed and is_critical:
                return "CRITICAL", "Critical baselined file content was modified"
            if in_baseline and content_changed:
                return "HIGH", "Baselined file hash changed from trusted state"
            if in_baseline and permissions_changed and is_critical:
                return "HIGH", "Critical baselined file permissions were altered"
            if in_baseline and permissions_changed:
                return "WARNING", "Baselined file permissions changed without content edit"
            if is_critical:
                return "HIGH", "Untracked critical or executable file was modified"
            return "WARNING", "Untracked file outside baseline was modified"

        if event_type == "DELETED":
            if in_baseline and is_critical:
                return "CRITICAL", "Critical baselined file was deleted"
            if in_baseline:
                return "HIGH", "Baselined file was deleted from monitored directory"
            return "LOW", "Untracked file outside baseline was deleted"

        if event_type == "ADDED":
            if is_exec:
                return "CRITICAL", "Unauthorized executable or script dropped in monitored scope"
            if is_critical:
                return "HIGH", "Unauthorized sensitive config or critical-path file added"
            return "WARNING", "Unexpected file added outside trusted baseline"

        if event_type == "RENAMED":
            if content_changed:
                return "CRITICAL", "File was renamed and modified simultaneously"
            if is_exec and old_path is not None and not self.is_executable_file(old_path):
                return "CRITICAL", "File was renamed to an executable or script extension"
            if in_baseline and is_critical:
                return "HIGH", "Critical baselined file was renamed or moved"
            if in_baseline:
                return "WARNING", "Baselined file was renamed without content modification"
            return "LOW", "Untracked file outside baseline was renamed"

        # Fallback for any unrecognized event category
        return "INFO", f"Unclassified monitoring event: {event_type}"

    def classify_event(
        self,
        event: dict[str, Any],
        source: str = "REALTIME",
        track_burst: bool = True,
    ) -> dict[str, Any]:
        """Normalize and score a single raw FIM event into a structured security alert."""
        event_type = str(event.get("event_type", "UNKNOWN")).upper()
        detected_at = event.get("detected_at") or _utc_now_iso()

        old_path = event.get("old_path")
        # For RENAMED events, new_path is the primary file_path stored for triage
        file_path = str(
            event.get("new_path")
            if event_type == "RENAMED" and event.get("new_path")
            else event.get("file_path", "")
        )

        in_baseline = bool(event.get("in_baseline", False))
        # Default content_changed to True for MODIFIED unless explicitly marked False
        content_changed = bool(
            event.get("content_changed", event_type == "MODIFIED")
        )
        permissions_changed = bool(event.get("permissions_changed", False))

        severity, reason = self._determine_base_severity(
            event_type=event_type,
            file_path=file_path,
            in_baseline=in_baseline,
            content_changed=content_changed,
            permissions_changed=permissions_changed,
            old_path=old_path,
        )

        burst_detected = False
        burst_count = 0
        if track_burst:
            burst_detected, burst_count = self._record_and_check_burst(event_type)
            if burst_detected:
                severity = "CRITICAL"
                reason = (
                    f"{reason}; rapid burst detected "
                    f"({burst_count} changes in {self.burst_window_seconds:.0f}s "
                    "- possible ransomware or mass tampering)"
                )

        # Preserve extra forensic metadata cleanly in a nested dictionary
        details: dict[str, Any] = {
            "source": source,
            "in_baseline": in_baseline,
            "critical_asset": self.is_critical_asset(file_path) if file_path else False,
            "burst_detected": burst_detected,
        }
        if burst_detected:
            details["burst_count"] = burst_count

        optional_detail_keys = (
            "original_size",
            "current_size",
            "original_modified",
            "current_modified",
            "original_permissions",
            "current_permissions",
            "permissions_changed",
            "content_changed",
            "error",
            "scan_id",
        )
        for key in optional_detail_keys:
            if key in event and event[key] is not None:
                details[key] = event[key]

        return {
            "detected_at": detected_at,
            "event_type": event_type,
            "severity": severity,
            "file_id": event.get("file_id"),
            "file_path": file_path,
            "old_path": old_path,
            "original_hash": event.get("original_hash"),
            "current_hash": event.get("current_hash"),
            "reason": reason,
            "details": details,
        }

    def classify_scan_report(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        """Convert a Phase 4 verify_integrity() report into prioritized security alerts."""
        alerts: list[dict[str, Any]] = []
        scan_timestamp = _utc_now_iso()
        scan_id = report.get("scan_id")

        for item in report.get("modified", []):
            perms_changed = (
                item.get("original_permissions") != item.get("current_permissions")
            )
            alerts.append(
                self.classify_event(
                    {
                        "event_type": "MODIFIED",
                        "detected_at": scan_timestamp,
                        "file_id": item.get("file_id"),
                        "file_path": item["file_path"],
                        "in_baseline": True,
                        "original_hash": item.get("original_hash"),
                        "current_hash": item.get("current_hash"),
                        "original_size": item.get("original_size"),
                        "current_size": item.get("current_size"),
                        "original_modified": item.get("original_modified"),
                        "current_modified": item.get("current_modified"),
                        "original_permissions": item.get("original_permissions"),
                        "current_permissions": item.get("current_permissions"),
                        "content_changed": True,
                        "permissions_changed": perms_changed,
                        "scan_id": scan_id,
                    },
                    source="SCAN",
                    track_burst=False,
                )
            )

        # Flag permission-only drift on files whose content hash stayed unchanged
        for item in report.get("unchanged", []):
            if item.get("permissions_changed"):
                alerts.append(
                    self.classify_event(
                        {
                            "event_type": "MODIFIED",
                            "detected_at": scan_timestamp,
                            "file_id": item.get("file_id"),
                            "file_path": item["file_path"],
                            "in_baseline": True,
                            "original_hash": item.get("file_hash"),
                            "current_hash": item.get("file_hash"),
                            "content_changed": False,
                            "permissions_changed": True,
                            "scan_id": scan_id,
                        },
                        source="SCAN",
                        track_burst=False,
                    )
                )

        for item in report.get("added", []):
            alerts.append(
                self.classify_event(
                    {
                        "event_type": "ADDED",
                        "detected_at": scan_timestamp,
                        "file_id": None,
                        "file_path": item["file_path"],
                        "in_baseline": False,
                        "original_hash": None,
                        "current_hash": item.get("current_hash"),
                        "current_size": item.get("file_size"),
                        "current_modified": item.get("last_modified"),
                        "current_permissions": item.get("permissions"),
                        "scan_id": scan_id,
                    },
                    source="SCAN",
                    track_burst=False,
                )
            )

        for item in report.get("deleted", []):
            alerts.append(
                self.classify_event(
                    {
                        "event_type": "DELETED",
                        "detected_at": scan_timestamp,
                        "file_id": item.get("file_id"),
                        "file_path": item["file_path"],
                        "in_baseline": True,
                        "original_hash": item.get("original_hash"),
                        "current_hash": None,
                        "original_size": item.get("file_size"),
                        "original_modified": item.get("last_modified"),
                        "original_permissions": item.get("permissions"),
                        "scan_id": scan_id,
                    },
                    source="SCAN",
                    track_burst=False,
                )
            )

        for item in report.get("renamed", []):
            alerts.append(
                self.classify_event(
                    {
                        "event_type": "RENAMED",
                        "detected_at": scan_timestamp,
                        "file_id": item.get("file_id"),
                        "old_path": item["old_path"],
                        "new_path": item["new_path"],
                        "in_baseline": True,
                        "original_hash": item.get("file_hash"),
                        "current_hash": item.get("file_hash"),
                        "content_changed": False,
                        "current_size": item.get("file_size"),
                        "current_modified": item.get("last_modified"),
                        "current_permissions": item.get("permissions"),
                        "scan_id": scan_id,
                    },
                    source="SCAN",
                    track_burst=False,
                )
            )

        for item in report.get("errors", []):
            alerts.append(
                self.classify_event(
                    {
                        "event_type": "READ_ERROR",
                        "detected_at": scan_timestamp,
                        "file_id": None,
                        "file_path": item["file_path"],
                        "in_baseline": False,
                        "error": item.get("error"),
                        "scan_id": scan_id,
                    },
                    source="SCAN",
                    track_burst=False,
                )
            )

        # Sort highest severity first so SOC analysts triage CRITICAL alerts immediately
        alerts.sort(
            key=lambda alert: (-SEVERITY_RANK.get(alert["severity"], 0), alert["file_path"])
        )
        return alerts


def format_alert(alert: dict[str, Any], use_color: bool = True) -> str:
    """Format a normalized security alert as a concise SOC console line."""
    severity = alert["severity"]
    event_type = alert["event_type"]
    detected_at = alert["detected_at"]

    badge = f"[{severity:<8}]"
    if use_color and severity in _ANSI_COLORS:
        badge = f"{_ANSI_COLORS[severity]}{badge}{_ANSI_RESET}"

    if event_type == "RENAMED" and alert.get("old_path"):
        target = f"{alert['old_path']} -> {alert['file_path']}"
    else:
        target = alert["file_path"] or "<system>"

    lines = [f"[{detected_at}] {badge} [{event_type:<10}] {target}"]
    lines.append(f"    Reason: {alert['reason']}")

    orig_hash = alert.get("original_hash")
    curr_hash = alert.get("current_hash")
    if orig_hash and curr_hash and orig_hash != curr_hash:
        lines.append(f"    Hash:   {orig_hash[:12]}... -> {curr_hash[:12]}...")
    elif curr_hash:
        lines.append(f"    Hash:   {curr_hash[:12]}...")
    elif orig_hash:
        lines.append(f"    Hash:   {orig_hash[:12]}... (deleted)")

    return "\n".join(lines)


def summarize_alerts(alerts: Sequence[dict[str, Any]]) -> dict[str, int]:
    """Count alerts per standardized severity tier."""
    counts = {level: 0 for level in SEVERITY_LEVELS}
    for alert in alerts:
        level = alert.get("severity", "INFO")
        if level in counts:
            counts[level] += 1
    return counts


def format_alert_summary(alerts: Sequence[dict[str, Any]]) -> str:
    """Return a compact one-line severity breakdown for terminal reports."""
    counts = summarize_alerts(alerts)
    return (
        f"Alert Summary (total={len(alerts)}): "
        f"CRITICAL={counts['CRITICAL']} | HIGH={counts['HIGH']} | "
        f"WARNING={counts['WARNING']} | LOW={counts['LOW']} | INFO={counts['INFO']}"
    )