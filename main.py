"""Command-line interface for the Python File Integrity Monitor (FIM)."""

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any

from fim.alerts import (
    AlertClassifier,
    AlertManager,
    DEFAULT_CRITICAL_PATH_PATTERNS,
    SCHEMA_EVENT_TYPES,
    SEVERITY_LEVELS,
    format_alert_summary,
    summarize_alerts,
)
from fim.baseline import create_baseline, normalize_path, verify_integrity
from fim.database import DatabaseManager
from fim.integrity import (
    BaselineIntegrityError,
    DEFAULT_KEY_ENV_VAR,
    DEFAULT_KEY_FILE,
    sign_baseline,
    verify_baseline_integrity,
)
from fim.monitor import RealtimeMonitor

# Standard security CLI exit codes for automation and SIEM pipelines
EXIT_OK = 0          # Clean scan or successful operation
EXIT_FINDINGS = 1    # Integrity changes or alerts detected
EXIT_ERROR = 2       # Baseline tampering, missing key, or configuration error

DEFAULT_CONFIG_PATH = Path("config.json")
DEFAULT_CONFIG: dict[str, Any] = {
    "monitored_directory": "./test_files",
    "database_path": "./data/fim.db",
    "log_path": "./logs/fim.log",
    "hmac_key_path": str(DEFAULT_KEY_FILE),
    "hash_algorithm": "sha256",
    "chunk_size_bytes": 65536,
    "reconciliation_interval_seconds": 60,
    "debounce_seconds": 1.0,
    "burst_threshold": 5,
    "burst_window_seconds": 10.0,
    "exclude_patterns": ["*.tmp", "*.swp", "~$*", ".git", "__pycache__"],
    "critical_path_patterns": list(DEFAULT_CRITICAL_PATH_PATTERNS),
}


def load_config(config_path: str | Path) -> dict[str, Any]:
    """Load JSON configuration and merge with safe defaults."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("r", encoding="utf-8-sig") as handle:
        raw = json.load(handle)

    if not isinstance(raw, dict):
        raise ValueError(f"Configuration file must contain a JSON object: {path}")

    merged = dict(DEFAULT_CONFIG)
    merged.update(raw)
    return merged


def _build_classifier(config: dict[str, Any]) -> AlertClassifier:
    """Create an AlertClassifier configured from config.json."""
    return AlertClassifier(
        critical_path_patterns=config.get(
            "critical_path_patterns", DEFAULT_CRITICAL_PATH_PATTERNS
        ),
        burst_threshold=int(config.get("burst_threshold", 5)),
        burst_window_seconds=float(config.get("burst_window_seconds", 10.0)),
    )


def _resolve_runtime_paths(
    args: argparse.Namespace,
    config: dict[str, Any],
) -> tuple[Path, Path, Path, Path]:
    """Resolve effective (target_dir, db_path, log_path, key_path) with CLI overrides."""
    target_dir = Path(getattr(args, "target", None) or config["monitored_directory"])
    db_path = Path(args.db or config["database_path"])
    log_path = Path(args.log or config["log_path"])
    key_path = Path(args.key_file or config.get("hmac_key_path", DEFAULT_KEY_FILE))
    return target_dir, db_path, log_path, key_path


def _verify_baseline_gate(
    db: DatabaseManager,
    target_dir: Path,
    key_path: Path,
    manager: AlertManager,
    skip_check: bool = False,
) -> bool:
    """Fail-closed cryptographic check run before scans and real-time monitoring."""
    if skip_check:
        print("[WARNING] Skipping HMAC baseline verification (--skip-hmac-check).")
        return True

    try:
        verification = verify_baseline_integrity(
            db=db,
            target_directory=target_dir,
            key_file=key_path,
            env_var=DEFAULT_KEY_ENV_VAR,
            alert_manager=manager,
            raise_on_failure=True,
        )
        print(f"[OK] {verification['reason']}")
        return True
    except BaselineIntegrityError as exc:
        print(f"[CRITICAL] Baseline integrity verification failed: {exc}", file=sys.stderr)
        print(
            "[CRITICAL] Aborting operation (fail-closed). Investigate the database "
            "or re-initialize from a known-good state with `python main.py init --overwrite`.",
            file=sys.stderr,
        )
        return False


def cmd_init(args: argparse.Namespace, config: dict[str, Any]) -> int:
    """Create a trusted file baseline and sign it with HMAC-SHA256."""
    target_dir, db_path, log_path, key_path = _resolve_runtime_paths(args, config)
    db = DatabaseManager(db_path)
    db.initialize_database()

    had_existing = len(db.get_all_monitored_files()) > 0
    try:
        summary = create_baseline(
            db=db,
            target_directory=target_dir,
            hash_algorithm=config["hash_algorithm"],
            chunk_size=int(config["chunk_size_bytes"]),
            exclude_patterns=config["exclude_patterns"],
            overwrite=args.overwrite,
        )
    except (FileExistsError, FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"[ERROR] Baseline initialization failed: {exc}", file=sys.stderr)
        if not args.overwrite and had_existing:
            print(
                "[HINT] A baseline already exists. Pass --overwrite to replace it.",
                file=sys.stderr,
            )
        return EXIT_ERROR

    try:
        signed = sign_baseline(
            db=db,
            target_directory=target_dir,
            key_file=key_path,
            env_var=DEFAULT_KEY_ENV_VAR,
            create_key_if_missing=True,
        )
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"[ERROR] Baseline created but HMAC signing failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    event_type = "BASELINE_UPDATED" if had_existing and args.overwrite else "BASELINE_INITIALIZED"
    description = (
        f"Trusted baseline signed ({signed['record_count']} files, "
        f"key_hint={signed['key_hint']})"
    )
    with AlertManager(
        db=db,
        classifier=_build_classifier(config),
        log_file=log_path,
        print_console=False,
        use_color=not args.no_color,
    ) as manager:
        manager.log_lifecycle_event(
            event_type=event_type,
            description=description,
            target_path=signed["target_directory"],
        )

    errors = summary.get("errors", [])
    print("=== Baseline Initialized & Signed ===")
    print(f"  Target Directory : {signed['target_directory']}")
    print(f"  Database         : {db_path}")
    print(f"  Files Baselined  : {signed['record_count']}")
    print(f"  Read Errors      : {len(errors)}")
    print(f"  HMAC Signature   : {signed['hmac_signature'][:16]}... ({signed['hash_algorithm']})")
    print(f"  Key Hint         : {signed['key_hint']}")
    return EXIT_OK


def cmd_verify_baseline(args: argparse.Namespace, config: dict[str, Any]) -> int:
    """Verify the SQLite baseline against its active HMAC-SHA256 signature."""
    target_dir, db_path, log_path, key_path = _resolve_runtime_paths(args, config)
    db = DatabaseManager(db_path)
    db.initialize_database()

    with AlertManager(
        db=db,
        classifier=_build_classifier(config),
        log_file=log_path,
        print_console=True,
        use_color=not args.no_color,
    ) as manager:
        result = verify_baseline_integrity(
            db=db,
            target_directory=target_dir if args.target else None,
            key_file=key_path,
            env_var=DEFAULT_KEY_ENV_VAR,
            alert_manager=manager,
            raise_on_failure=False,
        )

    print("=== Baseline Cryptographic Verification ===")
    print(f"  Status           : {'VALID' if result['valid'] else 'TAMPERED / INVALID'}")
    print(f"  Integrity ID     : {result['integrity_id']}")
    print(f"  Target Directory : {result['target_directory']}")
    print(
        f"  Record Count     : {result['actual_record_count']} "
        f"(signed: {result['stored_record_count']})"
    )
    print(f"  Key Hint         : {result['key_hint']}")
    print(f"  Detail           : {result['reason']}")
    return EXIT_OK if result["valid"] else EXIT_ERROR


def cmd_scan(args: argparse.Namespace, config: dict[str, Any]) -> int:
    """Verify baseline integrity, scan disk against baseline, and log all alerts."""
    target_dir, db_path, log_path, key_path = _resolve_runtime_paths(args, config)
    db = DatabaseManager(db_path)
    db.initialize_database()

    with AlertManager(
        db=db,
        classifier=_build_classifier(config),
        log_file=log_path,
        print_console=True,
        use_color=not args.no_color,
        deduplicate=not args.no_dedup,
    ) as manager:
        if not _verify_baseline_gate(
            db=db,
            target_dir=target_dir,
            key_path=key_path,
            manager=manager,
            skip_check=args.skip_hmac_check,
        ):
            return EXIT_ERROR

        try:
            report = verify_integrity(
                db=db,
                target_directory=target_dir,
                hash_algorithm=config["hash_algorithm"],
                chunk_size=int(config["chunk_size_bytes"]),
                exclude_patterns=config["exclude_patterns"],
                scan_type="MANUAL_SCAN",
                notes=args.notes,
            )
        except (FileNotFoundError, RuntimeError, ValueError) as exc:
            print(f"[ERROR] Integrity scan failed: {exc}", file=sys.stderr)
            return EXIT_ERROR

        processed = manager.handle_scan_report(report)

    persisted_count = sum(1 for item in processed if item["persisted"])
    dedup_count = sum(1 for item in processed if item["deduplicated"])

    print("\n=== Integrity Scan Report ===")
    print(f"  Scan ID          : {report.get('scan_id')}")
    print(f"  Target Directory : {normalize_path(target_dir)}")
    print(
        f"  File States      : unchanged={len(report.get('unchanged', []))} | "
        f"modified={len(report.get('modified', []))} | "
        f"added={len(report.get('added', []))} | "
        f"deleted={len(report.get('deleted', []))} | "
        f"renamed={len(report.get('renamed', []))} | "
        f"errors={len(report.get('errors', []))}"
    )
    print(
        f"  Alert Persistence: newly_logged={persisted_count} | "
        f"deduplicated={dedup_count}"
    )
    print(f"  {format_alert_summary(processed)}")

    return EXIT_FINDINGS if processed else EXIT_OK


def cmd_monitor(args: argparse.Namespace, config: dict[str, Any]) -> int:
    """Start live Watchdog monitoring with optional periodic reconciliation scans."""
    target_dir, db_path, log_path, key_path = _resolve_runtime_paths(args, config)
    debounce = (
        args.debounce
        if args.debounce is not None
        else float(config.get("debounce_seconds", 1.0))
    )
    reconcile_interval = (
        args.reconcile_interval
        if args.reconcile_interval is not None
        else float(config.get("reconciliation_interval_seconds", 60))
    )

    db = DatabaseManager(db_path)
    db.initialize_database()
    canonical_target = normalize_path(target_dir)

    with AlertManager(
        db=db,
        classifier=_build_classifier(config),
        log_file=log_path,
        print_console=True,
        use_color=not args.no_color,
    ) as manager:
        if not _verify_baseline_gate(
            db=db,
            target_dir=target_dir,
            key_path=key_path,
            manager=manager,
            skip_check=args.skip_hmac_check,
        ):
            return EXIT_ERROR

        # Explicit typed wrapper keeps RealtimeMonitor callback signatures clean
        def _on_realtime_event(event: dict[str, Any]) -> None:
            manager.handle_event(event, source="REALTIME", track_burst=True)

        manager.log_lifecycle_event(
            event_type="MONITOR_STARTED",
            description=(
                f"Real-time monitoring started (debounce={debounce}s, "
                f"reconcile={reconcile_interval}s)"
            ),
            target_path=canonical_target,
        )

        print("\n=== Real-Time File Integrity Monitor Active ===")
        print(f"  Watching         : {canonical_target}")
        print(f"  Database         : {db_path}")
        print(f"  Audit Log        : {log_path}")
        print(f"  Debounce Window  : {debounce}s")
        print(
            "  Reconciliation   : "
            f"{f'every {reconcile_interval:.0f}s' if reconcile_interval > 0 else 'disabled'}"
        )
        print("  Press Ctrl+C to stop cleanly.\n")

        last_reconcile = time.monotonic()
        try:
            with RealtimeMonitor(
                db=db,
                target_directory=target_dir,
                on_event=_on_realtime_event,
                hash_algorithm=config["hash_algorithm"],
                chunk_size=int(config["chunk_size_bytes"]),
                exclude_patterns=config["exclude_patterns"],
                debounce_seconds=debounce,
                recursive=not args.no_recursive,
            ):
                # Short sleep ticks keep Ctrl+C responsive on Windows
                while True:
                    time.sleep(0.5)
                    if reconcile_interval > 0 and (
                        time.monotonic() - last_reconcile >= reconcile_interval
                    ):
                        last_reconcile = time.monotonic()
                        reconcile_report = verify_integrity(
                            db=db,
                            target_directory=target_dir,
                            hash_algorithm=config["hash_algorithm"],
                            chunk_size=int(config["chunk_size_bytes"]),
                            exclude_patterns=config["exclude_patterns"],
                            scan_type="MANUAL_SCAN",
                            notes="Periodic reconciliation scan during real-time monitoring",
                        )
                        manager.handle_scan_report(reconcile_report)
        except KeyboardInterrupt:
            print("\n[INFO] Shutdown requested (Ctrl+C). Stopping observer...")
        except (FileNotFoundError, RuntimeError, OSError) as exc:
            print(f"[ERROR] Monitor encountered a fatal error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        finally:
            manager.log_lifecycle_event(
                event_type="MONITOR_STOPPED",
                description="Real-time monitoring stopped cleanly",
                target_path=canonical_target,
            )

    return EXIT_OK


def cmd_report(args: argparse.Namespace, config: dict[str, Any]) -> int:
    """Display a SOC triage summary and filtered security events from SQLite."""
    _, db_path, _, _ = _resolve_runtime_paths(args, config)
    db = DatabaseManager(db_path)
    db.initialize_database()

    events = db.get_security_events(
        severity=args.severity,
        event_type=args.event_type,
        limit=args.limit,
    )
    if args.unresolved_only:
        events = [row for row in events if row.get("resolved") == 0]

    counts = summarize_alerts(events)
    unresolved_count = sum(1 for row in events if row.get("resolved") == 0)

    print("=== SOC Security Event Report ===")
    print(f"  Database         : {db_path}")
    print(f"  Events Returned  : {len(events)} (unresolved={unresolved_count})")
    print(
        f"  Severity Counts  : CRITICAL={counts['CRITICAL']} | HIGH={counts['HIGH']} | "
        f"WARNING={counts['WARNING']} | LOW={counts['LOW']} | INFO={counts['INFO']}"
    )

    if not events:
        print("\n  No matching security events found.")
    else:
        print("\n--- Security Events (Newest First) ---")
        for row in events:
            status = "OPEN" if row["resolved"] == 0 else "RESOLVED"
            print(
                f"  #{row['event_id']:<4} [{row['timestamp']}] "
                f"[{row['severity']:<8}] [{row['event_type']:<20}] [{status:<8}] "
                f"{row['file_path']}"
            )
            print(f"         {row['description']}")
            orig = row.get("original_hash")
            curr = row.get("current_hash")
            if orig and curr and orig != curr:
                print(f"         Hash: {orig[:12]}... -> {curr[:12]}...")
            elif curr:
                print(f"         Hash: {curr[:12]}...")
            elif orig:
                print(f"         Hash: {orig[:12]}... (deleted)")

    if args.scans:
        scans = db.get_scan_history(limit=args.scan_limit)
        print(f"\n--- Recent Scan History (limit={args.scan_limit}) ---")
        if not scans:
            print("  No scans recorded yet.")
        else:
            for scan in scans:
                print(
                    f"  Scan #{scan['scan_id']:<3} | {scan['scan_type']:<12} | "
                    f"status={scan['status']:<9} | files={scan['files_scanned']} | "
                    f"changes={scan['changes_detected']} | started={scan['started_at']}"
                )

    return EXIT_OK


def cmd_resolve(args: argparse.Namespace, config: dict[str, Any]) -> int:
    """Mark all unresolved security alerts for a specific file path as resolved."""
    _, db_path, log_path, _ = _resolve_runtime_paths(args, config)
    db = DatabaseManager(db_path)
    db.initialize_database()

    raw_path = args.path
    normalized = normalize_path(raw_path)

    with AlertManager(
        db=db,
        classifier=_build_classifier(config),
        log_file=log_path,
        print_console=False,
        use_color=not args.no_color,
    ) as manager:
        resolved = manager.resolve_path(normalized)
        # Fallback to raw string if the caller passed a special target like "<system>"
        if resolved == 0 and raw_path != normalized:
            resolved = manager.resolve_path(raw_path)
            matched_target = raw_path
        else:
            matched_target = normalized

    print(f"[OK] Resolved {resolved} alert(s) for: {matched_target}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argparse parser and all FIM subcommands."""
    parser = argparse.ArgumentParser(
        prog="fim",
        description="Python File Integrity Monitor (FIM) — Blue Team Endpoint Detection CLI",
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to JSON configuration file (default: config.json)",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Override SQLite database path from config.json",
    )
    parser.add_argument(
        "--log",
        default=None,
        help="Override rotating audit log path from config.json",
    )
    parser.add_argument(
        "--key-file",
        default=None,
        help="Override HMAC secret key path (default: secrets/fim_hmac.key)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal alert output",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = subparsers.add_parser(
        "init",
        help="Initialize and HMAC-sign a trusted file integrity baseline",
    )
    p_init.add_argument(
        "--target",
        default=None,
        help="Directory to baseline (default: monitored_directory in config.json)",
    )
    p_init.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace an existing trusted baseline",
    )
    p_init.set_defaults(func=cmd_init)

    # verify-baseline
    p_verify = subparsers.add_parser(
        "verify-baseline",
        help="Verify the SQLite baseline against its active HMAC-SHA256 signature",
    )
    p_verify.add_argument(
        "--target",
        default=None,
        help="Optional expected target directory to assert against the signed baseline",
    )
    p_verify.set_defaults(func=cmd_verify_baseline)

    # scan
    p_scan = subparsers.add_parser(
        "scan",
        help="Run an integrity verification scan against the signed baseline",
    )
    p_scan.add_argument(
        "--target",
        default=None,
        help="Directory to scan (default: monitored_directory in config.json)",
    )
    p_scan.add_argument(
        "--notes",
        default=None,
        help="Optional analyst note saved in scan_history",
    )
    p_scan.add_argument(
        "--no-dedup",
        action="store_true",
        help="Log all detected findings even if identical unresolved alerts exist",
    )
    p_scan.add_argument(
        "--skip-hmac-check",
        action="store_true",
        help="Bypass pre-scan HMAC baseline check (debugging only)",
    )
    p_scan.set_defaults(func=cmd_scan)

    # monitor
    p_monitor = subparsers.add_parser(
        "monitor",
        help="Start real-time Watchdog monitoring with live SOC alerting",
    )
    p_monitor.add_argument(
        "--target",
        default=None,
        help="Directory to watch (default: monitored_directory in config.json)",
    )
    p_monitor.add_argument(
        "--debounce",
        type=float,
        default=None,
        help="Override debounce window in seconds",
    )
    p_monitor.add_argument(
        "--reconcile-interval",
        type=float,
        default=None,
        help="Periodic reconciliation scan interval in seconds (0 to disable)",
    )
    p_monitor.add_argument(
        "--no-recursive",
        action="store_true",
        help="Watch only the top-level directory without subdirectories",
    )
    p_monitor.add_argument(
        "--skip-hmac-check",
        action="store_true",
        help="Bypass pre-monitor HMAC baseline check (debugging only)",
    )
    p_monitor.set_defaults(func=cmd_monitor)

    # report
    p_report = subparsers.add_parser(
        "report",
        help="Query logged security alerts and optional scan history from SQLite",
    )
    p_report.add_argument(
        "--severity",
        choices=SEVERITY_LEVELS,
        default=None,
        help="Filter alerts by severity tier",
    )
    p_report.add_argument(
        "--event-type",
        choices=sorted(SCHEMA_EVENT_TYPES),
        default=None,
        help="Filter alerts by event type",
    )
    p_report.add_argument(
        "--unresolved-only",
        action="store_true",
        help="Show only open (unresolved) security alerts",
    )
    p_report.add_argument(
        "--limit",
        type=int,
        default=25,
        help="Maximum number of alerts to display (default: 25)",
    )
    p_report.add_argument(
        "--scans",
        action="store_true",
        help="Include recent scan_history sessions in output",
    )
    p_report.add_argument(
        "--scan-limit",
        type=int,
        default=10,
        help="Maximum scan history entries when --scans is enabled (default: 10)",
    )
    p_report.set_defaults(func=cmd_report)

    # resolve
    p_resolve = subparsers.add_parser(
        "resolve",
        help="Acknowledge and mark unresolved alerts for a file path as resolved",
    )
    p_resolve.add_argument(
        "path",
        help="File path whose unresolved alerts should be marked resolved",
    )
    p_resolve.set_defaults(func=cmd_resolve)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning standardized exit codes (0, 1, or 2)."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] Failed to load config: {exc}", file=sys.stderr)
        return EXIT_ERROR

    return int(args.func(args, config))


if __name__ == "__main__":
    raise SystemExit(main())