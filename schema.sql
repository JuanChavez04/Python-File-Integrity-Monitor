-- Enforce foreign key constraints (disabled by default in SQLite)
PRAGMA foreign_keys = ON;

-- Stores the current trusted integrity baseline for each protected file
CREATE TABLE IF NOT EXISTS monitored_files (
    file_id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL UNIQUE,                                   -- Canonical path; UNIQUE prevents duplicate baseline entries
    file_hash TEXT NOT NULL CHECK (length(file_hash) IN (64, 96, 128)), -- Valid hex lengths for SHA-256 (64), SHA-384 (96), SHA-512 (128)
    hash_algorithm TEXT NOT NULL DEFAULT 'sha256'
        CHECK (hash_algorithm IN ('sha256', 'sha384', 'sha512')),      -- Block weak algorithms (MD5/SHA-1) at the database layer
    file_size INTEGER NOT NULL CHECK (file_size >= 0),                -- Size in bytes; cannot be negative
    last_modified TEXT NOT NULL,                                      -- File mtime stored in UTC ISO-8601 format
    permissions TEXT NOT NULL,                                        -- Octal permission bits (e.g., '0644')
    baseline_created_at TEXT NOT NULL,                                -- UTC timestamp when the file was first baselined
    baseline_updated_at TEXT NOT NULL                                 -- UTC timestamp of the latest authorized baseline update
);

-- Records every initialization, manual scan, periodic scan, and monitoring session
CREATE TABLE IF NOT EXISTS scan_history (
    scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type TEXT NOT NULL CHECK (
        scan_type IN (
            'INIT',
            'MANUAL_SCAN',
            'PERIODIC_SCAN',
            'RECONCILIATION',
            'REALTIME_MONITOR',
            'BASELINE_UPDATE'
        )
    ),
    target_directory TEXT NOT NULL,                                   -- Root directory targeted by the scan
    started_at TEXT NOT NULL,                                         -- UTC start time
    completed_at TEXT,                                                -- NULL while the scan is still running
    files_scanned INTEGER NOT NULL DEFAULT 0 CHECK (files_scanned >= 0),
    changes_detected INTEGER NOT NULL DEFAULT 0 CHECK (changes_detected >= 0),
    status TEXT NOT NULL DEFAULT 'RUNNING'
        CHECK (status IN ('RUNNING', 'COMPLETED', 'FAILED')),
    notes TEXT                                                        -- Optional context or error details
);

-- Immutable forensic log of all detected file changes and security alerts
CREATE TABLE IF NOT EXISTS security_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,                                                  -- Links event to a scan session (nullable for standalone events)
    file_id INTEGER,                                                  -- Links event to a baseline record (nullable for new/deleted files)
    timestamp TEXT NOT NULL,                                          -- UTC ISO-8601 timestamp for SOC timeline correlation
    file_path TEXT NOT NULL,                                          -- Stored directly so forensic history survives baseline deletions
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'MODIFIED',
            'ADDED',
            'DELETED',
            'RENAMED',
            'BASELINE_TAMPERED',
            'BASELINE_INITIALIZED',
            'BASELINE_UPDATED',
            'MONITOR_STARTED',
            'MONITOR_STOPPED',
            'ERROR'
        )
    ),
    severity TEXT NOT NULL CHECK (
        severity IN ('INFO', 'LOW', 'WARNING', 'HIGH', 'CRITICAL')    -- Standardized SOC triage severity tiers
    ),
    original_hash TEXT,                                               -- Trusted baseline hash before change (NULL for newly added files)
    current_hash TEXT,                                                -- Observed hash on disk (NULL for deleted files)
    description TEXT NOT NULL,                                        -- Human-readable alert summary
    resolved INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1)),   -- 0 = active unresolved alert, 1 = acknowledged/resolved

    -- ON DELETE SET NULL preserves historical alerts even if a baseline file or scan row is later removed
    FOREIGN KEY (scan_id) REFERENCES scan_history(scan_id) ON DELETE SET NULL,
    FOREIGN KEY (file_id) REFERENCES monitored_files(file_id) ON DELETE SET NULL
);

-- Stores HMAC-SHA256 signatures authenticating the trusted baseline (Phase 8); never stores the secret key
CREATE TABLE IF NOT EXISTS baseline_integrity (
    integrity_id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_directory TEXT NOT NULL,                                   -- Directory covered by this signed baseline
    hmac_signature TEXT NOT NULL CHECK (length(hmac_signature) = 64), -- 256-bit HMAC-SHA256 hex digest (always 64 chars)
    hash_algorithm TEXT NOT NULL DEFAULT 'hmac-sha256',
    record_count INTEGER NOT NULL CHECK (record_count >= 0),          -- Number of baseline files signed
    signed_at TEXT NOT NULL,                                          -- UTC timestamp of signing
    key_hint TEXT,                                                    -- Non-sensitive label identifying which key signed it (never the key itself)
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))  -- 1 = current active signature, 0 = retired historical signature
);

-- Speeds up hash lookups when matching deleted + added files to detect offline renames
CREATE INDEX IF NOT EXISTS idx_monitored_files_hash
    ON monitored_files(file_hash);

-- Optimizes Phase 10 SOC queries filtering by date range, severity, or alert category
CREATE INDEX IF NOT EXISTS idx_security_events_timestamp
    ON security_events(timestamp);

CREATE INDEX IF NOT EXISTS idx_security_events_severity
    ON security_events(severity);

CREATE INDEX IF NOT EXISTS idx_security_events_type
    ON security_events(event_type);

-- Speeds up duplicate-alert checks for unresolved events on the same file
CREATE INDEX IF NOT EXISTS idx_security_events_path_resolved
    ON security_events(file_path, event_type, resolved);

-- Speeds up joins between security_events and scan_history
CREATE INDEX IF NOT EXISTS idx_security_events_scan_id
    ON security_events(scan_id);

-- Speeds up chronological lookups of past scan runs
CREATE INDEX IF NOT EXISTS idx_scan_history_started_at
    ON scan_history(started_at);