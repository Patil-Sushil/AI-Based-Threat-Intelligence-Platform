-- Database schema for Aegis ThreatIntel Platform

CREATE TABLE IF NOT EXISTS threats (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    assigned_to TEXT,
    description TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    tactics TEXT NOT NULL, -- JSON string or comma-separated
    details TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id TEXT,
    type TEXT NOT NULL, -- 'ip', 'domain', 'hash'
    value TEXT NOT NULL,
    FOREIGN KEY(threat_id) REFERENCES threats(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS feeds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    rate TEXT NOT NULL,
    uptime TEXT NOT NULL,
    last_sync TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlation_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    trigger_condition TEXT NOT NULL,
    action TEXT NOT NULL,
    enabled INTEGER DEFAULT 1 -- 0 for false, 1 for true
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    ip TEXT NOT NULL,
    os TEXT NOT NULL,
    user TEXT NOT NULL,
    status TEXT NOT NULL, -- 'Healthy', 'Vulnerable', 'Compromised', 'Isolated'
    risk_score INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS security_gaps (
    cve TEXT PRIMARY KEY,
    system TEXT NOT NULL,
    cvss REAL NOT NULL,
    status TEXT NOT NULL, -- 'Vulnerable', 'Patched'
    fix TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    type TEXT NOT NULL, -- 'Daily', 'Weekly', 'Monthly'
    name TEXT NOT NULL,
    status TEXT NOT NULL, -- 'Generated', 'Archived'
    summary TEXT NOT NULL
);
