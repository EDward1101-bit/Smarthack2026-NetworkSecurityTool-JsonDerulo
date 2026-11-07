"""Local SQLite store for scan history (FR-10) and its privacy rules (NFR-02).

- Location: $NETCHECK_DB, default <repo>/data/history.db (gitignored).
- MAC addresses are never stored in clear: only the masked form (for display)
  and an HMAC-SHA256 with a random local salt (to recognise the same device).
- The salt lives in a file next to the DB (<db>.salt), never in the repo or env.
- delete_all() removes the DB and the salt: one-click "delete my history".

":memory:" gives a throwaway DB with a throwaway salt (tests).
"""
import hashlib
import hmac
import os
import secrets
import sqlite3

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(REPO_ROOT, "data", "history.db")
MEMORY = ":memory:"

SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL UNIQUE                -- e.g. "192.168.1.0/24" or a user label
);

-- One row per real-world device; survives IP / MAC / hostname changes.
CREATE TABLE IF NOT EXISTS devices (
    id          INTEGER PRIMARY KEY,
    network_id  INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    vendor      TEXT NOT NULL DEFAULT ''
);

-- Every identifier ever seen for a device.
CREATE TABLE IF NOT EXISTS device_identifiers (
    device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('mac_hash', 'hostname', 'ip')),
    value       TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (device_id, kind, value)
);

CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY,
    network_id   INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    scanned_at   TEXT NOT NULL,               -- nmap start time (import time if missing)
    imported_at  TEXT NOT NULL,
    source_file  TEXT NOT NULL,               -- base name only
    file_sha256  TEXT NOT NULL UNIQUE,        -- same file imported twice -> same scan
    score        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_hosts (
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    device_id     INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip            TEXT NOT NULL,
    mac_masked    TEXT NOT NULL,
    vendor        TEXT NOT NULL,
    hostname      TEXT NOT NULL,
    match_score   INTEGER,                    -- NULL = new device
    match_reason  TEXT NOT NULL,
    PRIMARY KEY (scan_id, device_id)
);

CREATE TABLE IF NOT EXISTS scan_ports (
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    protocol   TEXT NOT NULL,
    number     INTEGER NOT NULL,
    service    TEXT NOT NULL,
    product    TEXT NOT NULL,
    version    TEXT NOT NULL,
    PRIMARY KEY (scan_id, device_id, protocol, number)
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id         INTEGER PRIMARY KEY,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip         TEXT NOT NULL,
    port       INTEGER,                       -- NULL for UNKNOWN_DEVICE
    code       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    points     INTEGER NOT NULL,
    evidence   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_network ON scans(network_id, scanned_at);
CREATE INDEX IF NOT EXISTS idx_devices_network ON devices(network_id);
"""


def default_path():
    return os.environ.get("NETCHECK_DB") or DEFAULT_DB


def salt_path(db_path):
    return db_path + ".salt"


def _load_salt(db_path):
    if db_path == MEMORY:
        return secrets.token_bytes(32)
    path = salt_path(db_path)
    if os.path.exists(path):
        with open(path, "rb") as f:
            salt = f.read()
        if len(salt) >= 16:
            return salt
    salt = secrets.token_bytes(32)
    # 0o600: readable only by the current user (where the OS supports it).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(salt)
    return salt


class HistoryStore:
    """Open connection + salt. Use as a context manager or call close()."""

    def __init__(self, path=None):
        self.path = path or default_path()
        if self.path != MEMORY:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self._salt = _load_salt(self.path)

    def hash_mac(self, mac):
        norm = (mac or "").strip().upper().replace("-", ":")
        if not norm:
            return ""
        return hmac.new(self._salt, norm.encode(), hashlib.sha256).hexdigest()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def delete_all(path=None):
    """Delete the history DB and its salt. Returns the list of removed files."""
    path = path or default_path()
    if path == MEMORY:
        return []
    removed = []
    for p in (path, path + "-journal", path + "-wal", path + "-shm", salt_path(path)):
        if os.path.exists(p):
            os.remove(p)
            removed.append(p)
    return removed
