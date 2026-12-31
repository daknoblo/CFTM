-- Tunnel logs are kept as patterns, never line by line: equal problems share
-- one row with a count. Text is scrubbed before it gets here.
CREATE TABLE IF NOT EXISTS log_patterns (
    tunnel_id   TEXT    NOT NULL,
    fingerprint TEXT    NOT NULL,
    category    TEXT    NOT NULL DEFAULT '',
    level       TEXT    NOT NULL DEFAULT '',
    event       TEXT    NOT NULL DEFAULT '',
    template    TEXT    NOT NULL DEFAULT '',
    hostname    TEXT    NOT NULL DEFAULT '',
    service     TEXT    NOT NULL DEFAULT '',
    count       INTEGER NOT NULL DEFAULT 0,
    first_seen  INTEGER NOT NULL DEFAULT 0,
    last_seen   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tunnel_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_log_patterns_last_seen ON log_patterns (last_seen);

-- Hourly counts answer "how often lately" without keeping lines.
CREATE TABLE IF NOT EXISTS log_pattern_hours (
    tunnel_id   TEXT    NOT NULL,
    fingerprint TEXT    NOT NULL,
    hour        INTEGER NOT NULL,
    count       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tunnel_id, fingerprint, hour)
);
CREATE INDEX IF NOT EXISTS idx_log_pattern_hours_hour ON log_pattern_hours (hour);

-- When was somebody listening. Everything between two rows was not recorded.
CREATE TABLE IF NOT EXISTS log_sessions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    tunnel_id    TEXT    NOT NULL,
    connector_id TEXT    NOT NULL DEFAULT '',
    started_at   INTEGER NOT NULL,
    ended_at     INTEGER NOT NULL,
    lines        INTEGER NOT NULL DEFAULT 0,
    bursts       INTEGER NOT NULL DEFAULT 0,
    end_reason   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_log_sessions_tunnel_time ON log_sessions (tunnel_id, ended_at);
