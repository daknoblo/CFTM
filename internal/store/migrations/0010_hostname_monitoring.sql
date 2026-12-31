-- Hostnames somebody switched off, one row per period. The open row (ended_at 0)
-- is the current state, closed ones explain gaps in the history. The key is the
-- hostname alone, so moving it to another tunnel or rule changes nothing.
CREATE TABLE IF NOT EXISTS hostname_monitoring (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname      TEXT    NOT NULL,
    state         TEXT    NOT NULL,
    note          TEXT    NOT NULL DEFAULT '',
    started_at    INTEGER NOT NULL,
    resume_at     INTEGER NOT NULL DEFAULT 0,
    ended_at      INTEGER NOT NULL DEFAULT 0,
    missing_since INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hostname_monitoring_open
    ON hostname_monitoring (hostname) WHERE ended_at = 0;
