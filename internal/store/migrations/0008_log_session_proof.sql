-- Until when a connector is left alone, so that a restart cannot raise the load
-- on cloudflared above its limit.
CREATE TABLE IF NOT EXISTS log_rest (
    connector_id TEXT    PRIMARY KEY,
    until        INTEGER NOT NULL
);

-- confirmed_at is the last moment cloudflared itself was known to be at the
-- other end. Between it and ended_at the stream was open but silent.
ALTER TABLE log_sessions ADD COLUMN confirmed_at INTEGER NOT NULL DEFAULT 0;

-- Sessions from before ended 70 seconds after the last sign of life at the latest.
UPDATE log_sessions SET confirmed_at = MAX(started_at, ended_at - 70);
