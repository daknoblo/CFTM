-- One row per AI assessment, including failed ones, with exactly what was sent.
CREATE TABLE IF NOT EXISTS insight_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tunnel_id       TEXT    NOT NULL,
    created_at      INTEGER NOT NULL,
    trigger         TEXT    NOT NULL DEFAULT '',
    model           TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT '',
    error           TEXT    NOT NULL DEFAULT '',
    assessment      TEXT    NOT NULL DEFAULT '',
    recommendations TEXT    NOT NULL DEFAULT '',
    discarded       INTEGER NOT NULL DEFAULT 0,
    payload         TEXT    NOT NULL DEFAULT '',
    digest          TEXT    NOT NULL DEFAULT '',
    log_lines       INTEGER NOT NULL DEFAULT 0,
    log_patterns    INTEGER NOT NULL DEFAULT 0,
    data_since      INTEGER NOT NULL DEFAULT 0,
    coverage        REAL    NOT NULL DEFAULT 0,
    input_tokens    INTEGER NOT NULL DEFAULT 0,
    output_tokens   INTEGER NOT NULL DEFAULT 0,
    cost_micros     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_insight_runs_tunnel ON insight_runs (tunnel_id, id);

-- Spending is kept apart from the runs, so pruning them cannot reset the limit.
CREATE TABLE IF NOT EXISTS insight_spending (
    month       TEXT    PRIMARY KEY,
    runs        INTEGER NOT NULL DEFAULT 0,
    cost_micros INTEGER NOT NULL DEFAULT 0
);
