-- Requests to the model per day (UTC), counted apart from the assessments so that
-- pruning those cannot reset the limit. insight_spending is no longer used.
CREATE TABLE IF NOT EXISTS insight_days (
    day  TEXT    PRIMARY KEY,
    runs INTEGER NOT NULL DEFAULT 0
);

-- The log messages an assessment was told about, so that others are not taken for
-- judged. Fingerprints, separated by spaces.
ALTER TABLE insight_runs ADD COLUMN judged TEXT NOT NULL DEFAULT '';
