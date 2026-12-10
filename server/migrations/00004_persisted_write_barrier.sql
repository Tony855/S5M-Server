-- Persistent, cross-instance write-barrier state.
-- Business write transactions must acquire FOR SHARE on this singleton row
-- before their first mutation and hold it until commit/rollback. A freeze
-- transition takes FOR UPDATE, so it waits for every admitted writer to drain.
CREATE TABLE IF NOT EXISTS migration_write_barrier (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton = TRUE),
    state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'frozen', 'maintenance')),
    generation BIGINT NOT NULL DEFAULT 1 CHECK (generation > 0),
    reason TEXT NOT NULL DEFAULT '',
    target_writes_started BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO migration_write_barrier(singleton, state, generation, reason)
VALUES (TRUE, 'open', 1, '')
ON CONFLICT (singleton) DO NOTHING;
