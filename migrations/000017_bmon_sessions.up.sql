-- bmon becomes a session tool beside shell, lazydocker, btop and tmux. Conventions as in 000001 and 000010: STRICT
-- tables, timestamps in Unix milliseconds, enumerations as CHECKs. Nothing here holds a secret.

-- interactive_sessions.tool allows 'bmon'. SQLite cannot alter a CHECK, so the table is rebuilt in place as in
-- 000010: its rows go to a scratch table, the table is dropped and created again under the same name, and the rows
-- come back. Foreign keys are deferred for the transaction. The table has no index of its own and no table refers
-- to it; every column, constraint and foreign key is kept as 000002 made it.
PRAGMA defer_foreign_keys = ON;
CREATE TABLE interactive_sessions_rebuild AS SELECT * FROM interactive_sessions;
DROP TABLE interactive_sessions;
CREATE TABLE interactive_sessions (
    id          TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL REFERENCES identities (id),
    node_id     TEXT NOT NULL REFERENCES nodes (id),
    tool        TEXT NOT NULL CHECK (tool IN ('shell', 'lazydocker', 'btop', 'bmon', 'tmux')),
    state       TEXT NOT NULL CHECK (state IN ('issued', 'ended', 'abandoned')),
    exit_code   INTEGER,
    end_reason  TEXT CHECK (end_reason IN ('exited', 'launch_failed', 'abandoned')),
    created_at  INTEGER NOT NULL,
    ended_at    INTEGER
) STRICT;
INSERT INTO interactive_sessions (id, identity_id, node_id, tool, state, exit_code, end_reason, created_at, ended_at)
    SELECT id, identity_id, node_id, tool, state, exit_code, end_reason, created_at, ended_at
    FROM interactive_sessions_rebuild;
DROP TABLE interactive_sessions_rebuild;
