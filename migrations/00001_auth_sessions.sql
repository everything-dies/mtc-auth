CREATE TABLE IF NOT EXISTS auth_sessions (
    id text PRIMARY KEY,
    family_id text NOT NULL,
    user_id text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    parent_hash text NOT NULL DEFAULT '',
    data jsonb NOT NULL,
    refresh_token bytea NOT NULL,
    rotated_at timestamptz,
    revoked_at timestamptz,
    revoke_reason text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS auth_sessions_head ON auth_sessions (family_id) WHERE rotated_at IS NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS auth_sessions_parent ON auth_sessions (family_id, parent_hash) WHERE parent_hash <> '';
CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions (user_id);
