export const VERSION = "001-initial";

export const SQL = `
  CREATE TABLE IF NOT EXISTS hx_workspaces (
    id uuid PRIMARY KEY,
    display_name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  );

  CREATE TABLE IF NOT EXISTS hx_users (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL UNIQUE REFERENCES hx_workspaces(id) ON DELETE CASCADE,
    email text NOT NULL UNIQUE,
    display_name text NOT NULL,
    password_hash text NOT NULL,
    email_verified_at timestamptz,
    verification_token_hash text,
    verification_expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE INDEX IF NOT EXISTS hx_users_workspace_id_idx ON hx_users(workspace_id);

  CREATE TABLE IF NOT EXISTS hx_password_resets (
    token_hash text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES hx_users(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE INDEX IF NOT EXISTS hx_password_resets_user_id_idx ON hx_password_resets(user_id);

  CREATE TABLE IF NOT EXISTS hx_workspace_state (
    workspace_id uuid PRIMARY KEY REFERENCES hx_workspaces(id) ON DELETE CASCADE,
    state jsonb NOT NULL,
    revision bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now()
  );

  CREATE TABLE IF NOT EXISTS hx_action_requests (
    workspace_id uuid NOT NULL REFERENCES hx_workspaces(id) ON DELETE CASCADE,
    idempotency_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, idempotency_key)
  );
  CREATE INDEX IF NOT EXISTS hx_action_requests_created_at_idx ON hx_action_requests(created_at);
`;