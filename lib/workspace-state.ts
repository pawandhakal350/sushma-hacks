import { ensureDatabaseSchema, getDatabasePool, isDatabaseConfigured } from "./database.ts";
import { getState, setWorkspaceState, type State } from "./store.ts";

const BOOTSTRAP_ADMIN_WORKSPACE_ID = "00000000-0000-4000-8000-000000000001";

export async function loadWorkspaceState(workspaceId: string): Promise<State> {
  if (!isDatabaseConfigured()) {
    if (workspaceId === BOOTSTRAP_ADMIN_WORKSPACE_ID) {
      const legacyState = getState("default");
      setWorkspaceState(workspaceId, legacyState);
      return legacyState;
    }
    return getState(workspaceId);
  }
  await ensureDatabaseSchema();
  const pool = getDatabasePool();
  await pool.query(
    "INSERT INTO hx_workspaces (id, display_name) VALUES ($1, 'HUNTERX workspace') ON CONFLICT (id) DO NOTHING",
    [workspaceId],
  );
  const result = await pool.query("SELECT state FROM hx_workspace_state WHERE workspace_id = $1", [workspaceId]);
  let stateLoaded = false;
  if (result.rows[0]?.state && typeof result.rows[0].state === "object") {
    const state = result.rows[0].state as State;
    if (
      typeof state.score === "number" && Array.isArray(state.events) &&
      Array.isArray(state.findings) && Array.isArray(state.rules) &&
      Array.isArray(state.pending) && Array.isArray(state.pendingApprovals) &&
      Array.isArray(state.allowedOnce) && Array.isArray(state.scans)
    ) {
      setWorkspaceState(workspaceId, state);
      stateLoaded = true;
    }
  }
  if (!stateLoaded && workspaceId === BOOTSTRAP_ADMIN_WORKSPACE_ID) {
    const legacyState = getState("default");
    setWorkspaceState(workspaceId, legacyState);
    await pool.query(
      `INSERT INTO hx_workspace_state (workspace_id, state)
       VALUES ($1, $2::jsonb)
       ON CONFLICT (workspace_id) DO UPDATE SET state = EXCLUDED.state, updated_at = now()`,
      [workspaceId, JSON.stringify(legacyState)],
    );
  }
  return getState(workspaceId);
}

export async function saveWorkspaceState(workspaceId: string): Promise<void> {
  if (!isDatabaseConfigured()) return;
  await ensureDatabaseSchema();
  await getDatabasePool().query(
    `INSERT INTO hx_workspace_state (workspace_id, state)
     VALUES ($1, $2::jsonb)
     ON CONFLICT (workspace_id) DO UPDATE SET state = EXCLUDED.state, updated_at = now()`,
    [workspaceId, JSON.stringify(getState(workspaceId))],
  );
}