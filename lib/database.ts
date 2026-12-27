import { Pool, type PoolClient, type QueryResult, type QueryResultRow } from "pg";
import { SQL as INITIAL_SCHEMA, VERSION as INITIAL_VERSION } from "./migrations/001-initial.ts";

type DatabasePool = {
  query: <Row extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: unknown[],
  ) => Promise<QueryResult<Row>>;
  connect: () => Promise<PoolClient>;
  end?: () => Promise<void>;
};

const globalDatabase = globalThis as typeof globalThis & {
  __hunterxDatabasePool?: DatabasePool;
  __hunterxDatabaseSchema?: Promise<void>;
};

export function isDatabaseConfigured(): boolean {
  return Boolean(process.env.DATABASE_URL);
}

export function setDatabasePoolForTests(pool: DatabasePool): void {
  globalDatabase.__hunterxDatabasePool = pool;
  globalDatabase.__hunterxDatabaseSchema = undefined;
}

export function getDatabasePool(): DatabasePool {
  if (globalDatabase.__hunterxDatabasePool) return globalDatabase.__hunterxDatabasePool;
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) throw new Error("Database is not configured.");

  const pool = new Pool({
    connectionString,
    max: 10,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30_000,
  });
  globalDatabase.__hunterxDatabasePool = pool;
  return pool;
}

export async function ensureDatabaseSchema(): Promise<void> {
  if (!globalDatabase.__hunterxDatabaseSchema) {
    globalDatabase.__hunterxDatabaseSchema = (async () => {
      const pool = getDatabasePool();
      await pool.query(`CREATE TABLE IF NOT EXISTS hx_schema_migrations (
        version text PRIMARY KEY,
        applied_at timestamptz NOT NULL DEFAULT now()
      )`);
      const applied = await pool.query("SELECT version FROM hx_schema_migrations WHERE version = $1", [INITIAL_VERSION]);
      if (applied.rowCount) return;

      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query(INITIAL_SCHEMA);
        await client.query("INSERT INTO hx_schema_migrations (version) VALUES ($1)", [INITIAL_VERSION]);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        const migrationExists = await pool.query(
          "SELECT version FROM hx_schema_migrations WHERE version = $1",
          [INITIAL_VERSION],
        );
        if (!migrationExists.rowCount) throw error;
      } finally {
        client.release();
      }
    })().catch((error: unknown) => {
      globalDatabase.__hunterxDatabaseSchema = undefined;
      throw error;
    });
  }
  await globalDatabase.__hunterxDatabaseSchema;
}