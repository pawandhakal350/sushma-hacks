import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from "node:crypto";
import argon2 from "argon2";
import { ensureDatabaseSchema, getDatabasePool } from "./database.ts";

export type Account = {
  id: string;
  workspaceId: string;
  email: string;
  displayName: string;
  passwordHash: string;
  emailVerified: boolean;
};

const SCRYPT_COST = 16_384;

function derivePassword(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 64, { N: SCRYPT_COST, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }, (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
}

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
  });
}

export async function verifyPassword(password: string, encoded: string): Promise<boolean> {
  if (encoded.startsWith("$argon2id$")) {
    try {
      return await argon2.verify(encoded, password, { type: argon2.argon2id });
    } catch {
      return false;
    }
  }
  const match = encoded.match(/^scrypt\$([a-f\d]{32})\$([a-f\d]{128})$/i);
  if (!match) return false;
  const expected = Buffer.from(match[2], "hex");
  const actual = await derivePassword(password, Buffer.from(match[1], "hex"));
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function updateAccountPasswordHash(accountId: string, passwordHash: string): Promise<void> {
  await ensureDatabaseSchema();
  await getDatabasePool().query("UPDATE hx_users SET password_hash = $1 WHERE id = $2", [passwordHash, accountId]);
}

export function hashOneTimeToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function createOneTimeToken(): string {
  return randomBytes(32).toString("base64url");
}

function mapAccount(row: Record<string, unknown>): Account {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    email: String(row.email),
    displayName: String(row.display_name),
    passwordHash: String(row.password_hash),
    emailVerified: row.email_verified_at !== null,
  };
}

export async function createAccount(input: {
  email: string;
  displayName: string;
  password: string;
}): Promise<{ account: Account; verificationToken: string }> {
  await ensureDatabaseSchema();
  const pool = getDatabasePool();
  const client = await pool.connect();
  const userId = randomUUID();
  const workspaceId = randomUUID();
  const verificationToken = createOneTimeToken();
  const passwordHash = await hashPassword(input.password);

  try {
    await client.query("BEGIN");
    await client.query(
      "INSERT INTO hx_workspaces (id, display_name) VALUES ($1, $2)",
      [workspaceId, `${input.displayName}'s workspace`],
    );
    const result = await client.query(
      `INSERT INTO hx_users
         (id, workspace_id, email, display_name, password_hash, verification_token_hash, verification_expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, now() + interval '30 minutes')
       RETURNING id, workspace_id, email, display_name, password_hash, email_verified_at`,
      [userId, workspaceId, input.email, input.displayName, passwordHash, hashOneTimeToken(verificationToken)],
    );
    await client.query("COMMIT");
    return { account: mapAccount(result.rows[0]), verificationToken };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function findAccountByEmail(email: string): Promise<Account | null> {
  await ensureDatabaseSchema();
  const result = await getDatabasePool().query(
    `SELECT id, workspace_id, email, display_name, password_hash, email_verified_at
     FROM hx_users WHERE email = $1`,
    [email],
  );
  return result.rows[0] ? mapAccount(result.rows[0]) : null;
}

export async function verifyAccountEmail(token: string): Promise<boolean> {
  await ensureDatabaseSchema();
  const result = await getDatabasePool().query(
    `UPDATE hx_users
     SET email_verified_at = now(), verification_token_hash = NULL, verification_expires_at = NULL
     WHERE verification_token_hash = $1 AND verification_expires_at > now()
     RETURNING id`,
    [hashOneTimeToken(token)],
  );
  return result.rowCount === 1;
}

export async function deleteUnverifiedAccount(accountId: string): Promise<void> {
  await ensureDatabaseSchema();
  await getDatabasePool().query(
    `DELETE FROM hx_workspaces
     WHERE id = (SELECT workspace_id FROM hx_users WHERE id = $1 AND email_verified_at IS NULL)`,
    [accountId],
  );
}

export async function createPasswordReset(email: string): Promise<string | null> {
  await ensureDatabaseSchema();
  const pool = getDatabasePool();
  const token = createOneTimeToken();
  const tokenHash = hashOneTimeToken(token);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const account = await client.query("SELECT id, email_verified_at FROM hx_users WHERE email = $1 FOR UPDATE", [email]);
    if (!account.rows[0] || account.rows[0].email_verified_at === null) {
      await client.query("ROLLBACK");
      return null;
    }
    await client.query("DELETE FROM hx_password_resets WHERE user_id = $1", [account.rows[0].id]);
    await client.query(
      "INSERT INTO hx_password_resets (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '30 minutes')",
      [tokenHash, account.rows[0].id],
    );
    await client.query("COMMIT");
    return token;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function deletePasswordReset(token: string): Promise<void> {
  await ensureDatabaseSchema();
  await getDatabasePool().query("DELETE FROM hx_password_resets WHERE token_hash = $1", [hashOneTimeToken(token)]);
}

export async function resetPassword(token: string, password: string): Promise<boolean> {
  await ensureDatabaseSchema();
  const pool = getDatabasePool();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const reset = await client.query(
      `SELECT user_id FROM hx_password_resets
       WHERE token_hash = $1 AND expires_at > now() FOR UPDATE`,
      [hashOneTimeToken(token)],
    );
    if (!reset.rows[0]) {
      await client.query("ROLLBACK");
      return false;
    }
    await client.query("UPDATE hx_users SET password_hash = $1 WHERE id = $2", [await hashPassword(password), reset.rows[0].user_id]);
    await client.query("DELETE FROM hx_password_resets WHERE user_id = $1", [reset.rows[0].user_id]);
    await client.query("COMMIT");
    return true;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}