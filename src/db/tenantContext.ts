import type { DbClient, DbPool } from '../stores/types.ts';

/**
 * Runs a callback inside a PostgreSQL transaction with `app.current_tenant_id`
 * scoped strictly to that transaction via `set_tenant_context($1::uuid)`
 * (which uses `set_config(..., true)` / `SET LOCAL` semantics).
 *
 * When the transaction commits or rolls back and the connection returns to the
 * pool, PostgreSQL automatically clears the tenant context so subsequent
 * requests can never inherit a previous tenant's ID.
 */
export async function withTenantTransaction<T>(
  pool: DbPool,
  tenantId: string,
  fn: (client: DbClient) => Promise<T>,
): Promise<T> {
  if (!tenantId) {
    throw new Error('tenantId is required to open a tenant-scoped transaction.');
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT set_tenant_context($1::uuid)', [tenantId]);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback errors so the original failure is preserved
    }
    throw err;
  } finally {
    client.release();
  }
}
