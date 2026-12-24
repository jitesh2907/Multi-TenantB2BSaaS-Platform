import type { MembershipRole } from '../auth/jwt.ts';
import { withTenantTransaction } from '../db/tenantContext.ts';
import {
  RepositoryConflictError,
  RepositoryValidationError,
} from './inMemoryStores.ts';
import type {
  ApiKeyRecord,
  ApiKeyRepository,
  AuditLogFilter,
  AuditLogRecord,
  AuditLogRepository,
  AuthRepository,
  AuthenticatedApiKey,
  BillingRepository,
  CreateAccountInput,
  CreateAuditLogInput,
  CreateTenantWithOwnerInput,
  DbPool,
  InvitationPreview,
  InvitationRecord,
  InvitationRepository,
  InvitationRole,
  MembershipRecord,
  MembershipWithTenant,
  PlanRecord,
  ProjectRecord,
  ProjectRepository,
  SubscriptionStatus,
  TenantMemberSummary,
  TenantPlan,
  TenantRecord,
  UsageRecord,
  UsageRepository,
  UsageUpsertEntry,
  UserRecord,
  WebhookEventRecord,
} from './types.ts';

export class PostgresAuthRepository implements AuthRepository {
  private readonly pool: DbPool;

  constructor(pool: DbPool) {
    this.pool = pool;
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const normalized = email.trim().toLowerCase();
    const res = await this.pool.query<UserRecord>(
      `SELECT id, email, password_hash, full_name, created_at
       FROM users
       WHERE LOWER(email) = $1
       LIMIT 1`,
      [normalized],
    );
    return res.rows[0] ?? null;
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    const res = await this.pool.query<UserRecord>(
      `SELECT id, email, password_hash, full_name, created_at
       FROM users
       WHERE id = $1::uuid
       LIMIT 1`,
      [userId],
    );
    return res.rows[0] ?? null;
  }

  async createAccountWithTenant(input: CreateAccountInput): Promise<{
    user: UserRecord;
    tenant: TenantRecord;
    membership: MembershipRecord;
  }> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const userRes = await client.query<UserRecord>(
        `INSERT INTO users (email, password_hash, full_name)
         VALUES ($1, $2, $3)
         RETURNING id, email, password_hash, full_name, created_at`,
        [input.email.trim().toLowerCase(), input.passwordHash, input.fullName.trim()],
      );
      const user = userRes.rows[0];

      const tenantRes = await client.query<TenantRecord>(
        `INSERT INTO tenants (name, slug)
         VALUES ($1, $2)
         RETURNING id, name, slug, plan, plan_id, stripe_customer_id,
                   stripe_subscription_id, subscription_status,
                   current_period_end, cancel_at_period_end, past_due_since, created_at`,
        [input.tenantName.trim(), input.tenantSlug.trim().toLowerCase()],
      );
      const tenant = tenantRes.rows[0];

      const membershipRes = await client.query<MembershipRecord>(
        `INSERT INTO memberships (user_id, tenant_id, role)
         VALUES ($1::uuid, $2::uuid, 'owner')
         RETURNING id, user_id, tenant_id, role, joined_at`,
        [user.id, tenant.id],
      );
      const membership = membershipRes.rows[0];

      await client.query('COMMIT');
      return { user, tenant, membership };
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original error
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async createTenantWithOwner(input: CreateTenantWithOwnerInput): Promise<{
    tenant: TenantRecord;
    membership: MembershipRecord;
  }> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const tenantRes = await client.query<TenantRecord>(
        `INSERT INTO tenants (name, slug)
         VALUES ($1, $2)
         RETURNING id, name, slug, plan, plan_id, stripe_customer_id,
                   stripe_subscription_id, subscription_status,
                   current_period_end, cancel_at_period_end, past_due_since, created_at`,
        [input.name.trim(), input.slug.trim().toLowerCase()],
      );
      const tenant = tenantRes.rows[0];

      const membershipRes = await client.query<MembershipRecord>(
        `INSERT INTO memberships (user_id, tenant_id, role)
         VALUES ($1::uuid, $2::uuid, 'owner')
         RETURNING id, user_id, tenant_id, role, joined_at`,
        [input.userId, tenant.id],
      );
      const membership = membershipRes.rows[0];

      await client.query('COMMIT');
      return { tenant, membership };
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original error
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async findDefaultMembership(userId: string): Promise<MembershipWithTenant | null> {
    const res = await this.pool.query<MembershipWithTenant>(
      `SELECT m.user_id,
              m.tenant_id,
              t.name AS tenant_name,
              t.slug AS tenant_slug,
              m.role
       FROM memberships m
       JOIN tenants t ON t.id = m.tenant_id
       WHERE m.user_id = $1::uuid
       ORDER BY m.joined_at ASC
       LIMIT 1`,
      [userId],
    );
    return res.rows[0] ?? null;
  }

  async findMembership(userId: string, tenantId: string): Promise<MembershipWithTenant | null> {
    const res = await this.pool.query<MembershipWithTenant>(
      `SELECT m.user_id,
              m.tenant_id,
              t.name AS tenant_name,
              t.slug AS tenant_slug,
              m.role
       FROM memberships m
       JOIN tenants t ON t.id = m.tenant_id
       WHERE m.user_id = $1::uuid
         AND m.tenant_id = $2::uuid
       LIMIT 1`,
      [userId, tenantId],
    );
    return res.rows[0] ?? null;
  }

  async findMembershipById(
    tenantId: string,
    membershipId: string,
  ): Promise<MembershipRecord | null> {
    const res = await this.pool.query<MembershipRecord>(
      `SELECT id, user_id, tenant_id, role, joined_at
       FROM memberships
       WHERE tenant_id = $1::uuid
         AND id = $2::uuid
       LIMIT 1`,
      [tenantId, membershipId],
    );
    return res.rows[0] ?? null;
  }

  async listMemberships(userId: string): Promise<MembershipWithTenant[]> {
    const res = await this.pool.query<MembershipWithTenant>(
      `SELECT m.user_id,
              m.tenant_id,
              t.name AS tenant_name,
              t.slug AS tenant_slug,
              m.role
       FROM memberships m
       JOIN tenants t ON t.id = m.tenant_id
       WHERE m.user_id = $1::uuid
       ORDER BY m.joined_at ASC`,
      [userId],
    );
    return res.rows;
  }

  async listTenantMembers(tenantId: string): Promise<TenantMemberSummary[]> {
    const res = await this.pool.query<TenantMemberSummary>(
      `SELECT m.id,
              m.user_id,
              u.email,
              u.full_name,
              m.role,
              m.joined_at
       FROM memberships m
       JOIN users u ON u.id = m.user_id
       WHERE m.tenant_id = $1::uuid
       ORDER BY m.joined_at ASC`,
      [tenantId],
    );
    return res.rows;
  }

  async updateMemberRole(
    tenantId: string,
    userId: string,
    nextRole: MembershipRole,
  ): Promise<MembershipRecord | null> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Lock all owner rows in this org to prevent concurrent demotions
      const ownersRes = await client.query<{ user_id: string }>(
        `SELECT user_id
         FROM memberships
         WHERE tenant_id = $1::uuid AND role = 'owner'
         FOR UPDATE`,
        [tenantId],
      );

      const targetRes = await client.query<MembershipRecord>(
        `SELECT id, user_id, tenant_id, role, joined_at
         FROM memberships
         WHERE tenant_id = $1::uuid AND user_id = $2::uuid
         FOR UPDATE`,
        [tenantId, userId],
      );
      const target = targetRes.rows[0];
      if (!target) {
        await client.query('ROLLBACK');
        return null;
      }

      if (target.role === 'owner' && nextRole !== 'owner' && ownersRes.rows.length <= 1) {
        throw new RepositoryConflictError(
          'Cannot demote the sole owner. Transfer ownership to another member first.',
        );
      }

      const updated = await client.query<MembershipRecord>(
        `UPDATE memberships
         SET role = $3
         WHERE tenant_id = $1::uuid AND user_id = $2::uuid
         RETURNING id, user_id, tenant_id, role, joined_at`,
        [tenantId, userId, nextRole],
      );

      await client.query('COMMIT');
      return updated.rows[0] ?? null;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original error
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async removeMember(tenantId: string, userId: string): Promise<boolean> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const ownersRes = await client.query<{ user_id: string }>(
        `SELECT user_id
         FROM memberships
         WHERE tenant_id = $1::uuid AND role = 'owner'
         FOR UPDATE`,
        [tenantId],
      );

      const targetRes = await client.query<MembershipRecord>(
        `SELECT id, user_id, tenant_id, role, joined_at
         FROM memberships
         WHERE tenant_id = $1::uuid AND user_id = $2::uuid
         FOR UPDATE`,
        [tenantId, userId],
      );
      const target = targetRes.rows[0];
      if (!target) {
        await client.query('ROLLBACK');
        return false;
      }

      if (target.role === 'owner' && ownersRes.rows.length <= 1) {
        throw new RepositoryConflictError(
          'Cannot remove or leave as the sole owner. Transfer ownership to another member first.',
        );
      }

      await client.query(
        `DELETE FROM memberships
         WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
        [tenantId, userId],
      );

      await client.query('COMMIT');
      return true;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original error
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async transferOwnership(
    tenantId: string,
    currentOwnerId: string,
    targetUserId: string,
  ): Promise<{ previousOwner: MembershipRecord; newOwner: MembershipRecord } | null> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const newOwnerRes = await client.query<MembershipRecord>(
        `UPDATE memberships
         SET role = 'owner'
         WHERE tenant_id = $1::uuid AND user_id = $2::uuid
         RETURNING id, user_id, tenant_id, role, joined_at`,
        [tenantId, targetUserId],
      );
      const newOwner = newOwnerRes.rows[0];
      if (!newOwner) {
        await client.query('ROLLBACK');
        return null;
      }

      const prevOwnerRes = await client.query<MembershipRecord>(
        `UPDATE memberships
         SET role = 'admin'
         WHERE tenant_id = $1::uuid AND user_id = $2::uuid AND role = 'owner'
         RETURNING id, user_id, tenant_id, role, joined_at`,
        [tenantId, currentOwnerId],
      );
      const previousOwner = prevOwnerRes.rows[0];
      if (!previousOwner) {
        await client.query('ROLLBACK');
        return null;
      }

      await client.query('COMMIT');
      return { previousOwner, newOwner };
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original error
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async deleteTenant(tenantId: string): Promise<boolean> {
    const res = await this.pool.query<{ id: string }>(
      `DELETE FROM tenants WHERE id = $1::uuid RETURNING id`,
      [tenantId],
    );
    return (res.rowCount ?? res.rows.length) > 0;
  }

  async findTenantPlan(tenantId: string): Promise<TenantPlan> {
    const res = await this.pool.query<{ plan: TenantPlan }>(
      `SELECT plan FROM tenants WHERE id = $1::uuid LIMIT 1`,
      [tenantId],
    );
    return res.rows[0]?.plan ?? 'free';
  }

  async updateTenantPlan(tenantId: string, plan: TenantPlan): Promise<boolean> {
    const res = await this.pool.query<{ id: string }>(
      `UPDATE tenants SET plan = $2 WHERE id = $1::uuid RETURNING id`,
      [tenantId, plan],
    );
    return (res.rowCount ?? res.rows.length) > 0;
  }
}

export class PostgresProjectRepository implements ProjectRepository {
  private readonly pool: DbPool;

  constructor(pool: DbPool) {
    this.pool = pool;
  }

  async listProjects(tenantId: string): Promise<ProjectRecord[]> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      // No WHERE tenant_id = ... clause: PostgreSQL RLS enforces tenant isolation
      const res = await client.query<ProjectRecord>(
        `SELECT id, tenant_id, name, description, created_by, created_at
         FROM projects
         ORDER BY created_at DESC`,
      );
      return res.rows;
    });
  }

  async getProjectById(tenantId: string, projectId: string): Promise<ProjectRecord | null> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      // No WHERE tenant_id = ... clause: PostgreSQL RLS hides rows of other tenants
      const res = await client.query<ProjectRecord>(
        `SELECT id, tenant_id, name, description, created_by, created_at
         FROM projects
         WHERE id = $1::uuid
         LIMIT 1`,
        [projectId],
      );
      return res.rows[0] ?? null;
    });
  }

  async createProject(input: {
    tenantId: string;
    name: string;
    description: string | null;
    createdBy: string;
  }): Promise<ProjectRecord> {
    return withTenantTransaction(this.pool, input.tenantId, async (client) => {
      const res = await client.query<ProjectRecord>(
        `INSERT INTO projects (tenant_id, name, description, created_by)
         VALUES ($1::uuid, $2, $3, $4::uuid)
         RETURNING id, tenant_id, name, description, created_by, created_at`,
        [input.tenantId, input.name.trim(), input.description, input.createdBy],
      );
      return res.rows[0];
    });
  }

  async updateProjectById(
    tenantId: string,
    projectId: string,
    patch: { name?: string; description?: string | null },
  ): Promise<ProjectRecord | null> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<ProjectRecord>(
        `UPDATE projects
         SET name = COALESCE($2, name),
             description = CASE WHEN $3::boolean THEN $4 ELSE description END
         WHERE id = $1::uuid
         RETURNING id, tenant_id, name, description, created_by, created_at`,
        [
          projectId,
          patch.name !== undefined ? patch.name.trim() : null,
          patch.description !== undefined,
          patch.description ?? null,
        ],
      );
      return res.rows[0] ?? null;
    });
  }

  async deleteProjectById(tenantId: string, projectId: string): Promise<boolean> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      // No WHERE tenant_id = ... clause: PostgreSQL RLS prevents cross-tenant deletion
      const res = await client.query<{ id: string }>(
        `DELETE FROM projects
         WHERE id = $1::uuid
         RETURNING id`,
        [projectId],
      );
      return (res.rowCount ?? res.rows.length) > 0;
    });
  }
}

export class PostgresInvitationRepository implements InvitationRepository {
  private readonly pool: DbPool;

  constructor(pool: DbPool) {
    this.pool = pool;
  }

  async createInvitation(input: {
    tenantId: string;
    email: string;
    role: InvitationRole;
    tokenHash: string;
    invitedBy: string;
    expiresAt: Date;
  }): Promise<{ invitation: InvitationRecord; tenantName: string }> {
    return withTenantTransaction(this.pool, input.tenantId, async (client) => {
      const existingMember = await client.query<{ id: string }>(
        `SELECT m.id
         FROM memberships m
         JOIN users u ON u.id = m.user_id
         WHERE m.tenant_id = $1::uuid AND LOWER(u.email) = $2
         LIMIT 1`,
        [input.tenantId, input.email],
      );
      if (existingMember.rows.length > 0) {
        throw new RepositoryConflictError('User is already a member of this organization.');
      }

      const invRes = await client.query<InvitationRecord>(
        `INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by, expires_at)
         VALUES ($1::uuid, $2, $3::invitation_role, $4, $5::uuid, $6)
         RETURNING id, tenant_id, email, role, token_hash, invited_by, status, expires_at, created_at`,
        [input.tenantId, input.email, input.role, input.tokenHash, input.invitedBy, input.expiresAt],
      );
      const tenantRes = await client.query<{ name: string }>(
        `SELECT name FROM tenants WHERE id = $1::uuid LIMIT 1`,
        [input.tenantId],
      );
      return {
        invitation: invRes.rows[0],
        tenantName: tenantRes.rows[0]?.name ?? 'Organization',
      };
    });
  }

  async listInvitations(tenantId: string): Promise<InvitationRecord[]> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<InvitationRecord>(
        `SELECT id,
                tenant_id,
                email,
                role,
                token_hash,
                invited_by,
                CASE
                  WHEN status = 'pending' AND expires_at <= NOW() THEN 'expired'::invitation_status
                  ELSE status
                END AS status,
                expires_at,
                created_at
         FROM invitations
         ORDER BY created_at DESC`,
      );
      return res.rows;
    });
  }

  async findPendingByTokenHash(tokenHash: string): Promise<InvitationPreview | null> {
    const res = await this.pool.query<{
      tenant_name: string;
      role: InvitationRole;
      email: string;
      expires_at: Date;
    }>(
      `SELECT tenant_name, role, email, expires_at
       FROM lookup_pending_invitation_by_token_hash($1)`,
      [tokenHash],
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }
    return {
      tenant_name: row.tenant_name,
      role: row.role,
      invited_email: row.email,
      expires_at: row.expires_at,
    };
  }

  async acceptInvitationByTokenHash(input: {
    tokenHash: string;
    userId: string;
    userEmail: string;
  }): Promise<MembershipWithTenant> {
    const res = await this.pool.query<{
      tenant_id: string;
      tenant_name: string;
      tenant_slug: string;
      role: MembershipWithTenant['role'];
    }>(
      `SELECT tenant_id, tenant_name, tenant_slug, role
       FROM accept_invitation_by_token_hash($1, $2::uuid, $3)`,
      [input.tokenHash, input.userId, input.userEmail],
    );
    const row = res.rows[0];
    if (!row) {
      throw new RepositoryValidationError('Invitation is invalid or has expired.');
    }
    return {
      user_id: input.userId,
      tenant_id: row.tenant_id,
      tenant_name: row.tenant_name,
      tenant_slug: row.tenant_slug,
      role: row.role,
    };
  }

  async revokeInvitation(tenantId: string, invitationId: string): Promise<InvitationRecord | null> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const existing = await client.query<InvitationRecord>(
        `SELECT id, tenant_id, email, role, token_hash, invited_by, status, expires_at, created_at
         FROM invitations
         WHERE id = $1::uuid
         LIMIT 1`,
        [invitationId],
      );
      if (existing.rows.length === 0) {
        return null;
      }
      if (existing.rows[0].status !== 'pending') {
        throw new RepositoryConflictError(
          `Cannot revoke invitation with status '${existing.rows[0].status}'.`,
        );
      }
      const res = await client.query<InvitationRecord>(
        `UPDATE invitations
         SET status = 'revoked'
         WHERE id = $1::uuid AND status = 'pending'
         RETURNING id, tenant_id, email, role, token_hash, invited_by, status, expires_at, created_at`,
        [invitationId],
      );
      return res.rows[0] ?? null;
    });
  }

  async resendInvitation(input: {
    tenantId: string;
    invitationId: string;
    newTokenHash: string;
    newExpiresAt: Date;
  }): Promise<{ invitation: InvitationRecord; tenantName: string } | null> {
    return withTenantTransaction(this.pool, input.tenantId, async (client) => {
      const existing = await client.query<InvitationRecord>(
        `SELECT id, tenant_id, email, role, token_hash, invited_by, status, expires_at, created_at
         FROM invitations
         WHERE id = $1::uuid
         LIMIT 1`,
        [input.invitationId],
      );
      if (existing.rows.length === 0) {
        return null;
      }
      if (existing.rows[0].status !== 'pending') {
        throw new RepositoryConflictError(
          `Cannot resend invitation with status '${existing.rows[0].status}'.`,
        );
      }
      const res = await client.query<InvitationRecord>(
        `UPDATE invitations
         SET token_hash = $2,
             expires_at = $3
         WHERE id = $1::uuid AND status = 'pending'
         RETURNING id, tenant_id, email, role, token_hash, invited_by, status, expires_at, created_at`,
        [input.invitationId, input.newTokenHash, input.newExpiresAt],
      );
      const tenantRes = await client.query<{ name: string }>(
        `SELECT name FROM tenants WHERE id = $1::uuid LIMIT 1`,
        [input.tenantId],
      );
      return {
        invitation: res.rows[0],
        tenantName: tenantRes.rows[0]?.name ?? 'Organization',
      };
    });
  }
}

export class PostgresAuditLogRepository implements AuditLogRepository {
  private readonly pool: DbPool;

  constructor(pool: DbPool) {
    this.pool = pool;
  }

  async append(input: CreateAuditLogInput): Promise<AuditLogRecord> {
    return withTenantTransaction(this.pool, input.tenantId, async (client) => {
      const res = await client.query<AuditLogRecord>(
        `INSERT INTO audit_logs (
           tenant_id, actor_id, action, target_type, target_id, metadata, ip_address, user_agent
         )
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7::inet, $8)
         RETURNING id, tenant_id, actor_id, action, target_type, target_id, metadata, ip_address::text, user_agent, created_at`,
        [
          input.tenantId,
          input.actorId,
          input.action,
          input.targetType,
          input.targetId,
          JSON.stringify(input.metadata ?? {}),
          input.ipAddress ?? null,
          input.userAgent ?? null,
        ],
      );
      return res.rows[0];
    });
  }

  private buildWhereClause(filter: AuditLogFilter): { whereSql: string; params: unknown[] } {
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter.actorId) {
      params.push(filter.actorId);
      clauses.push(`actor_id = $${params.length}::uuid`);
    }
    if (filter.action) {
      params.push(filter.action);
      clauses.push(`action = $${params.length}`);
    }
    if (filter.from) {
      params.push(filter.from.toISOString());
      clauses.push(`created_at >= $${params.length}::timestamptz`);
    }
    if (filter.to) {
      params.push(filter.to.toISOString());
      clauses.push(`created_at <= $${params.length}::timestamptz`);
    }

    return {
      whereSql: clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '',
      params,
    };
  }

  async listPaginated(
    tenantId: string,
    filter: AuditLogFilter,
    pagination: { page: number; limit: number },
  ): Promise<{ items: AuditLogRecord[]; total: number }> {
    const { whereSql, params } = this.buildWhereClause(filter);
    const offset = (pagination.page - 1) * pagination.limit;

    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const countRes = await client.query<{ total: string }>(
        `SELECT COUNT(*)::text AS total FROM audit_logs ${whereSql}`,
        params,
      );
      const total = Number(countRes.rows[0]?.total ?? 0);

      const listParams = [...params, pagination.limit, offset];
      const rowsRes = await client.query<AuditLogRecord>(
        `SELECT id, tenant_id, actor_id, action, target_type, target_id,
                metadata, ip_address::text, user_agent, created_at
         FROM audit_logs
         ${whereSql}
         ORDER BY created_at DESC, id DESC
         LIMIT $${params.length + 1}
         OFFSET $${params.length + 2}`,
        listParams,
      );

      return { items: rowsRes.rows, total };
    });
  }

  async *streamFiltered(
    tenantId: string,
    filter: AuditLogFilter,
    batchSize = 200,
  ): AsyncIterable<AuditLogRecord[]> {
    const { whereSql, params } = this.buildWhereClause(filter);
    let offset = 0;

    while (true) {
      const batch = await withTenantTransaction(this.pool, tenantId, async (client) => {
        const res = await client.query<AuditLogRecord>(
          `SELECT id, tenant_id, actor_id, action, target_type, target_id,
                  metadata, ip_address::text, user_agent, created_at
           FROM audit_logs
           ${whereSql}
           ORDER BY created_at DESC, id DESC
           LIMIT $${params.length + 1}
           OFFSET $${params.length + 2}`,
          [...params, batchSize, offset],
        );
        return res.rows;
      });

      if (batch.length === 0) {
        break;
      }
      yield batch;
      if (batch.length < batchSize) {
        break;
      }
      offset += batch.length;
    }
  }
}

export class PostgresApiKeyRepository implements ApiKeyRepository {
  private readonly pool: DbPool;

  constructor(pool: DbPool) {
    this.pool = pool;
  }

  async createApiKey(input: {
    tenantId: string;
    createdBy: string;
    name: string;
    keyPrefix: string;
    keyHash: string;
    scopes: string[];
    expiresAt: Date | null;
  }): Promise<ApiKeyRecord> {
    return withTenantTransaction(this.pool, input.tenantId, async (client) => {
      const res = await client.query<ApiKeyRecord>(
        `INSERT INTO api_keys (
           tenant_id, created_by, name, key_prefix, key_hash, scopes, expires_at
         )
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::text[], $7)
         RETURNING id, tenant_id, created_by, name, key_prefix, key_hash, scopes,
                   expires_at, last_used_at, revoked_at, created_at`,
        [
          input.tenantId,
          input.createdBy,
          input.name.trim(),
          input.keyPrefix,
          input.keyHash,
          input.scopes,
          input.expiresAt,
        ],
      );
      return res.rows[0];
    });
  }

  async listApiKeys(tenantId: string): Promise<ApiKeyRecord[]> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<ApiKeyRecord>(
        `SELECT id, tenant_id, created_by, name, key_prefix, key_hash, scopes,
                expires_at, last_used_at, revoked_at, created_at
         FROM api_keys
         ORDER BY created_at DESC`,
      );
      return res.rows;
    });
  }

  async revokeApiKey(
    tenantId: string,
    apiKeyId: string,
  ): Promise<ApiKeyRecord | null> {
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const existing = await client.query<ApiKeyRecord>(
        `SELECT id, tenant_id, created_by, name, key_prefix, key_hash, scopes,
                expires_at, last_used_at, revoked_at, created_at
         FROM api_keys
         WHERE id = $1::uuid
         LIMIT 1`,
        [apiKeyId],
      );
      if (existing.rows.length === 0) {
        return null;
      }
      if (existing.rows[0].revoked_at) {
        throw new RepositoryConflictError('API key is already revoked.');
      }

      const res = await client.query<ApiKeyRecord>(
        `UPDATE api_keys
         SET revoked_at = NOW()
         WHERE id = $1::uuid AND revoked_at IS NULL
         RETURNING id, tenant_id, created_by, name, key_prefix, key_hash, scopes,
                   expires_at, last_used_at, revoked_at, created_at`,
        [apiKeyId],
      );
      return res.rows[0] ?? null;
    });
  }

  async authenticateByHash(keyHash: string): Promise<AuthenticatedApiKey | null> {
    const res = await this.pool.query<AuthenticatedApiKey>(
      `SELECT id, tenant_id, created_by, scopes, creator_role, expires_at
       FROM authenticate_api_key_by_hash($1)`,
      [keyHash],
    );
    return res.rows[0] ?? null;
  }

  async touchLastUsed(apiKeyId: string): Promise<void> {
    await this.pool.query(`SELECT touch_api_key_last_used($1::uuid)`, [apiKeyId]);
  }
}

export class PostgresUsageRepository implements UsageRepository {
  private readonly pool: DbPool;

  constructor(pool: DbPool) {
    this.pool = pool;
  }

  async bulkUpsert(entries: UsageUpsertEntry[]): Promise<number> {
    if (entries.length === 0) {
      return 0;
    }

    // Group by tenant_id so every batch executes inside withTenantTransaction
    // (SET LOCAL app.current_tenant_id) to satisfy forced RLS on usage_records.
    const byTenant = new Map<string, UsageUpsertEntry[]>();
    for (const entry of entries) {
      if (entry.count <= 0) continue;
      const list = byTenant.get(entry.tenantId) ?? [];
      list.push(entry);
      byTenant.set(entry.tenantId, list);
    }

    let upserted = 0;
    for (const [tenantId, tenantEntries] of byTenant.entries()) {
      const metrics = tenantEntries.map((e) => e.metric);
      const periods = tenantEntries.map((e) => e.periodStart.toISOString());
      const counts = tenantEntries.map((e) => e.count);

      await withTenantTransaction(this.pool, tenantId, async (client) => {
        await client.query(
          `INSERT INTO usage_records (tenant_id, metric, count, period_start, updated_at)
           SELECT $1::uuid, u.metric, u.count, u.period_start, NOW()
           FROM UNNEST($2::text[], $3::timestamptz[], $4::bigint[])
                AS u(metric, period_start, count)
           ON CONFLICT (tenant_id, metric, period_start)
           DO UPDATE SET
             count = usage_records.count + EXCLUDED.count,
             updated_at = NOW()`,
          [tenantId, metrics, periods, counts],
        );
      });
      upserted += tenantEntries.length;
    }

    return upserted;
  }

  async listUsage(
    tenantId: string,
    filter: { metric?: string; from?: Date; to?: Date } = {},
  ): Promise<UsageRecord[]> {
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter.metric) {
      params.push(filter.metric);
      clauses.push(`metric = $${params.length}`);
    }
    if (filter.from) {
      params.push(filter.from.toISOString());
      clauses.push(`period_start >= $${params.length}::timestamptz`);
    }
    if (filter.to) {
      params.push(filter.to.toISOString());
      clauses.push(`period_start <= $${params.length}::timestamptz`);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    return withTenantTransaction(this.pool, tenantId, async (client) => {
      const res = await client.query<UsageRecord>(
        `SELECT id, tenant_id, metric, count::int AS count, period_start, updated_at
         FROM usage_records
         ${whereSql}
         ORDER BY period_start DESC, metric ASC`,
        params,
      );
      return res.rows;
    });
  }
}

export class PostgresBillingRepository implements BillingRepository {
  private readonly pool: DbPool;

  constructor(pool: DbPool) {
    this.pool = pool;
  }

  async listPlans(): Promise<PlanRecord[]> {
    const res = await this.pool.query<PlanRecord>(
      `SELECT id, name, price_cents, currency, stripe_price_id, billing_interval, limits_json, features_json
       FROM plans
       ORDER BY (limits_json->>'monthly_api_quota')::bigint ASC`,
    );
    return res.rows;
  }

  async findPlanById(planId: string): Promise<PlanRecord | null> {
    const res = await this.pool.query<PlanRecord>(
      `SELECT id, name, price_cents, currency, stripe_price_id, billing_interval, limits_json, features_json
       FROM plans
       WHERE id = $1
       LIMIT 1`,
      [planId],
    );
    return res.rows[0] ?? null;
  }

  async findPlanByStripePriceId(priceId: string): Promise<PlanRecord | null> {
    const res = await this.pool.query<PlanRecord>(
      `SELECT id, name, price_cents, currency, stripe_price_id, billing_interval, limits_json, features_json
       FROM plans
       WHERE stripe_price_id = $1
       LIMIT 1`,
      [priceId],
    );
    return res.rows[0] ?? null;
  }

  async getTenantBilling(
    tenantId: string,
  ): Promise<{ tenant: TenantRecord; plan: PlanRecord } | null> {
    const res = await this.pool.query<
      TenantRecord & {
        p_id: TenantPlan;
        p_name: string;
        p_price_cents: number;
        p_currency: string;
        p_stripe_price_id: string | null;
        p_billing_interval: 'monthly' | 'annual';
        p_limits_json: PlanRecord['limits_json'];
        p_features_json: PlanRecord['features_json'];
      }
    >(
      `SELECT t.id, t.name, t.slug, t.plan, t.plan_id,
              t.stripe_customer_id, t.stripe_subscription_id,
              t.subscription_status, t.current_period_end,
              t.cancel_at_period_end, t.past_due_since, t.created_at,
              p.id AS p_id, p.name AS p_name,
              p.price_cents AS p_price_cents, p.currency AS p_currency,
              p.stripe_price_id AS p_stripe_price_id,
              p.billing_interval AS p_billing_interval,
              p.limits_json AS p_limits_json,
              p.features_json AS p_features_json
       FROM tenants t
       JOIN plans p ON p.id = COALESCE(t.plan_id, t.plan, 'free')
       WHERE t.id = $1::uuid
       LIMIT 1`,
      [tenantId],
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }
    return {
      tenant: {
        id: row.id,
        name: row.name,
        slug: row.slug,
        plan: row.plan_id ?? row.plan,
        plan_id: row.plan_id ?? row.plan,
        stripe_customer_id: row.stripe_customer_id,
        stripe_subscription_id: row.stripe_subscription_id,
        subscription_status: row.subscription_status,
        current_period_end: row.current_period_end,
        cancel_at_period_end: row.cancel_at_period_end,
        past_due_since: row.past_due_since,
        created_at: row.created_at,
      },
      plan: {
        id: row.p_id,
        name: row.p_name,
        price_cents: row.p_price_cents,
        currency: row.p_currency,
        stripe_price_id: row.p_stripe_price_id,
        billing_interval: row.p_billing_interval,
        limits_json: row.p_limits_json,
        features_json: row.p_features_json,
      },
    };
  }

  async setStripeCustomerId(tenantId: string, customerId: string): Promise<void> {
    await this.pool.query(
      `UPDATE tenants SET stripe_customer_id = $2 WHERE id = $1::uuid`,
      [tenantId, customerId],
    );
  }

  async findTenantByStripeCustomerId(customerId: string): Promise<TenantRecord | null> {
    const res = await this.pool.query<TenantRecord>(
      `SELECT id, name, slug, plan, plan_id, stripe_customer_id,
              stripe_subscription_id, subscription_status,
              current_period_end, cancel_at_period_end, past_due_since, created_at
       FROM tenants
       WHERE stripe_customer_id = $1
       LIMIT 1`,
      [customerId],
    );
    return res.rows[0] ?? null;
  }

  async updateTenantSubscription(input: {
    tenantId: string;
    planId?: TenantPlan;
    stripeCustomerId?: string | null;
    stripeSubscriptionId?: string | null;
    subscriptionStatus?: SubscriptionStatus;
    currentPeriodEnd?: Date | null;
    cancelAtPeriodEnd?: boolean;
    pastDueSince?: Date | null;
  }): Promise<TenantRecord | null> {
    const res = await this.pool.query<TenantRecord>(
      `UPDATE tenants
       SET plan_id = COALESCE($2, plan_id),
           plan = COALESCE($2, plan),
           stripe_customer_id = CASE WHEN $3::boolean THEN $4 ELSE stripe_customer_id END,
           stripe_subscription_id = CASE WHEN $5::boolean THEN $6 ELSE stripe_subscription_id END,
           subscription_status = COALESCE($7, subscription_status),
           current_period_end = CASE WHEN $8::boolean THEN $9 ELSE current_period_end END,
           cancel_at_period_end = COALESCE($10, cancel_at_period_end),
           past_due_since = CASE WHEN $11::boolean THEN $12 ELSE past_due_since END
       WHERE id = $1::uuid
       RETURNING id, name, slug, plan, plan_id, stripe_customer_id,
                 stripe_subscription_id, subscription_status,
                 current_period_end, cancel_at_period_end, past_due_since, created_at`,
      [
        input.tenantId,
        input.planId ?? null,
        input.stripeCustomerId !== undefined,
        input.stripeCustomerId ?? null,
        input.stripeSubscriptionId !== undefined,
        input.stripeSubscriptionId ?? null,
        input.subscriptionStatus ?? null,
        input.currentPeriodEnd !== undefined,
        input.currentPeriodEnd ?? null,
        input.cancelAtPeriodEnd ?? null,
        input.pastDueSince !== undefined,
        input.pastDueSince ?? null,
      ],
    );
    return res.rows[0] ?? null;
  }

  async recordWebhookEventIfNew(input: {
    eventId: string;
    eventType: string;
    status: WebhookEventRecord['status'];
    payload?: Record<string, unknown> | null;
  }): Promise<boolean> {
    const res = await this.pool.query<{ event_id: string }>(
      `INSERT INTO webhook_events (event_id, event_type, status, payload)
       VALUES ($1, $2, $3, $4::jsonb)
       ON CONFLICT (event_id) DO NOTHING
       RETURNING event_id`,
      [
        input.eventId,
        input.eventType,
        input.status,
        input.payload ? JSON.stringify(input.payload) : null,
      ],
    );
    return res.rows.length > 0;
  }

  async updateWebhookEventStatus(
    eventId: string,
    status: WebhookEventRecord['status'],
  ): Promise<void> {
    await this.pool.query(
      `UPDATE webhook_events SET status = $2, processed_at = NOW() WHERE event_id = $1`,
      [eventId, status],
    );
  }
}
