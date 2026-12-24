import { randomUUID } from 'node:crypto';
import type { MembershipRole } from '../../src/auth/jwt.ts';
import {
  DEFAULT_PLANS,
  RepositoryConflictError,
  RepositoryValidationError,
} from '../../src/stores/inMemoryStores.ts';
import type {
  ApiKeyRecord,
  AuditLogRecord,
  DbClient,
  DbPool,
  InvitationRecord,
  MembershipRecord,
  PlanRecord,
  ProjectRecord,
  QueryResult,
  UsageRecord,
  UserRecord,
  WebhookEventRecord,
} from '../../src/stores/types.ts';

interface StoredTenant {
  id: string;
  name: string;
  slug: string;
  plan: 'free' | 'pro' | 'enterprise';
  plan_id: 'free' | 'pro' | 'enterprise';
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
  subscription_status: 'active' | 'trialing' | 'past_due' | 'canceled' | 'unpaid';
  current_period_end: Date | null;
  cancel_at_period_end: boolean;
  past_due_since: Date | null;
  created_at: Date;
}

interface PoolSlot {
  id: number;
  inTransaction: boolean;
  localTenantId: string | null;
  acquiredCount: number;
}

/**
 * Stateful PostgreSQL RLS + small-connection-pool simulator for driving the
 * production `Postgres*Repository` classes in `node --test`:
 * - Enforces `maxConnections` (e.g. `2`) with an async FIFO wait queue.
 * - Tracks `SET LOCAL app.current_tenant_id` (`set_tenant_context`) strictly per
 *   physical connection and resets it on `COMMIT`, `ROLLBACK`, and `release()`.
 * - Enforces row-level isolation on `projects`, `invitations`, `audit_logs`,
 *   `api_keys`, and `usage_records` — returning 0 rows when tenant context is
 *   unset/mismatched even when SQL omits `WHERE tenant_id = ...`.
 * - Enforces `app_user` privileges (`audit_logs` immutable, sole-owner guard).
 */
export class SimulatedPgRlsPool implements DbPool {
  readonly users = new Map<string, UserRecord>();
  readonly tenants = new Map<string, StoredTenant>();
  readonly memberships: MembershipRecord[] = [];
  readonly projects: ProjectRecord[] = [];
  readonly invitations: InvitationRecord[] = [];
  readonly auditLogs: AuditLogRecord[] = [];
  readonly apiKeys: ApiKeyRecord[] = [];
  readonly usageRecords: UsageRecord[] = [];
  readonly plans = new Map<string, PlanRecord>(DEFAULT_PLANS.map((p) => [p.id, { ...p }]));
  readonly webhookEvents = new Map<string, WebhookEventRecord>();
  readonly slots: PoolSlot[];
  maxConcurrentActive = 0;

  private readonly freeSlots: PoolSlot[];
  private readonly waiters: Array<(slot: PoolSlot) => void> = [];
  private readonly nowMs: () => number;

  constructor(options?: { maxConnections?: number; nowMs?: () => number }) {
    const max = Math.max(1, options?.maxConnections ?? 2);
    this.nowMs = options?.nowMs ?? (() => Date.now());
    this.slots = Array.from({ length: max }, (_, idx) => ({
      id: idx + 1,
      inTransaction: false,
      localTenantId: null,
      acquiredCount: 0,
    }));
    this.freeSlots = [...this.slots];
  }

  private acquireSlot(): Promise<PoolSlot> {
    const free = this.freeSlots.shift();
    if (free) {
      free.acquiredCount += 1;
      const active = this.slots.length - this.freeSlots.length;
      if (active > this.maxConcurrentActive) {
        this.maxConcurrentActive = active;
      }
      return Promise.resolve(free);
    }
    return new Promise<PoolSlot>((resolve) => {
      this.waiters.push((slot) => {
        slot.acquiredCount += 1;
        const active = this.slots.length - this.freeSlots.length;
        if (active > this.maxConcurrentActive) {
          this.maxConcurrentActive = active;
        }
        resolve(slot);
      });
    });
  }

  private releaseSlot(slot: PoolSlot): void {
    // PostgreSQL resets transaction-local variables if an un-committed tx closes
    slot.inTransaction = false;
    slot.localTenantId = null;
    const next = this.waiters.shift();
    if (next) {
      next(slot);
    } else {
      this.freeSlots.push(slot);
    }
  }

  async connect(): Promise<DbClient> {
    const slot = await this.acquireSlot();
    let released = false;
    return {
      query: async <T = Record<string, unknown>>(
        sql: string,
        params: unknown[] = [],
      ): Promise<QueryResult<T>> => {
        if (released) {
          throw new Error('Client has already been released back to pool.');
        }
        return this.executeOnSlot<T>(slot, sql, params);
      },
      release: () => {
        if (!released) {
          released = true;
          this.releaseSlot(slot);
        }
      },
    };
  }

  async query<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<QueryResult<T>> {
    const client = await this.connect();
    try {
      return await client.query<T>(sql, params);
    } finally {
      client.release();
    }
  }

  private now(): Date {
    return new Date(this.nowMs());
  }

  private assertRlsTenantContext(slot: PoolSlot, tenantId: string): void {
    if (!slot.localTenantId || slot.localTenantId !== tenantId) {
      throw new Error('new row violates row-level security policy');
    }
  }

  private async executeOnSlot<T>(
    slot: PoolSlot,
    rawSql: string,
    params: unknown[],
  ): Promise<QueryResult<T>> {
    const sql = rawSql.replace(/\s+/g, ' ').trim();
    const upper = sql.toUpperCase();

    // Transaction lifecycle & SET LOCAL context
    if (upper === 'BEGIN') {
      slot.inTransaction = true;
      return { rows: [], rowCount: 0 };
    }
    if (upper === 'COMMIT' || upper === 'ROLLBACK') {
      slot.inTransaction = false;
      slot.localTenantId = null;
      return { rows: [], rowCount: 0 };
    }
    if (upper.startsWith('SELECT SET_TENANT_CONTEXT(')) {
      slot.localTenantId = String(params[0]);
      return { rows: [], rowCount: 0 };
    }
    if (upper.startsWith('SELECT SET_CONFIG(')) {
      const val = String(params[0] ?? '');
      slot.localTenantId = val || null;
      return { rows: [], rowCount: 0 };
    }

    // ---- users ----
    if (upper.startsWith('SELECT') && upper.includes('FROM USERS WHERE LOWER(EMAIL) = $1')) {
      const email = String(params[0]).toLowerCase();
      const hit = Array.from(this.users.values()).find((u) => u.email.toLowerCase() === email);
      return { rows: (hit ? [hit] : []) as T[], rowCount: hit ? 1 : 0 };
    }
    if (upper.startsWith('SELECT') && upper.includes('FROM USERS WHERE ID = $1::UUID')) {
      const hit = this.users.get(String(params[0]));
      return { rows: (hit ? [hit] : []) as T[], rowCount: hit ? 1 : 0 };
    }
    if (upper.startsWith('INSERT INTO USERS')) {
      const email = String(params[0]).toLowerCase();
      if (Array.from(this.users.values()).some((u) => u.email.toLowerCase() === email)) {
        throw new RepositoryConflictError('Email already exists.');
      }
      const user: UserRecord = {
        id: randomUUID(),
        email,
        password_hash: String(params[1]),
        full_name: String(params[2]),
        created_at: this.now(),
      };
      this.users.set(user.id, user);
      return { rows: [user as T], rowCount: 1 };
    }

    // ---- tenants & memberships ----
    if (upper.startsWith('INSERT INTO TENANTS')) {
      const slug = String(params[1]).toLowerCase();
      if (Array.from(this.tenants.values()).some((t) => t.slug === slug)) {
        throw new RepositoryConflictError('Slug already exists.');
      }
      const t: StoredTenant = {
        id: randomUUID(),
        name: String(params[0]),
        slug,
        plan: 'free',
        plan_id: 'free',
        stripe_customer_id: null,
        stripe_subscription_id: null,
        subscription_status: 'active',
        current_period_end: null,
        cancel_at_period_end: false,
        past_due_since: null,
        created_at: this.now(),
      };
      this.tenants.set(t.id, t);
      return { rows: [t as T], rowCount: 1 };
    }
    if (upper.startsWith('INSERT INTO MEMBERSHIPS')) {
      const m: MembershipRecord = {
        id: randomUUID(),
        user_id: String(params[0]),
        tenant_id: String(params[1]),
        role: 'owner',
        joined_at: this.now(),
      };
      this.memberships.push(m);
      return { rows: [m as T], rowCount: 1 };
    }
    if (upper.includes('FROM MEMBERSHIPS M JOIN TENANTS T') && upper.includes('AND M.TENANT_ID = $2::UUID')) {
      const m = this.memberships.find(
        (x) => x.user_id === String(params[0]) && x.tenant_id === String(params[1]),
      );
      if (!m) return { rows: [], rowCount: 0 };
      const t = this.tenants.get(m.tenant_id)!;
      return {
        rows: [
          {
            user_id: m.user_id,
            tenant_id: m.tenant_id,
            tenant_name: t.name,
            tenant_slug: t.slug,
            role: m.role,
          } as T,
        ],
        rowCount: 1,
      };
    }
    if (upper.includes('FROM MEMBERSHIPS M JOIN TENANTS T') && upper.includes('WHERE M.USER_ID = $1::UUID')) {
      const rows = this.memberships
        .filter((x) => x.user_id === String(params[0]))
        .sort((a, b) => a.joined_at.getTime() - b.joined_at.getTime())
        .map((m) => {
          const t = this.tenants.get(m.tenant_id)!;
          return {
            user_id: m.user_id,
            tenant_id: m.tenant_id,
            tenant_name: t.name,
            tenant_slug: t.slug,
            role: m.role,
          };
        });
      return { rows: rows as T[], rowCount: rows.length };
    }
    if (upper.includes('FROM MEMBERSHIPS WHERE TENANT_ID = $1::UUID AND ID = $2::UUID')) {
      const hit = this.memberships.find(
        (m) => m.tenant_id === String(params[0]) && m.id === String(params[1]),
      );
      return { rows: (hit ? [hit] : []) as T[], rowCount: hit ? 1 : 0 };
    }
    if (upper.includes('FROM MEMBERSHIPS M JOIN USERS U') && upper.includes('AND LOWER(U.EMAIL) = $2')) {
      const targetEmail = String(params[1]).toLowerCase();
      const hit = this.memberships.find((m) => {
        if (m.tenant_id !== String(params[0])) return false;
        const u = this.users.get(m.user_id);
        return u?.email.toLowerCase() === targetEmail;
      });
      return { rows: (hit ? [{ id: hit.id }] : []) as T[], rowCount: hit ? 1 : 0 };
    }
    if (upper.includes('FROM MEMBERSHIPS M JOIN USERS U') && upper.includes('WHERE M.TENANT_ID = $1::UUID')) {
      const rows = this.memberships
        .filter((m) => m.tenant_id === String(params[0]))
        .map((m) => {
          const u = this.users.get(m.user_id)!;
          return {
            id: m.id,
            user_id: m.user_id,
            email: u.email,
            full_name: u.full_name,
            role: m.role,
            joined_at: m.joined_at,
          };
        });
      return { rows: rows as T[], rowCount: rows.length };
    }
    if (upper.includes("FROM MEMBERSHIPS WHERE TENANT_ID = $1::UUID AND ROLE = 'OWNER' FOR UPDATE")) {
      const owners = this.memberships
        .filter((m) => m.tenant_id === String(params[0]) && m.role === 'owner')
        .map((m) => ({ user_id: m.user_id }));
      return { rows: owners as T[], rowCount: owners.length };
    }
    if (upper.includes('FROM MEMBERSHIPS WHERE TENANT_ID = $1::UUID AND USER_ID = $2::UUID FOR UPDATE')) {
      const hit = this.memberships.find(
        (m) => m.tenant_id === String(params[0]) && m.user_id === String(params[1]),
      );
      return { rows: (hit ? [hit] : []) as T[], rowCount: hit ? 1 : 0 };
    }
    if (upper.startsWith('UPDATE MEMBERSHIPS SET ROLE = $3')) {
      const hit = this.memberships.find(
        (m) => m.tenant_id === String(params[0]) && m.user_id === String(params[1]),
      );
      if (!hit) return { rows: [], rowCount: 0 };
      hit.role = params[2] as MembershipRole;
      return { rows: [hit as T], rowCount: 1 };
    }
    if (upper.startsWith('UPDATE MEMBERSHIPS SET ROLE = ')) {
      // transferOwnership
      const tenantId = String(params[0]);
      const userId = String(params[1]);
      const targetRole: MembershipRole = upper.includes("'OWNER'") ? 'owner' : 'admin';
      const hit = this.memberships.find(
        (m) => m.tenant_id === tenantId && m.user_id === userId && (targetRole === 'owner' || m.role === 'owner'),
      );
      if (!hit) return { rows: [], rowCount: 0 };
      hit.role = targetRole;
      return { rows: [hit as T], rowCount: 1 };
    }
    if (upper.startsWith('DELETE FROM MEMBERSHIPS')) {
      const idx = this.memberships.findIndex(
        (m) => m.tenant_id === String(params[0]) && m.user_id === String(params[1]),
      );
      if (idx === -1) return { rows: [], rowCount: 0 };
      const ownersCount = this.memberships.filter(
        (m) => m.tenant_id === String(params[0]) && m.role === 'owner',
      ).length;
      if (this.memberships[idx].role === 'owner' && ownersCount <= 1) {
        throw new RepositoryConflictError('Cannot remove sole owner.');
      }
      this.memberships.splice(idx, 1);
      return { rows: [], rowCount: 1 };
    }
    if (upper.startsWith('SELECT NAME FROM TENANTS WHERE ID = $1::UUID')) {
      const t = this.tenants.get(String(params[0]));
      return { rows: (t ? [{ name: t.name }] : []) as T[], rowCount: t ? 1 : 0 };
    }
    if (upper.startsWith('SELECT PLAN FROM TENANTS WHERE ID = $1::UUID')) {
      const t = this.tenants.get(String(params[0]));
      return { rows: (t ? [{ plan: t.plan }] : []) as T[], rowCount: t ? 1 : 0 };
    }
    if (upper.startsWith('UPDATE TENANTS SET PLAN = $2')) {
      const t = this.tenants.get(String(params[0]));
      if (!t) return { rows: [], rowCount: 0 };
      t.plan = params[1] as StoredTenant['plan'];
      t.plan_id = t.plan;
      return { rows: [{ id: t.id } as T], rowCount: 1 };
    }
    if (upper.startsWith('DELETE FROM TENANTS WHERE ID = $1::UUID')) {
      const id = String(params[0]);
      const existed = this.tenants.delete(id);
      return { rows: (existed ? [{ id }] : []) as T[], rowCount: existed ? 1 : 0 };
    }

    // ---- projects (RLS Enforced) ----
    if (upper.startsWith('SELECT') && upper.includes('FROM PROJECTS')) {
      const visible = this.projects.filter(
        (p) => slot.localTenantId !== null && p.tenant_id === slot.localTenantId,
      );
      if (upper.includes('WHERE ID = $1::UUID')) {
        const hit = visible.find((p) => p.id === String(params[0]));
        return { rows: (hit ? [hit] : []) as T[], rowCount: hit ? 1 : 0 };
      }
      const sorted = [...visible].sort((a, b) => b.created_at.getTime() - a.created_at.getTime());
      return { rows: sorted as T[], rowCount: sorted.length };
    }
    if (upper.startsWith('INSERT INTO PROJECTS')) {
      const tenantId = String(params[0]);
      this.assertRlsTenantContext(slot, tenantId);
      const proj: ProjectRecord = {
        id: randomUUID(),
        tenant_id: tenantId,
        name: String(params[1]),
        description: (params[2] as string | null) ?? null,
        created_by: String(params[3]),
        created_at: this.now(),
      };
      this.projects.push(proj);
      return { rows: [proj as T], rowCount: 1 };
    }
    if (upper.startsWith('UPDATE PROJECTS')) {
      const projId = String(params[0]);
      const hit = this.projects.find(
        (p) => p.id === projId && slot.localTenantId !== null && p.tenant_id === slot.localTenantId,
      );
      if (!hit) return { rows: [], rowCount: 0 };
      if (params[1] !== null && params[1] !== undefined) hit.name = String(params[1]);
      if (params[2]) hit.description = (params[3] as string | null) ?? null;
      return { rows: [hit as T], rowCount: 1 };
    }
    if (upper.startsWith('DELETE FROM PROJECTS WHERE ID = $1::UUID')) {
      const idx = this.projects.findIndex(
        (p) => p.id === String(params[0]) && slot.localTenantId !== null && p.tenant_id === slot.localTenantId,
      );
      if (idx === -1) return { rows: [], rowCount: 0 };
      const [removed] = this.projects.splice(idx, 1);
      return { rows: [{ id: removed.id } as T], rowCount: 1 };
    }

    // ---- invitations (RLS + SECURITY DEFINER helpers) ----
    if (upper.startsWith('INSERT INTO INVITATIONS')) {
      const tenantId = String(params[0]);
      this.assertRlsTenantContext(slot, tenantId);
      const email = String(params[1]).toLowerCase();
      if (
        this.invitations.some(
          (i) => i.tenant_id === tenantId && i.email === email && i.status === 'pending',
        )
      ) {
        throw new RepositoryConflictError('Pending invitation already exists.');
      }
      const inv: InvitationRecord = {
        id: randomUUID(),
        tenant_id: tenantId,
        email,
        role: params[2] as InvitationRecord['role'],
        token_hash: String(params[3]),
        invited_by: String(params[4]),
        status: 'pending',
        expires_at: params[5] as Date,
        created_at: this.now(),
      };
      this.invitations.push(inv);
      return { rows: [inv as T], rowCount: 1 };
    }
    if (upper.includes('FROM LOOKUP_PENDING_INVITATION_BY_TOKEN_HASH($1)')) {
      const hash = String(params[0]);
      const now = this.now();
      const inv = this.invitations.find(
        (i) => i.token_hash === hash && i.status === 'pending' && i.expires_at > now,
      );
      if (!inv) return { rows: [], rowCount: 0 };
      const t = this.tenants.get(inv.tenant_id)!;
      return {
        rows: [
          { tenant_name: t.name, role: inv.role, email: inv.email, expires_at: inv.expires_at } as T,
        ],
        rowCount: 1,
      };
    }
    if (upper.includes('FROM ACCEPT_INVITATION_BY_TOKEN_HASH')) {
      const [hash, userId, userEmail] = [String(params[0]), String(params[1]), String(params[2]).toLowerCase()];
      const now = this.now();
      const inv = this.invitations.find(
        (i) => i.token_hash === hash && i.status === 'pending' && i.expires_at > now,
      );
      if (!inv) {
        throw new RepositoryValidationError('Invitation is invalid, revoked, or expired.');
      }
      if (inv.email !== userEmail) {
        throw new Error('EMAIL_MISMATCH');
      }
      inv.status = 'accepted';
      let m = this.memberships.find((x) => x.tenant_id === inv.tenant_id && x.user_id === userId);
      if (!m) {
        m = {
          id: randomUUID(),
          user_id: userId,
          tenant_id: inv.tenant_id,
          role: inv.role,
          joined_at: now,
        };
        this.memberships.push(m);
      }
      const t = this.tenants.get(inv.tenant_id)!;
      return {
        rows: [{ tenant_id: t.id, tenant_name: t.name, tenant_slug: t.slug, role: m.role } as T],
        rowCount: 1,
      };
    }
    if (upper.includes('FROM INVITATIONS') && upper.startsWith('SELECT')) {
      const now = this.now();
      const visible = this.invitations
        .filter((i) => slot.localTenantId !== null && i.tenant_id === slot.localTenantId)
        .map((i) => ({
          ...i,
          status: i.status === 'pending' && i.expires_at <= now ? ('expired' as const) : i.status,
        }));
      if (upper.includes('WHERE ID = $1::UUID')) {
        const hit = visible.find((i) => i.id === String(params[0]));
        return { rows: (hit ? [hit] : []) as T[], rowCount: hit ? 1 : 0 };
      }
      const sorted = visible.sort((a, b) => b.created_at.getTime() - a.created_at.getTime());
      return { rows: sorted as T[], rowCount: sorted.length };
    }
    if (upper.startsWith('UPDATE INVITATIONS')) {
      const inv = this.invitations.find(
        (i) =>
          i.id === String(params[0]) &&
          slot.localTenantId !== null &&
          i.tenant_id === slot.localTenantId &&
          i.status === 'pending',
      );
      if (!inv) return { rows: [], rowCount: 0 };
      if (upper.includes("SET STATUS = 'REVOKED'")) {
        inv.status = 'revoked';
      } else {
        inv.token_hash = String(params[1]);
        inv.expires_at = params[2] as Date;
      }
      return { rows: [inv as T], rowCount: 1 };
    }

    // ---- audit_logs (RLS + Append-Only) ----
    if (upper.startsWith('INSERT INTO AUDIT_LOGS')) {
      const tenantId = String(params[0]);
      this.assertRlsTenantContext(slot, tenantId);
      const rec: AuditLogRecord = {
        id: randomUUID(),
        tenant_id: tenantId,
        actor_id: (params[1] as string | null) ?? null,
        action: String(params[2]),
        target_type: String(params[3]),
        target_id: String(params[4]),
        metadata: JSON.parse(String(params[5] ?? '{}')) as Record<string, unknown>,
        ip_address: (params[6] as string | null) ?? null,
        user_agent: (params[7] as string | null) ?? null,
        created_at: this.now(),
      };
      this.auditLogs.push(rec);
      return { rows: [rec as T], rowCount: 1 };
    }
    if ((upper.startsWith('UPDATE AUDIT_LOGS') || upper.startsWith('DELETE FROM AUDIT_LOGS'))) {
      throw new Error('permission denied for table audit_logs');
    }
    if (upper.includes('FROM AUDIT_LOGS') && upper.startsWith('SELECT')) {
      let visible = this.auditLogs.filter(
        (l) => slot.localTenantId !== null && l.tenant_id === slot.localTenantId,
      );
      // Extract positional filter args in order (actorId, action, from, to)
      let idx = 0;
      if (upper.includes('ACTOR_ID = $')) {
        const actorId = String(params[idx++]);
        visible = visible.filter((l) => l.actor_id === actorId);
      }
      if (upper.includes('ACTION = $')) {
        const action = String(params[idx++]);
        visible = visible.filter((l) => l.action === action);
      }
      if (upper.includes('CREATED_AT >= $')) {
        const from = new Date(String(params[idx++]));
        visible = visible.filter((l) => l.created_at >= from);
      }
      if (upper.includes('CREATED_AT <= $')) {
        const to = new Date(String(params[idx++]));
        visible = visible.filter((l) => l.created_at <= to);
      }
      if (upper.includes('COUNT(*)::TEXT AS TOTAL')) {
        return { rows: [{ total: String(visible.length) } as T], rowCount: 1 };
      }
      const limit = Number(params[idx++] ?? 25);
      const offset = Number(params[idx++] ?? 0);
      const sorted = [...visible].sort((a, b) => b.created_at.getTime() - a.created_at.getTime());
      const pageRows = sorted.slice(offset, offset + limit);
      return { rows: pageRows as T[], rowCount: pageRows.length };
    }

    // ---- api_keys (RLS + SECURITY DEFINER auth) ----
    if (upper.startsWith('INSERT INTO API_KEYS')) {
      const tenantId = String(params[0]);
      this.assertRlsTenantContext(slot, tenantId);
      const rec: ApiKeyRecord = {
        id: randomUUID(),
        tenant_id: tenantId,
        created_by: String(params[1]),
        name: String(params[2]),
        key_prefix: String(params[3]),
        key_hash: String(params[4]),
        scopes: [...(params[5] as string[])],
        expires_at: (params[6] as Date | null) ?? null,
        last_used_at: null,
        revoked_at: null,
        created_at: this.now(),
      };
      this.apiKeys.push(rec);
      return { rows: [rec as T], rowCount: 1 };
    }
    if (upper.includes('FROM API_KEYS') && upper.startsWith('SELECT')) {
      const visible = this.apiKeys.filter(
        (k) => slot.localTenantId !== null && k.tenant_id === slot.localTenantId,
      );
      if (upper.includes('WHERE ID = $1::UUID')) {
        const hit = visible.find((k) => k.id === String(params[0]));
        return { rows: (hit ? [hit] : []) as T[], rowCount: hit ? 1 : 0 };
      }
      const sorted = [...visible].sort((a, b) => b.created_at.getTime() - a.created_at.getTime());
      return { rows: sorted as T[], rowCount: sorted.length };
    }
    if (upper.startsWith('UPDATE API_KEYS SET REVOKED_AT = NOW()')) {
      const hit = this.apiKeys.find(
        (k) =>
          k.id === String(params[0]) &&
          slot.localTenantId !== null &&
          k.tenant_id === slot.localTenantId &&
          k.revoked_at === null,
      );
      if (!hit) return { rows: [], rowCount: 0 };
      hit.revoked_at = this.now();
      return { rows: [hit as T], rowCount: 1 };
    }
    if (upper.includes('FROM AUTHENTICATE_API_KEY_BY_HASH($1)')) {
      const keyHash = String(params[0]);
      const now = this.now();
      const key = this.apiKeys.find((k) => k.key_hash === keyHash);
      if (!key || key.revoked_at !== null || (key.expires_at && key.expires_at <= now)) {
        return { rows: [], rowCount: 0 };
      }
      const m = this.memberships.find(
        (x) => x.tenant_id === key.tenant_id && x.user_id === key.created_by,
      );
      if (!m) return { rows: [], rowCount: 0 };
      return {
        rows: [
          {
            id: key.id,
            tenant_id: key.tenant_id,
            created_by: key.created_by,
            scopes: [...key.scopes],
            creator_role: m.role,
            expires_at: key.expires_at,
          } as T,
        ],
        rowCount: 1,
      };
    }
    if (upper.startsWith('SELECT TOUCH_API_KEY_LAST_USED($1::UUID)')) {
      const k = this.apiKeys.find((x) => x.id === String(params[0]));
      if (k) k.last_used_at = this.now();
      return { rows: [], rowCount: 0 };
    }

    // ---- plans, billing, webhook_events ----
    if (upper.includes('FROM PLANS') && upper.startsWith('SELECT')) {
      if (upper.includes('WHERE ID = $1')) {
        const p = this.plans.get(String(params[0]));
        return { rows: (p ? [p] : []) as T[], rowCount: p ? 1 : 0 };
      }
      if (upper.includes('WHERE STRIPE_PRICE_ID = $1')) {
        const p = Array.from(this.plans.values()).find(
          (x) => x.stripe_price_id === String(params[0]),
        );
        return { rows: (p ? [p] : []) as T[], rowCount: p ? 1 : 0 };
      }
      return { rows: Array.from(this.plans.values()) as T[], rowCount: this.plans.size };
    }
    if (upper.includes('FROM TENANTS T JOIN PLANS P') && upper.startsWith('SELECT')) {
      const t = this.tenants.get(String(params[0]));
      if (!t) return { rows: [], rowCount: 0 };
      const p = this.plans.get(t.plan_id ?? t.plan) ?? this.plans.get('free')!;
      return {
        rows: [
          {
            ...t,
            p_id: p.id,
            p_name: p.name,
            p_price_cents: p.price_cents,
            p_currency: p.currency,
            p_stripe_price_id: p.stripe_price_id,
            p_billing_interval: p.billing_interval,
            p_limits_json: p.limits_json,
            p_features_json: p.features_json,
          } as T,
        ],
        rowCount: 1,
      };
    }
    if (upper.startsWith('SELECT') && upper.includes('FROM TENANTS WHERE STRIPE_CUSTOMER_ID = $1')) {
      const t = Array.from(this.tenants.values()).find(
        (x) => x.stripe_customer_id === String(params[0]),
      );
      return { rows: (t ? [t] : []) as T[], rowCount: t ? 1 : 0 };
    }
    if (upper.startsWith('UPDATE TENANTS SET STRIPE_CUSTOMER_ID = $2 WHERE ID = $1::UUID')) {
      const t = this.tenants.get(String(params[0]));
      if (t) t.stripe_customer_id = String(params[1]);
      return { rows: [], rowCount: t ? 1 : 0 };
    }
    if (upper.startsWith('UPDATE TENANTS SET PLAN_ID = COALESCE($2')) {
      const t = this.tenants.get(String(params[0]));
      if (!t) return { rows: [], rowCount: 0 };
      if (params[1] !== null && params[1] !== undefined) {
        t.plan_id = params[1] as StoredTenant['plan_id'];
        t.plan = t.plan_id;
      }
      if (params[2]) t.stripe_customer_id = (params[3] as string | null) ?? null;
      if (params[4]) t.stripe_subscription_id = (params[5] as string | null) ?? null;
      if (params[6] !== null && params[6] !== undefined) {
        t.subscription_status = params[6] as StoredTenant['subscription_status'];
      }
      if (params[7]) t.current_period_end = (params[8] as Date | null) ?? null;
      if (params[9] !== null && params[9] !== undefined) {
        t.cancel_at_period_end = Boolean(params[9]);
      }
      if (params[10]) t.past_due_since = (params[11] as Date | null) ?? null;
      return { rows: [t as T], rowCount: 1 };
    }
    if (upper.startsWith('INSERT INTO WEBHOOK_EVENTS')) {
      const eventId = String(params[0]);
      if (this.webhookEvents.has(eventId)) {
        return { rows: [], rowCount: 0 };
      }
      this.webhookEvents.set(eventId, {
        event_id: eventId,
        event_type: String(params[1]),
        status: params[2] as WebhookEventRecord['status'],
        payload: params[3] ? (JSON.parse(String(params[3])) as Record<string, unknown>) : null,
        processed_at: this.now(),
      });
      return { rows: [{ event_id: eventId } as T], rowCount: 1 };
    }
    if (upper.startsWith('UPDATE WEBHOOK_EVENTS SET STATUS = $2')) {
      const rec = this.webhookEvents.get(String(params[0]));
      if (rec) {
        rec.status = params[1] as WebhookEventRecord['status'];
        rec.processed_at = this.now();
      }
      return { rows: [], rowCount: rec ? 1 : 0 };
    }

    // ---- usage_records ----
    if (upper.startsWith('INSERT INTO USAGE_RECORDS')) {
      const tenantId = String(params[0]);
      this.assertRlsTenantContext(slot, tenantId);
      const metrics = params[1] as string[];
      const periods = params[2] as string[];
      const counts = params[3] as number[];
      const now = this.now();
      for (let i = 0; i < metrics.length; i += 1) {
        const periodStart = new Date(periods[i]);
        const existing = this.usageRecords.find(
          (r) =>
            r.tenant_id === tenantId &&
            r.metric === metrics[i] &&
            r.period_start.getTime() === periodStart.getTime(),
        );
        if (existing) {
          existing.count += counts[i];
          existing.updated_at = now;
        } else {
          this.usageRecords.push({
            id: randomUUID(),
            tenant_id: tenantId,
            metric: metrics[i],
            count: counts[i],
            period_start: periodStart,
            updated_at: now,
          });
        }
      }
      return { rows: [], rowCount: metrics.length };
    }
    if (upper.includes('FROM USAGE_RECORDS') && upper.startsWith('SELECT')) {
      const visible = this.usageRecords.filter(
        (u) => slot.localTenantId !== null && u.tenant_id === slot.localTenantId,
      );
      return { rows: visible as T[], rowCount: visible.length };
    }

    throw new Error(`SimulatedPgRlsPool: unsupported SQL statement: ${sql}`);
  }
}
