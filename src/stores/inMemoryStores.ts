import { randomUUID } from 'node:crypto';
import type { MembershipRole } from '../auth/jwt.ts';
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
  InvitationPreview,
  InvitationRecord,
  InvitationRepository,
  InvitationRole,
  MembershipRecord,
  MembershipWithTenant,
  PlanRecord,
  ProjectRecord,
  ProjectRepository,
  RedisClient,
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

export const TENANT_SLUG_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export class RepositoryConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RepositoryConflictError';
  }
}

export class RepositoryValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RepositoryValidationError';
  }
}

export class InMemoryAuthRepository implements AuthRepository {
  readonly users = new Map<string, UserRecord>();
  readonly tenants = new Map<string, TenantRecord>();
  readonly memberships: MembershipRecord[] = [];

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const normalized = email.trim().toLowerCase();
    for (const user of this.users.values()) {
      if (user.email.toLowerCase() === normalized) {
        return user;
      }
    }
    return null;
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    return this.users.get(userId) ?? null;
  }

  private assertValidAndUniqueSlug(slug: string): string {
    const normalizedSlug = slug.trim().toLowerCase();
    if (!TENANT_SLUG_REGEX.test(normalizedSlug)) {
      throw new RepositoryValidationError(
        'Tenant slug must be URL-safe lowercase alphanumeric with hyphens.',
      );
    }
    for (const tenant of this.tenants.values()) {
      if (tenant.slug === normalizedSlug) {
        throw new RepositoryConflictError('Tenant slug already exists.');
      }
    }
    return normalizedSlug;
  }

  async createAccountWithTenant(input: CreateAccountInput): Promise<{
    user: UserRecord;
    tenant: TenantRecord;
    membership: MembershipRecord;
  }> {
    const normalizedEmail = input.email.trim().toLowerCase();
    if (await this.findUserByEmail(normalizedEmail)) {
      throw new RepositoryConflictError('Email already exists.');
    }
    const normalizedSlug = this.assertValidAndUniqueSlug(input.tenantSlug);

    const now = new Date();
    const user: UserRecord = {
      id: randomUUID(),
      email: normalizedEmail,
      password_hash: input.passwordHash,
      full_name: input.fullName.trim(),
      created_at: now,
    };
    const tenant: TenantRecord = {
      id: randomUUID(),
      name: input.tenantName.trim(),
      slug: normalizedSlug,
      plan: 'free',
      plan_id: 'free',
      stripe_customer_id: null,
      stripe_subscription_id: null,
      subscription_status: 'active',
      current_period_end: null,
      cancel_at_period_end: false,
      past_due_since: null,
      created_at: now,
    };
    const membership: MembershipRecord = {
      id: randomUUID(),
      user_id: user.id,
      tenant_id: tenant.id,
      role: 'owner',
      joined_at: now,
    };

    this.users.set(user.id, user);
    this.tenants.set(tenant.id, tenant);
    this.memberships.push(membership);

    return { user, tenant, membership };
  }

  async createTenantWithOwner(input: CreateTenantWithOwnerInput): Promise<{
    tenant: TenantRecord;
    membership: MembershipRecord;
  }> {
    if (!this.users.has(input.userId)) {
      throw new RepositoryValidationError('Creator user does not exist.');
    }
    const normalizedSlug = this.assertValidAndUniqueSlug(input.slug);
    const now = new Date();

    const tenant: TenantRecord = {
      id: randomUUID(),
      name: input.name.trim(),
      slug: normalizedSlug,
      plan: 'free',
      plan_id: 'free',
      stripe_customer_id: null,
      stripe_subscription_id: null,
      subscription_status: 'active',
      current_period_end: null,
      cancel_at_period_end: false,
      past_due_since: null,
      created_at: now,
    };
    const membership: MembershipRecord = {
      id: randomUUID(),
      user_id: input.userId,
      tenant_id: tenant.id,
      role: 'owner',
      joined_at: now,
    };

    this.tenants.set(tenant.id, tenant);
    this.memberships.push(membership);
    return { tenant, membership };
  }

  createTenantSync(name: string, slug: string, plan: TenantPlan = 'free'): TenantRecord {
    const normalizedSlug = this.assertValidAndUniqueSlug(slug);
    const tenant: TenantRecord = {
      id: randomUUID(),
      name: name.trim(),
      slug: normalizedSlug,
      plan,
      plan_id: plan,
      stripe_customer_id: null,
      stripe_subscription_id: null,
      subscription_status: 'active',
      current_period_end: null,
      cancel_at_period_end: false,
      past_due_since: null,
      created_at: new Date(),
    };
    this.tenants.set(tenant.id, tenant);
    return tenant;
  }

  addMembershipSync(userId: string, tenantId: string, role: MembershipRole): MembershipRecord {
    const dup = this.memberships.find((m) => m.user_id === userId && m.tenant_id === tenantId);
    if (dup) {
      throw new RepositoryConflictError('Duplicate membership for (user_id, tenant_id).');
    }
    const record: MembershipRecord = {
      id: randomUUID(),
      user_id: userId,
      tenant_id: tenantId,
      role,
      joined_at: new Date(),
    };
    this.memberships.push(record);
    return record;
  }

  async findDefaultMembership(userId: string): Promise<MembershipWithTenant | null> {
    const all = await this.listMemberships(userId);
    return all[0] ?? null;
  }

  async findMembership(userId: string, tenantId: string): Promise<MembershipWithTenant | null> {
    const m = this.memberships.find((item) => item.user_id === userId && item.tenant_id === tenantId);
    if (!m) {
      return null;
    }
    const tenant = this.tenants.get(m.tenant_id);
    if (!tenant) {
      return null;
    }
    return {
      user_id: m.user_id,
      tenant_id: m.tenant_id,
      tenant_name: tenant.name,
      tenant_slug: tenant.slug,
      role: m.role,
    };
  }

  async findMembershipById(
    tenantId: string,
    membershipId: string,
  ): Promise<MembershipRecord | null> {
    return (
      this.memberships.find((m) => m.tenant_id === tenantId && m.id === membershipId) ?? null
    );
  }

  async listMemberships(userId: string): Promise<MembershipWithTenant[]> {
    return this.memberships
      .filter((m) => m.user_id === userId)
      .sort((a, b) => a.joined_at.getTime() - b.joined_at.getTime())
      .map((m) => {
        const tenant = this.tenants.get(m.tenant_id)!;
        return {
          user_id: m.user_id,
          tenant_id: m.tenant_id,
          tenant_name: tenant.name,
          tenant_slug: tenant.slug,
          role: m.role,
        };
      });
  }

  async listTenantMembers(tenantId: string): Promise<TenantMemberSummary[]> {
    return this.memberships
      .filter((m) => m.tenant_id === tenantId)
      .sort((a, b) => a.joined_at.getTime() - b.joined_at.getTime())
      .map((m) => {
        const user = this.users.get(m.user_id)!;
        return {
          id: m.id,
          user_id: m.user_id,
          email: user.email,
          full_name: user.full_name,
          role: m.role,
          joined_at: m.joined_at,
        };
      });
  }

  private countOwners(tenantId: string): number {
    return this.memberships.filter((m) => m.tenant_id === tenantId && m.role === 'owner').length;
  }

  async updateMemberRole(
    tenantId: string,
    userId: string,
    nextRole: MembershipRole,
  ): Promise<MembershipRecord | null> {
    const target = this.memberships.find((m) => m.tenant_id === tenantId && m.user_id === userId);
    if (!target) {
      return null;
    }
    if (target.role === 'owner' && nextRole !== 'owner' && this.countOwners(tenantId) <= 1) {
      throw new RepositoryConflictError(
        'Cannot demote the sole owner. Transfer ownership to another member first.',
      );
    }
    target.role = nextRole;
    return target;
  }

  async removeMember(tenantId: string, userId: string): Promise<boolean> {
    const idx = this.memberships.findIndex((m) => m.tenant_id === tenantId && m.user_id === userId);
    if (idx === -1) {
      return false;
    }
    const target = this.memberships[idx];
    if (target.role === 'owner' && this.countOwners(tenantId) <= 1) {
      throw new RepositoryConflictError(
        'Cannot remove or leave as the sole owner. Transfer ownership to another member first.',
      );
    }
    this.memberships.splice(idx, 1);
    return true;
  }

  async transferOwnership(
    tenantId: string,
    currentOwnerId: string,
    targetUserId: string,
  ): Promise<{ previousOwner: MembershipRecord; newOwner: MembershipRecord } | null> {
    const currentOwner = this.memberships.find(
      (m) => m.tenant_id === tenantId && m.user_id === currentOwnerId && m.role === 'owner',
    );
    const target = this.memberships.find(
      (m) => m.tenant_id === tenantId && m.user_id === targetUserId,
    );
    if (!currentOwner || !target) {
      return null;
    }
    target.role = 'owner';
    currentOwner.role = 'admin';
    return { previousOwner: currentOwner, newOwner: target };
  }

  async deleteTenant(tenantId: string): Promise<boolean> {
    if (!this.tenants.has(tenantId)) {
      return false;
    }
    this.tenants.delete(tenantId);
    for (let i = this.memberships.length - 1; i >= 0; i -= 1) {
      if (this.memberships[i].tenant_id === tenantId) {
        this.memberships.splice(i, 1);
      }
    }
    return true;
  }

  async findTenantPlan(tenantId: string): Promise<TenantPlan> {
    return this.tenants.get(tenantId)?.plan ?? 'free';
  }

  async updateTenantPlan(tenantId: string, plan: TenantPlan): Promise<boolean> {
    const tenant = this.tenants.get(tenantId);
    if (!tenant) {
      return false;
    }
    tenant.plan = plan;
    tenant.plan_id = plan;
    return true;
  }
}

export const DEFAULT_PLANS: readonly PlanRecord[] = [
  {
    id: 'free',
    name: 'Free',
    price_cents: 0,
    currency: 'usd',
    stripe_price_id: null,
    billing_interval: 'monthly',
    limits_json: {
      max_members: 3,
      max_projects: 3,
      max_api_keys: 2,
      rate_limit_per_min: 60,
      monthly_api_quota: 10_000,
    },
    features_json: {
      audit_log_export: false,
      custom_webhooks: false,
      priority_support: false,
    },
  },
  {
    id: 'pro',
    name: 'Pro',
    price_cents: 2900,
    currency: 'usd',
    stripe_price_id: 'price_pro_monthly',
    billing_interval: 'monthly',
    limits_json: {
      max_members: 25,
      max_projects: 50,
      max_api_keys: 20,
      rate_limit_per_min: 1_000,
      monthly_api_quota: 250_000,
    },
    features_json: {
      audit_log_export: true,
      custom_webhooks: true,
      priority_support: false,
    },
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    price_cents: 19900,
    currency: 'usd',
    stripe_price_id: 'price_enterprise_monthly',
    billing_interval: 'monthly',
    limits_json: {
      max_members: 500,
      max_projects: 1_000,
      max_api_keys: 100,
      rate_limit_per_min: 10_000,
      monthly_api_quota: 5_000_000,
    },
    features_json: {
      audit_log_export: true,
      custom_webhooks: true,
      priority_support: true,
    },
  },
];

export class InMemoryBillingRepository implements BillingRepository {
  readonly plans = new Map<string, PlanRecord>(DEFAULT_PLANS.map((p) => [p.id, { ...p }]));
  readonly webhookEvents = new Map<string, WebhookEventRecord>();
  private readonly authRepo: InMemoryAuthRepository;

  constructor(authRepo: InMemoryAuthRepository) {
    this.authRepo = authRepo;
  }

  async listPlans(): Promise<PlanRecord[]> {
    return Array.from(this.plans.values());
  }

  async findPlanById(planId: string): Promise<PlanRecord | null> {
    return this.plans.get(planId) ?? null;
  }

  async findPlanByStripePriceId(priceId: string): Promise<PlanRecord | null> {
    for (const plan of this.plans.values()) {
      if (plan.stripe_price_id === priceId) {
        return plan;
      }
    }
    return null;
  }

  async getTenantBilling(
    tenantId: string,
  ): Promise<{ tenant: TenantRecord; plan: PlanRecord } | null> {
    const tenant = this.authRepo.tenants.get(tenantId);
    if (!tenant) {
      return null;
    }
    const plan = this.plans.get(tenant.plan_id ?? tenant.plan) ?? this.plans.get('free')!;
    return { tenant, plan };
  }

  async setStripeCustomerId(tenantId: string, customerId: string): Promise<void> {
    const tenant = this.authRepo.tenants.get(tenantId);
    if (tenant) {
      tenant.stripe_customer_id = customerId;
    }
  }

  async findTenantByStripeCustomerId(customerId: string): Promise<TenantRecord | null> {
    for (const tenant of this.authRepo.tenants.values()) {
      if (tenant.stripe_customer_id === customerId) {
        return tenant;
      }
    }
    return null;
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
    const tenant = this.authRepo.tenants.get(input.tenantId);
    if (!tenant) {
      return null;
    }
    if (input.planId !== undefined) {
      tenant.plan_id = input.planId;
      tenant.plan = input.planId;
    }
    if (input.stripeCustomerId !== undefined) {
      tenant.stripe_customer_id = input.stripeCustomerId;
    }
    if (input.stripeSubscriptionId !== undefined) {
      tenant.stripe_subscription_id = input.stripeSubscriptionId;
    }
    if (input.subscriptionStatus !== undefined) {
      tenant.subscription_status = input.subscriptionStatus;
    }
    if (input.currentPeriodEnd !== undefined) {
      tenant.current_period_end = input.currentPeriodEnd;
    }
    if (input.cancelAtPeriodEnd !== undefined) {
      tenant.cancel_at_period_end = input.cancelAtPeriodEnd;
    }
    if (input.pastDueSince !== undefined) {
      tenant.past_due_since = input.pastDueSince;
    }
    return tenant;
  }

  async recordWebhookEventIfNew(input: {
    eventId: string;
    eventType: string;
    status: WebhookEventRecord['status'];
    payload?: Record<string, unknown> | null;
  }): Promise<boolean> {
    if (this.webhookEvents.has(input.eventId)) {
      return false;
    }
    this.webhookEvents.set(input.eventId, {
      event_id: input.eventId,
      event_type: input.eventType,
      status: input.status,
      payload: input.payload ?? null,
      processed_at: new Date(),
    });
    return true;
  }

  async updateWebhookEventStatus(
    eventId: string,
    status: WebhookEventRecord['status'],
  ): Promise<void> {
    const ev = this.webhookEvents.get(eventId);
    if (ev) {
      ev.status = status;
      ev.processed_at = new Date();
    }
  }
}

export class InMemoryProjectRepository implements ProjectRepository {
  readonly projects: ProjectRecord[] = [];

  /**
   * Simulates PostgreSQL RLS (`USING (tenant_id = app_current_tenant_id())`)
   * so queries without an explicit `WHERE tenant_id = ...` filter still see
   * only rows belonging to the active transaction's `tenantId`.
   */
  private visibleRows(currentTenantId: string | null): ProjectRecord[] {
    if (!currentTenantId) {
      return [];
    }
    return this.projects.filter((p) => p.tenant_id === currentTenantId);
  }

  async listProjects(tenantId: string): Promise<ProjectRecord[]> {
    return this.visibleRows(tenantId).sort(
      (a, b) => b.created_at.getTime() - a.created_at.getTime(),
    );
  }

  async getProjectById(tenantId: string, projectId: string): Promise<ProjectRecord | null> {
    return this.visibleRows(tenantId).find((p) => p.id === projectId) ?? null;
  }

  async createProject(input: {
    tenantId: string;
    name: string;
    description: string | null;
    createdBy: string;
  }): Promise<ProjectRecord> {
    const project: ProjectRecord = {
      id: randomUUID(),
      tenant_id: input.tenantId,
      name: input.name.trim(),
      description: input.description,
      created_by: input.createdBy,
      created_at: new Date(),
    };
    this.projects.push(project);
    return project;
  }

  async updateProjectById(
    tenantId: string,
    projectId: string,
    patch: { name?: string; description?: string | null },
  ): Promise<ProjectRecord | null> {
    const visible = this.visibleRows(tenantId).find((p) => p.id === projectId);
    if (!visible) {
      return null;
    }
    if (patch.name !== undefined) {
      visible.name = patch.name.trim();
    }
    if (patch.description !== undefined) {
      visible.description = patch.description;
    }
    return visible;
  }

  async deleteProjectById(tenantId: string, projectId: string): Promise<boolean> {
    const visible = this.visibleRows(tenantId).find((p) => p.id === projectId);
    if (!visible) {
      return false;
    }
    const idx = this.projects.indexOf(visible);
    if (idx === -1) {
      return false;
    }
    this.projects.splice(idx, 1);
    return true;
  }
}

export class InMemoryInvitationRepository implements InvitationRepository {
  readonly invitations: InvitationRecord[] = [];
  private readonly authRepo: InMemoryAuthRepository;

  private readonly nowMs: () => number;

  constructor(authRepo: InMemoryAuthRepository, nowMs: () => number = () => Date.now()) {
    this.authRepo = authRepo;
    this.nowMs = nowMs;
  }

  async createInvitation(input: {
    tenantId: string;
    email: string;
    role: InvitationRole;
    tokenHash: string;
    invitedBy: string;
    expiresAt: Date;
  }): Promise<{ invitation: InvitationRecord; tenantName: string }> {
    const normalizedEmail = input.email.trim().toLowerCase();
    const existingUser = await this.authRepo.findUserByEmail(normalizedEmail);
    if (existingUser) {
      const existingMembership = await this.authRepo.findMembership(
        existingUser.id,
        input.tenantId,
      );
      if (existingMembership) {
        throw new RepositoryConflictError('User is already a member of this organization.');
      }
    }

    const dupPending = this.invitations.find(
      (i) => i.tenant_id === input.tenantId && i.email === normalizedEmail && i.status === 'pending',
    );
    if (dupPending) {
      throw new RepositoryConflictError(
        'A pending invitation already exists for this email in the organization.',
      );
    }

    const tenant = this.authRepo.tenants.get(input.tenantId);
    const invitation: InvitationRecord = {
      id: randomUUID(),
      tenant_id: input.tenantId,
      email: normalizedEmail,
      role: input.role,
      token_hash: input.tokenHash,
      invited_by: input.invitedBy,
      status: 'pending',
      expires_at: input.expiresAt,
      created_at: new Date(),
    };
    this.invitations.push(invitation);
    return { invitation, tenantName: tenant?.name ?? 'Organization' };
  }

  async listInvitations(tenantId: string): Promise<InvitationRecord[]> {
    const now = new Date(this.nowMs());
    return this.invitations
      .filter((i) => i.tenant_id === tenantId)
      .sort((a, b) => b.created_at.getTime() - a.created_at.getTime())
      .map((i) => ({
        ...i,
        status: i.status === 'pending' && i.expires_at <= now ? 'expired' : i.status,
      }));
  }

  async findPendingByTokenHash(tokenHash: string, now = new Date()): Promise<InvitationPreview | null> {
    const inv = this.invitations.find(
      (i) => i.token_hash === tokenHash && i.status === 'pending' && i.expires_at > now,
    );
    if (!inv) {
      return null;
    }
    const tenant = this.authRepo.tenants.get(inv.tenant_id);
    if (!tenant) {
      return null;
    }
    return {
      tenant_name: tenant.name,
      role: inv.role,
      invited_email: inv.email,
      expires_at: inv.expires_at,
    };
  }

  async acceptInvitationByTokenHash(input: {
    tokenHash: string;
    userId: string;
    userEmail: string;
    now?: Date;
  }): Promise<MembershipWithTenant> {
    const now = input.now ?? new Date();
    const inv = this.invitations.find((i) => i.token_hash === input.tokenHash);
    if (!inv || inv.status !== 'pending' || inv.expires_at <= now) {
      throw new RepositoryValidationError('Invitation is invalid or has expired.');
    }

    if (input.userEmail.trim().toLowerCase() !== inv.email) {
      throw new Error('EMAIL_MISMATCH');
    }

    const tenant = this.authRepo.tenants.get(inv.tenant_id);
    if (!tenant) {
      throw new RepositoryValidationError('Organization no longer exists.');
    }

    this.authRepo.addMembershipSync(input.userId, inv.tenant_id, inv.role);
    inv.status = 'accepted';

    return {
      user_id: input.userId,
      tenant_id: tenant.id,
      tenant_name: tenant.name,
      tenant_slug: tenant.slug,
      role: inv.role,
    };
  }

  async revokeInvitation(tenantId: string, invitationId: string): Promise<InvitationRecord | null> {
    const inv = this.invitations.find((i) => i.id === invitationId && i.tenant_id === tenantId);
    if (!inv) {
      return null;
    }
    if (inv.status !== 'pending') {
      throw new RepositoryConflictError(`Cannot revoke invitation with status '${inv.status}'.`);
    }
    inv.status = 'revoked';
    return inv;
  }

  async resendInvitation(input: {
    tenantId: string;
    invitationId: string;
    newTokenHash: string;
    newExpiresAt: Date;
  }): Promise<{ invitation: InvitationRecord; tenantName: string } | null> {
    const inv = this.invitations.find(
      (i) => i.id === input.invitationId && i.tenant_id === input.tenantId,
    );
    if (!inv) {
      return null;
    }
    if (inv.status !== 'pending') {
      throw new RepositoryConflictError(`Cannot resend invitation with status '${inv.status}'.`);
    }
    inv.token_hash = input.newTokenHash;
    inv.expires_at = input.newExpiresAt;
    const tenant = this.authRepo.tenants.get(inv.tenant_id);
    return { invitation: inv, tenantName: tenant?.name ?? 'Organization' };
  }
}

export class InMemoryAuditLogRepository implements AuditLogRepository {
  readonly logs: AuditLogRecord[] = [];
  private readonly nowMs: () => number;

  constructor(nowMs: () => number = () => Date.now()) {
    this.nowMs = nowMs;
  }

  async append(input: CreateAuditLogInput): Promise<AuditLogRecord> {
    const record: AuditLogRecord = {
      id: randomUUID(),
      tenant_id: input.tenantId,
      actor_id: input.actorId,
      action: input.action,
      target_type: input.targetType,
      target_id: input.targetId,
      metadata: input.metadata ?? {},
      ip_address: input.ipAddress ?? null,
      user_agent: input.userAgent ?? null,
      created_at: new Date(this.nowMs()),
    };
    this.logs.push(record);
    return record;
  }

  private filterRows(tenantId: string, filter: AuditLogFilter): AuditLogRecord[] {
    return this.logs
      .filter((log) => {
        if (log.tenant_id !== tenantId) {
          return false;
        }
        if (filter.actorId && log.actor_id !== filter.actorId) {
          return false;
        }
        if (filter.action && log.action !== filter.action) {
          return false;
        }
        if (filter.from && log.created_at < filter.from) {
          return false;
        }
        if (filter.to && log.created_at > filter.to) {
          return false;
        }
        return true;
      })
      .sort((a, b) => b.created_at.getTime() - a.created_at.getTime());
  }

  async listPaginated(
    tenantId: string,
    filter: AuditLogFilter,
    pagination: { page: number; limit: number },
  ): Promise<{ items: AuditLogRecord[]; total: number }> {
    const filtered = this.filterRows(tenantId, filter);
    const offset = (pagination.page - 1) * pagination.limit;
    return {
      items: filtered.slice(offset, offset + pagination.limit),
      total: filtered.length,
    };
  }

  async *streamFiltered(
    tenantId: string,
    filter: AuditLogFilter,
    batchSize = 200,
  ): AsyncIterable<AuditLogRecord[]> {
    const filtered = this.filterRows(tenantId, filter);
    for (let i = 0; i < filtered.length; i += batchSize) {
      yield filtered.slice(i, i + batchSize);
    }
  }
}

export class InMemoryApiKeyRepository implements ApiKeyRepository {
  readonly keys: ApiKeyRecord[] = [];
  private readonly authRepo: InMemoryAuthRepository;
  private readonly nowMs: () => number;

  constructor(authRepo: InMemoryAuthRepository, nowMs: () => number = () => Date.now()) {
    this.authRepo = authRepo;
    this.nowMs = nowMs;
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
    const now = new Date(this.nowMs());
    const record: ApiKeyRecord = {
      id: randomUUID(),
      tenant_id: input.tenantId,
      created_by: input.createdBy,
      name: input.name.trim(),
      key_prefix: input.keyPrefix,
      key_hash: input.keyHash,
      scopes: [...input.scopes],
      expires_at: input.expiresAt,
      last_used_at: null,
      revoked_at: null,
      created_at: now,
    };
    this.keys.push(record);
    return record;
  }

  async listApiKeys(tenantId: string): Promise<ApiKeyRecord[]> {
    return this.keys
      .filter((k) => k.tenant_id === tenantId)
      .sort((a, b) => b.created_at.getTime() - a.created_at.getTime());
  }

  async revokeApiKey(
    tenantId: string,
    apiKeyId: string,
    revokedAt: Date = new Date(this.nowMs()),
  ): Promise<ApiKeyRecord | null> {
    const key = this.keys.find((k) => k.id === apiKeyId && k.tenant_id === tenantId);
    if (!key) {
      return null;
    }
    if (key.revoked_at) {
      throw new RepositoryConflictError('API key is already revoked.');
    }
    key.revoked_at = revokedAt;
    return key;
  }

  async authenticateByHash(
    keyHash: string,
    now: Date = new Date(this.nowMs()),
  ): Promise<AuthenticatedApiKey | null> {
    const key = this.keys.find((k) => k.key_hash === keyHash);
    if (!key || key.revoked_at !== null) {
      return null;
    }
    if (key.expires_at && key.expires_at <= now) {
      return null;
    }

    const creatorMembership = await this.authRepo.findMembership(key.created_by, key.tenant_id);
    if (!creatorMembership) {
      return null;
    }

    return {
      id: key.id,
      tenant_id: key.tenant_id,
      created_by: key.created_by,
      scopes: [...key.scopes],
      creator_role: creatorMembership.role,
      expires_at: key.expires_at,
    };
  }

  async touchLastUsed(apiKeyId: string, usedAt: Date = new Date(this.nowMs())): Promise<void> {
    const key = this.keys.find((k) => k.id === apiKeyId);
    if (key && key.revoked_at === null) {
      key.last_used_at = usedAt;
    }
  }
}

export class InMemoryUsageRepository implements UsageRepository {
  readonly records: UsageRecord[] = [];
  private readonly nowMs: () => number;

  constructor(nowMs: () => number = () => Date.now()) {
    this.nowMs = nowMs;
  }

  async bulkUpsert(entries: UsageUpsertEntry[]): Promise<number> {
    let upserted = 0;
    const now = new Date(this.nowMs());

    for (const entry of entries) {
      if (entry.count <= 0) continue;
      const existing = this.records.find(
        (r) =>
          r.tenant_id === entry.tenantId &&
          r.metric === entry.metric &&
          r.period_start.getTime() === entry.periodStart.getTime(),
      );
      if (existing) {
        existing.count += entry.count;
        existing.updated_at = now;
      } else {
        this.records.push({
          id: randomUUID(),
          tenant_id: entry.tenantId,
          metric: entry.metric,
          count: entry.count,
          period_start: entry.periodStart,
          updated_at: now,
        });
      }
      upserted += 1;
    }

    return upserted;
  }

  async listUsage(
    tenantId: string,
    filter: { metric?: string; from?: Date; to?: Date } = {},
  ): Promise<UsageRecord[]> {
    return this.records
      .filter((r) => {
        if (r.tenant_id !== tenantId) return false;
        if (filter.metric && r.metric !== filter.metric) return false;
        if (filter.from && r.period_start < filter.from) return false;
        if (filter.to && r.period_start > filter.to) return false;
        return true;
      })
      .sort((a, b) => b.period_start.getTime() - a.period_start.getTime());
  }
}

interface StoredEntry {
  value: string;
  expiresAtMs: number;
}

export class InMemoryRedisClient implements RedisClient {
  readonly kv = new Map<string, StoredEntry>();
  readonly zsets = new Map<string, Array<{ score: number; member: string }>>();
  readonly hashes = new Map<string, Map<string, number>>();
  readonly sets = new Map<string, Set<string>>();
  nowMs: () => number;

  constructor(nowMs: () => number = () => Date.now()) {
    this.nowMs = nowMs;
  }

  async get(key: string): Promise<string | null> {
    const entry = this.kv.get(key);
    if (!entry) {
      return null;
    }
    if (entry.expiresAtMs <= this.nowMs()) {
      this.kv.delete(key);
      return null;
    }
    return entry.value;
  }

  async set(key: string, value: string, ttlSeconds: number): Promise<void> {
    this.kv.set(key, {
      value,
      expiresAtMs: this.nowMs() + ttlSeconds * 1000,
    });
  }

  async setIfNotExists(key: string, value: string, ttlSeconds: number): Promise<boolean> {
    const existing = await this.get(key);
    if (existing !== null) {
      return false;
    }
    await this.set(key, value, ttlSeconds);
    return true;
  }

  /**
   * Mirrors the atomic Redis Lua `SLIDING_WINDOW_LUA_SCRIPT` semantics in memory.
   */
  async evalSlidingWindowRateLimit(
    key: string,
    nowMs: number,
    windowMs: number,
    limit: number,
    member: string,
  ): Promise<[number, number, number, number]> {
    const windowStart = nowMs - windowMs;
    const entries = (this.zsets.get(key) ?? []).filter((e) => e.score > windowStart);

    if (entries.length >= limit) {
      this.zsets.set(key, entries);
      const resetMs = entries[0] ? entries[0].score + windowMs : nowMs + windowMs;
      return [0, limit, 0, resetMs];
    }

    entries.push({ score: nowMs, member });
    entries.sort((a, b) => a.score - b.score);
    this.zsets.set(key, entries);

    const remaining = limit - entries.length;
    const resetMs = entries[0] ? entries[0].score + windowMs : nowMs + windowMs;
    return [1, limit, remaining, resetMs];
  }

  async hIncrBy(
    key: string,
    field: string,
    increment: number,
    pendingSetKey?: string,
  ): Promise<number> {
    let hash = this.hashes.get(key);
    if (!hash) {
      hash = new Map<string, number>();
      this.hashes.set(key, hash);
    }
    const next = (hash.get(field) ?? 0) + increment;
    hash.set(field, next);
    if (pendingSetKey) {
      await this.sAdd(pendingSetKey, key);
    }
    return next;
  }

  async drainHashAtomically(
    key: string,
    pendingSetKey: string,
  ): Promise<Record<string, number>> {
    const hash = this.hashes.get(key);
    this.hashes.delete(key);
    await this.sRem(pendingSetKey, key);
    if (!hash) {
      return {};
    }
    const result: Record<string, number> = {};
    for (const [field, val] of hash.entries()) {
      result[field] = val;
    }
    return result;
  }

  async del(...keys: string[]): Promise<number> {
    let removed = 0;
    for (const key of keys) {
      if (this.kv.delete(key)) {
        removed += 1;
      }
      if (this.zsets.delete(key)) {
        removed += 1;
      }
      if (this.hashes.delete(key)) {
        removed += 1;
      }
      if (this.sets.delete(key)) {
        removed += 1;
      }
    }
    return removed;
  }

  async sAdd(key: string, member: string): Promise<number> {
    let set = this.sets.get(key);
    if (!set) {
      set = new Set<string>();
      this.sets.set(key, set);
    }
    const before = set.size;
    set.add(member);
    return set.size - before;
  }

  async sRem(key: string, member: string): Promise<number> {
    const set = this.sets.get(key);
    if (!set) {
      return 0;
    }
    return set.delete(member) ? 1 : 0;
  }

  async sMembers(key: string): Promise<string[]> {
    return Array.from(this.sets.get(key) ?? []);
  }
}
