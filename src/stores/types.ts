import type { MembershipRole } from '../auth/jwt.ts';

export interface UserRecord {
  id: string;
  email: string;
  password_hash: string;
  full_name: string;
  created_at: Date;
}

export type TenantPlan = 'free' | 'pro' | 'enterprise';
export type SubscriptionStatus = 'active' | 'trialing' | 'past_due' | 'canceled' | 'unpaid';

export interface PlanLimits {
  max_members: number;
  max_projects: number;
  max_api_keys: number;
  rate_limit_per_min: number;
  monthly_api_quota: number;
}

export interface PlanFeatures {
  audit_log_export: boolean;
  custom_webhooks: boolean;
  priority_support: boolean;
}

export interface PlanRecord {
  id: TenantPlan;
  name: string;
  price_cents: number;
  currency: string;
  stripe_price_id: string | null;
  billing_interval: 'monthly' | 'annual';
  limits_json: PlanLimits;
  features_json: PlanFeatures;
}

export interface WebhookEventRecord {
  event_id: string;
  event_type: string;
  status: 'processed' | 'failed' | 'ignored';
  payload: Record<string, unknown> | null;
  processed_at: Date;
}

export interface TenantRecord {
  id: string;
  name: string;
  slug: string;
  plan: TenantPlan;
  plan_id: TenantPlan;
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
  subscription_status: SubscriptionStatus;
  current_period_end: Date | null;
  cancel_at_period_end: boolean;
  past_due_since: Date | null;
  created_at: Date;
}

export interface MembershipRecord {
  id: string;
  user_id: string;
  tenant_id: string;
  role: MembershipRole;
  joined_at: Date;
}

export interface MembershipWithTenant {
  user_id: string;
  tenant_id: string;
  tenant_name: string;
  tenant_slug: string;
  role: MembershipRole;
}

export interface ProjectRecord {
  id: string;
  tenant_id: string;
  name: string;
  description: string | null;
  created_by: string;
  created_at: Date;
}

export interface QueryResult<T> {
  rows: T[];
  rowCount: number | null;
}

export interface DbClient {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<QueryResult<T>>;
  release(): void;
}

export interface DbPool {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<QueryResult<T>>;
  connect(): Promise<DbClient>;
}

export interface RedisClient {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  setIfNotExists(key: string, value: string, ttlSeconds: number): Promise<boolean>;
  evalSlidingWindowRateLimit(
    key: string,
    nowMs: number,
    windowMs: number,
    limit: number,
    member: string,
  ): Promise<[number, number, number, number]>;
  hIncrBy(key: string, field: string, increment: number, pendingSetKey?: string): Promise<number>;
  drainHashAtomically(key: string, pendingSetKey: string): Promise<Record<string, number>>;
  del(...keys: string[]): Promise<number>;
  sAdd(key: string, member: string): Promise<number>;
  sRem(key: string, member: string): Promise<number>;
  sMembers(key: string): Promise<string[]>;
}

export interface CreateAccountInput {
  email: string;
  passwordHash: string;
  fullName: string;
  tenantName: string;
  tenantSlug: string;
}

export interface CreateTenantWithOwnerInput {
  userId: string;
  name: string;
  slug: string;
}

export interface TenantMemberSummary {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: MembershipRole;
  joined_at: Date;
}

export interface AuthRepository {
  findUserByEmail(email: string): Promise<UserRecord | null>;
  findUserById(userId: string): Promise<UserRecord | null>;
  createAccountWithTenant(input: CreateAccountInput): Promise<{
    user: UserRecord;
    tenant: TenantRecord;
    membership: MembershipRecord;
  }>;
  createTenantWithOwner(input: CreateTenantWithOwnerInput): Promise<{
    tenant: TenantRecord;
    membership: MembershipRecord;
  }>;
  findDefaultMembership(userId: string): Promise<MembershipWithTenant | null>;
  findMembership(userId: string, tenantId: string): Promise<MembershipWithTenant | null>;
  findMembershipById(tenantId: string, membershipId: string): Promise<MembershipRecord | null>;
  listMemberships(userId: string): Promise<MembershipWithTenant[]>;
  listTenantMembers(tenantId: string): Promise<TenantMemberSummary[]>;
  updateMemberRole(
    tenantId: string,
    userId: string,
    nextRole: MembershipRole,
  ): Promise<MembershipRecord | null>;
  removeMember(tenantId: string, userId: string): Promise<boolean>;
  transferOwnership(
    tenantId: string,
    currentOwnerId: string,
    targetUserId: string,
  ): Promise<{ previousOwner: MembershipRecord; newOwner: MembershipRecord } | null>;
  deleteTenant(tenantId: string): Promise<boolean>;
  findTenantPlan(tenantId: string): Promise<TenantPlan>;
  updateTenantPlan(tenantId: string, plan: TenantPlan): Promise<boolean>;
}

export const INVITATION_ROLES = ['admin', 'member', 'viewer'] as const;
export type InvitationRole = (typeof INVITATION_ROLES)[number];
export type InvitationStatus = 'pending' | 'accepted' | 'revoked' | 'expired';

export interface InvitationRecord {
  id: string;
  tenant_id: string;
  email: string;
  role: InvitationRole;
  token_hash: string;
  invited_by: string;
  status: InvitationStatus;
  expires_at: Date;
  created_at: Date;
}

export interface InvitationPreview {
  tenant_name: string;
  role: InvitationRole;
  invited_email: string;
  expires_at: Date;
}

export interface InvitationRepository {
  createInvitation(input: {
    tenantId: string;
    email: string;
    role: InvitationRole;
    tokenHash: string;
    invitedBy: string;
    expiresAt: Date;
  }): Promise<{ invitation: InvitationRecord; tenantName: string }>;
  listInvitations(tenantId: string): Promise<InvitationRecord[]>;
  findPendingByTokenHash(tokenHash: string, now?: Date): Promise<InvitationPreview | null>;
  acceptInvitationByTokenHash(input: {
    tokenHash: string;
    userId: string;
    userEmail: string;
    now?: Date;
  }): Promise<MembershipWithTenant>;
  revokeInvitation(tenantId: string, invitationId: string): Promise<InvitationRecord | null>;
  resendInvitation(input: {
    tenantId: string;
    invitationId: string;
    newTokenHash: string;
    newExpiresAt: Date;
  }): Promise<{ invitation: InvitationRecord; tenantName: string } | null>;
}

export interface AuditLogRecord {
  id: string;
  tenant_id: string;
  actor_id: string | null;
  action: string;
  target_type: string;
  target_id: string;
  metadata: Record<string, unknown>;
  ip_address: string | null;
  user_agent: string | null;
  created_at: Date;
}

export interface CreateAuditLogInput {
  tenantId: string;
  actorId: string | null;
  action: string;
  targetType: string;
  targetId: string;
  metadata?: Record<string, unknown>;
  ipAddress?: string | null;
  userAgent?: string | null;
}

export interface AuditLogFilter {
  actorId?: string;
  action?: string;
  from?: Date;
  to?: Date;
}

export interface AuditLogRepository {
  append(input: CreateAuditLogInput): Promise<AuditLogRecord>;
  listPaginated(
    tenantId: string,
    filter: AuditLogFilter,
    pagination: { page: number; limit: number },
  ): Promise<{ items: AuditLogRecord[]; total: number }>;
  streamFiltered(
    tenantId: string,
    filter: AuditLogFilter,
    batchSize?: number,
  ): AsyncIterable<AuditLogRecord[]>;
}

export interface ApiKeyRecord {
  id: string;
  tenant_id: string;
  created_by: string;
  name: string;
  key_prefix: string;
  key_hash: string;
  scopes: string[];
  expires_at: Date | null;
  last_used_at: Date | null;
  revoked_at: Date | null;
  created_at: Date;
}

export interface AuthenticatedApiKey {
  id: string;
  tenant_id: string;
  created_by: string;
  scopes: string[];
  creator_role: MembershipRole;
  expires_at: Date | string | null;
}

export interface ApiKeyRepository {
  createApiKey(input: {
    tenantId: string;
    createdBy: string;
    name: string;
    keyPrefix: string;
    keyHash: string;
    scopes: string[];
    expiresAt: Date | null;
  }): Promise<ApiKeyRecord>;
  listApiKeys(tenantId: string): Promise<ApiKeyRecord[]>;
  revokeApiKey(tenantId: string, apiKeyId: string, revokedAt?: Date): Promise<ApiKeyRecord | null>;
  authenticateByHash(keyHash: string, now?: Date): Promise<AuthenticatedApiKey | null>;
  touchLastUsed(apiKeyId: string, usedAt?: Date): Promise<void>;
}

export interface UsageRecord {
  id: string;
  tenant_id: string;
  metric: string;
  count: number;
  period_start: Date;
  updated_at: Date;
}

export interface UsageUpsertEntry {
  tenantId: string;
  metric: string;
  periodStart: Date;
  count: number;
}

export interface UsageRepository {
  bulkUpsert(entries: UsageUpsertEntry[]): Promise<number>;
  listUsage(
    tenantId: string,
    filter?: { metric?: string; from?: Date; to?: Date },
  ): Promise<UsageRecord[]>;
}

export interface BillingRepository {
  listPlans(): Promise<PlanRecord[]>;
  findPlanById(planId: string): Promise<PlanRecord | null>;
  findPlanByStripePriceId(priceId: string): Promise<PlanRecord | null>;
  getTenantBilling(tenantId: string): Promise<{ tenant: TenantRecord; plan: PlanRecord } | null>;
  setStripeCustomerId(tenantId: string, customerId: string): Promise<void>;
  findTenantByStripeCustomerId(customerId: string): Promise<TenantRecord | null>;
  updateTenantSubscription(input: {
    tenantId: string;
    planId?: TenantPlan;
    stripeCustomerId?: string | null;
    stripeSubscriptionId?: string | null;
    subscriptionStatus?: SubscriptionStatus;
    currentPeriodEnd?: Date | null;
    cancelAtPeriodEnd?: boolean;
    pastDueSince?: Date | null;
  }): Promise<TenantRecord | null>;
  recordWebhookEventIfNew(input: {
    eventId: string;
    eventType: string;
    status: WebhookEventRecord['status'];
    payload?: Record<string, unknown> | null;
  }): Promise<boolean>;
  updateWebhookEventStatus(
    eventId: string,
    status: WebhookEventRecord['status'],
  ): Promise<void>;
}

export interface ProjectRepository {
  listProjects(tenantId: string): Promise<ProjectRecord[]>;
  getProjectById(tenantId: string, projectId: string): Promise<ProjectRecord | null>;
  createProject(input: {
    tenantId: string;
    name: string;
    description: string | null;
    createdBy: string;
  }): Promise<ProjectRecord>;
  updateProjectById(
    tenantId: string,
    projectId: string,
    patch: { name?: string; description?: string | null },
  ): Promise<ProjectRecord | null>;
  deleteProjectById(tenantId: string, projectId: string): Promise<boolean>;
}
