export type MembershipRole = 'owner' | 'admin' | 'member' | 'viewer';

export interface UserSummary {
  id: string;
  email: string;
  fullName: string;
}

export interface TenantSummary {
  id: string;
  name: string;
  slug: string;
  role: MembershipRole;
}

export interface AuthTokenPayload {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  user: UserSummary;
  active_tenant: TenantSummary;
}

export interface SwitchTenantPayload {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  active_tenant: TenantSummary;
}

export interface TenantsListPayload {
  active_tenant_id: string;
  tenants: TenantSummary[];
}

export interface CreateTenantPayload {
  tenant: TenantSummary & { created_at: string };
}

export interface ProjectItem {
  id: string;
  tenant_id: string;
  name: string;
  description: string | null;
  created_by: string;
  created_at: string;
}

export interface ProjectsListPayload {
  tenant_id: string;
  projects: ProjectItem[];
}

export interface InvitationPreviewPayload {
  tenant_name: string;
  role: Exclude<MembershipRole, 'owner'>;
  invited_email: string;
  expires_at: string;
}

export interface AcceptInvitationPayload {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  active_tenant: TenantSummary;
}

export interface MemberItem {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: MembershipRole;
  joined_at: string;
}

export interface MembersListPayload {
  tenant_id: string;
  members: MemberItem[];
}

export type InvitationRole = Exclude<MembershipRole, 'owner'>;
export type InvitationStatus = 'pending' | 'accepted' | 'revoked' | 'expired';

export interface InvitationItem {
  id: string;
  tenant_id: string;
  email: string;
  role: InvitationRole;
  invited_by: string;
  status: InvitationStatus;
  expires_at: string;
  created_at: string;
}

export interface InvitationsListPayload {
  tenant_id: string;
  invitations: InvitationItem[];
}

export interface CreateInvitationPayload {
  invitation: InvitationItem;
  invite_url?: string;
}

export interface AuditLogItem {
  id: string;
  tenant_id: string;
  actor_id: string | null;
  action: string;
  target_type: string;
  target_id: string;
  metadata: {
    before?: Record<string, unknown>;
    after?: Record<string, unknown>;
    [key: string]: unknown;
  };
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
}

export interface AuditLogsPagePayload {
  tenant_id: string;
  page: number;
  limit: number;
  total: number;
  has_more: boolean;
  audit_logs: AuditLogItem[];
}

export type ApiKeyScope =
  | 'projects:read'
  | 'projects:write'
  | 'projects:delete'
  | 'members:read'
  | 'audit_logs:read';

export interface ApiKeyItem {
  id: string;
  tenant_id: string;
  created_by: string;
  name: string;
  key_prefix: string;
  masked_key: string;
  scopes: string[];
  status: 'active' | 'revoked' | 'expired';
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface ApiKeysListPayload {
  tenant_id: string;
  api_keys: ApiKeyItem[];
}

export interface CreateApiKeyPayload {
  api_key: ApiKeyItem;
  plaintext_key: string;
}

export type UsageRange = '24h' | '7d' | '30d';

export interface UsageSeriesBucket {
  period_start: string;
  api_requests: number;
  rate_limited_requests: number;
  projects_created: number;
  metrics: Record<string, number>;
}

export interface UsageSummaryPayload {
  tenant_id: string;
  range: UsageRange | 'custom';
  from: string;
  to: string;
  plan: 'free' | 'pro' | 'enterprise';
  quota: {
    rate_limit_per_minute: number;
    monthly_limit: number;
    current_month_requests: number;
    current_minute_used?: number;
    current_minute_remaining?: number;
    range_total_requests: number;
    range_throttled_requests: number;
    projects_created: number;
  };
  series: UsageSeriesBucket[];
}

export type PlanTier = 'free' | 'pro' | 'enterprise';
export type BillingSubscriptionStatus =
  | 'active'
  | 'trialing'
  | 'past_due'
  | 'canceled'
  | 'unpaid';

export interface BillingPlanLimits {
  max_members: number;
  max_projects: number;
  max_api_keys: number;
  rate_limit_per_min: number;
  monthly_api_quota: number;
}

export interface BillingPlanFeatures {
  audit_log_export: boolean;
  custom_webhooks: boolean;
  priority_support: boolean;
}

export interface BillingPlanCatalogItem {
  id: PlanTier;
  name: string;
  price_cents: number;
  currency: string;
  stripe_price_id: string | null;
  billing_interval: 'monthly' | 'annual';
  limits_json: BillingPlanLimits;
  features_json: BillingPlanFeatures;
}

export interface BillingPlansPayload {
  plans: BillingPlanCatalogItem[];
}

export interface BillingWarningBanner {
  code: 'payment_past_due';
  message: string;
  grace_ends_at: string;
}

export interface BillingStatusPayload {
  tenant_id: string;
  plan: BillingPlanCatalogItem;
  effective_plan: BillingPlanCatalogItem;
  billing_warning: BillingWarningBanner | null;
  subscription: {
    status: BillingSubscriptionStatus;
    stripe_customer_id: string | null;
    stripe_subscription_id: string | null;
    current_period_end: string | null;
    cancel_at_period_end: boolean;
    past_due_since: string | null;
  };
  limits: BillingPlanLimits;
  features: BillingPlanFeatures;
  quota_usage: {
    members: {
      used: number;
      active: number;
      pending_invitations: number;
      limit: number;
    };
    projects: {
      used: number;
      limit: number;
    };
    api_keys: {
      used: number;
      limit: number;
    };
    monthly_api_requests: {
      used: number;
      limit: number;
    };
    rate_limit_per_min: number;
  };
}

export interface BillingCheckoutPayload {
  checkout_url: string;
  session_id: string;
}

export interface BillingPortalPayload {
  portal_url: string;
}
