import type {
  ApiKeyRepository,
  AuthRepository,
  BillingRepository,
  InvitationRepository,
  PlanFeatures,
  PlanLimits,
  PlanRecord,
  ProjectRepository,
  SubscriptionStatus,
  TenantRecord,
} from '../stores/types.ts';
import { AuthError } from './authService.ts';

const DEFAULT_PAST_DUE_GRACE_DAYS = 7;

export type EntitledResource = 'members' | 'projects' | 'api_keys';
export type FeatureFlag = keyof PlanFeatures;

export interface BillingWarning {
  code: 'payment_past_due';
  message: string;
  grace_ends_at: string;
}

export interface EntitlementSnapshot {
  tenant_id: string;
  subscription_status: SubscriptionStatus;
  subscribed_plan: PlanRecord;
  effective_plan: PlanRecord;
  limits: PlanLimits;
  features: PlanFeatures;
  billing_warning: BillingWarning | null;
  usage: {
    active_members: number;
    pending_invitations: number;
    projects: number;
    active_api_keys: number;
  };
}

export class EntitlementError extends Error {
  readonly statusCode = 402;
  readonly code = 'upgrade_required' as const;
  readonly details: Record<string, unknown>;

  constructor(message: string, details: Record<string, unknown>) {
    super(message);
    this.name = 'EntitlementError';
    this.details = details;
  }
}

export class EntitlementsService {
  private readonly billingRepo: BillingRepository;
  private readonly authRepo: AuthRepository;
  private readonly projectRepo: ProjectRepository;
  private readonly invitationRepo: InvitationRepository;
  private readonly apiKeyRepo: ApiKeyRepository;
  private readonly pastDueGraceMs: number;
  private readonly nowMs: () => number;

  constructor(deps: {
    billingRepo: BillingRepository;
    authRepo: AuthRepository;
    projectRepo: ProjectRepository;
    invitationRepo: InvitationRepository;
    apiKeyRepo: ApiKeyRepository;
    pastDueGraceDays?: number;
    nowMs?: () => number;
  }) {
    this.billingRepo = deps.billingRepo;
    this.authRepo = deps.authRepo;
    this.projectRepo = deps.projectRepo;
    this.invitationRepo = deps.invitationRepo;
    this.apiKeyRepo = deps.apiKeyRepo;
    this.pastDueGraceMs =
      (deps.pastDueGraceDays ?? DEFAULT_PAST_DUE_GRACE_DAYS) * 24 * 60 * 60 * 1000;
    this.nowMs = deps.nowMs ?? (() => Date.now());
  }

  async resolveEffectivePlan(tenantId: string): Promise<{
    tenant: TenantRecord;
    subscribedPlan: PlanRecord;
    effectivePlan: PlanRecord;
    billingWarning: BillingWarning | null;
  }> {
    const billing = await this.billingRepo.getTenantBilling(tenantId);
    if (!billing) {
      throw new AuthError(404, 'Organization not found.');
    }

    const { tenant, plan: subscribedPlan } = billing;
    const status = tenant.subscription_status;

    if (status === 'active' || status === 'trialing') {
      return {
        tenant,
        subscribedPlan,
        effectivePlan: subscribedPlan,
        billingWarning: null,
      };
    }

    if (status === 'past_due') {
      const graceStartMs = tenant.past_due_since
        ? tenant.past_due_since.getTime()
        : this.nowMs();
      const graceEndsAt = new Date(graceStartMs + this.pastDueGraceMs);

      if (this.nowMs() <= graceEndsAt.getTime()) {
        return {
          tenant,
          subscribedPlan,
          effectivePlan: subscribedPlan,
          billingWarning: {
            code: 'payment_past_due',
            message: `Payment past due. Update your payment method before ${graceEndsAt.toISOString()} to avoid falling back to the Free tier.`,
            grace_ends_at: graceEndsAt.toISOString(),
          },
        };
      }
    }

    // `canceled`, `unpaid`, or `past_due` after grace window -> fall back to Free tier limits
    const freePlan = await this.billingRepo.findPlanById('free');
    if (!freePlan) {
      throw new Error('Default free plan is missing from plans catalog.');
    }

    return {
      tenant,
      subscribedPlan,
      effectivePlan: freePlan,
      billingWarning: null,
    };
  }

  async getSnapshot(tenantId: string): Promise<EntitlementSnapshot> {
    const now = new Date(this.nowMs());
    const [{ tenant, subscribedPlan, effectivePlan, billingWarning }, members, invites, projects, apiKeys] =
      await Promise.all([
        this.resolveEffectivePlan(tenantId),
        this.authRepo.listTenantMembers(tenantId),
        this.invitationRepo.listInvitations(tenantId),
        this.projectRepo.listProjects(tenantId),
        this.apiKeyRepo.listApiKeys(tenantId),
      ]);

    const pendingInvites = invites.filter((i) => i.status === 'pending').length;
    const activeKeys = apiKeys.filter(
      (k) => k.revoked_at === null && (!k.expires_at || k.expires_at > now),
    ).length;

    return {
      tenant_id: tenantId,
      subscription_status: tenant.subscription_status,
      subscribed_plan: subscribedPlan,
      effective_plan: effectivePlan,
      limits: effectivePlan.limits_json,
      features: effectivePlan.features_json,
      billing_warning: billingWarning,
      usage: {
        active_members: members.length,
        pending_invitations: pendingInvites,
        projects: projects.length,
        active_api_keys: activeKeys,
      },
    };
  }

  async assertCanInviteMember(tenantId: string): Promise<void> {
    const [{ effectivePlan }, members, invites] = await Promise.all([
      this.resolveEffectivePlan(tenantId),
      this.authRepo.listTenantMembers(tenantId),
      this.invitationRepo.listInvitations(tenantId),
    ]);

    const pendingInvites = invites.filter((i) => i.status === 'pending').length;
    const current = members.length + pendingInvites;
    const limit = effectivePlan.limits_json.max_members;

    if (current >= limit) {
      throw new EntitlementError(
        `Member limit reached (${current}/${limit} active members + pending invites on ${effectivePlan.name} plan).`,
        {
          resource: 'members',
          current,
          active_members: members.length,
          pending_invitations: pendingInvites,
          limit,
          plan_id: effectivePlan.id,
        },
      );
    }
  }

  async assertCanCreateProject(tenantId: string): Promise<void> {
    const [{ effectivePlan }, projects] = await Promise.all([
      this.resolveEffectivePlan(tenantId),
      this.projectRepo.listProjects(tenantId),
    ]);

    const current = projects.length;
    const limit = effectivePlan.limits_json.max_projects;

    if (current >= limit) {
      throw new EntitlementError(
        `Project limit reached (${current}/${limit} projects on ${effectivePlan.name} plan). Upgrade or remove existing projects to create more.`,
        {
          resource: 'projects',
          current,
          limit,
          plan_id: effectivePlan.id,
        },
      );
    }
  }

  async assertCanCreateApiKey(tenantId: string): Promise<void> {
    const now = new Date(this.nowMs());
    const [{ effectivePlan }, apiKeys] = await Promise.all([
      this.resolveEffectivePlan(tenantId),
      this.apiKeyRepo.listApiKeys(tenantId),
    ]);

    const current = apiKeys.filter(
      (k) => k.revoked_at === null && (!k.expires_at || k.expires_at > now),
    ).length;
    const limit = effectivePlan.limits_json.max_api_keys;

    if (current >= limit) {
      throw new EntitlementError(
        `API key limit reached (${current}/${limit} active keys on ${effectivePlan.name} plan).`,
        {
          resource: 'api_keys',
          current,
          limit,
          plan_id: effectivePlan.id,
        },
      );
    }
  }

  async assertFeatureEnabled(tenantId: string, feature: FeatureFlag): Promise<void> {
    const { effectivePlan } = await this.resolveEffectivePlan(tenantId);
    if (!effectivePlan.features_json[feature]) {
      throw new EntitlementError(
        `Feature '${feature}' is not enabled on the ${effectivePlan.name} plan. Please upgrade to access this capability.`,
        {
          feature,
          plan_id: effectivePlan.id,
        },
      );
    }
  }
}
