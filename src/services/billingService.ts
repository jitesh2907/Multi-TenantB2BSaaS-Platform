import type { MembershipRole } from '../auth/jwt.ts';
import { requirePermission } from '../auth/rbac.ts';
import type { StripeGateway } from '../billing/stripeClient.ts';
import type { AuthConfig } from '../config.ts';
import type { AuthRepository, BillingRepository, PlanRecord, TenantRecord } from '../stores/types.ts';
import type { AuditService } from './auditService.ts';
import { AuthError } from './authService.ts';
import type { RequestMetadata } from './memberService.ts';
import type { BillingWarning, EntitlementsService } from './entitlementsService.ts';
import type { UsageService } from './usageService.ts';

export interface BillingSummaryResponse {
  tenant_id: string;
  plan: PlanRecord;
  effective_plan?: PlanRecord;
  billing_warning?: BillingWarning | null;
  subscription: {
    status: TenantRecord['subscription_status'];
    stripe_customer_id: string | null;
    stripe_subscription_id: string | null;
    current_period_end: Date | null;
    cancel_at_period_end: boolean;
    past_due_since: Date | null;
  };
  available_plans: PlanRecord[];
}

export interface BillingStatusResponse {
  tenant_id: string;
  plan: PlanRecord;
  effective_plan: PlanRecord;
  billing_warning: BillingWarning | null;
  subscription: {
    status: TenantRecord['subscription_status'];
    stripe_customer_id: string | null;
    stripe_subscription_id: string | null;
    current_period_end: Date | null;
    cancel_at_period_end: boolean;
    past_due_since: Date | null;
  };
  limits: PlanRecord['limits_json'];
  features: PlanRecord['features_json'];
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

export class BillingService {
  private readonly billingRepo: BillingRepository;
  private readonly authRepo: AuthRepository;
  private readonly stripe: StripeGateway;
  private readonly auditService?: AuditService;
  private readonly entitlementsService?: EntitlementsService;
  private readonly usageService?: UsageService;
  private readonly config: AuthConfig;

  constructor(deps: {
    billingRepo: BillingRepository;
    authRepo: AuthRepository;
    stripe: StripeGateway;
    auditService?: AuditService;
    entitlementsService?: EntitlementsService;
    usageService?: UsageService;
    config: AuthConfig;
  }) {
    this.billingRepo = deps.billingRepo;
    this.authRepo = deps.authRepo;
    this.stripe = deps.stripe;
    this.auditService = deps.auditService;
    this.entitlementsService = deps.entitlementsService;
    this.usageService = deps.usageService;
    this.config = deps.config;
  }

  async listPlans(): Promise<PlanRecord[]> {
    return this.billingRepo.listPlans();
  }

  async getBillingStatus(
    actorRole: MembershipRole,
    tenantId: string,
  ): Promise<BillingStatusResponse> {
    requirePermission(actorRole, 'projects:read');

    const current = await this.billingRepo.getTenantBilling(tenantId);
    if (!current) {
      throw new AuthError(404, 'Organization not found.');
    }

    const [snapshot, monthlyRequests] = await Promise.all([
      this.entitlementsService ? this.entitlementsService.getSnapshot(tenantId) : Promise.resolve(null),
      this.usageService ? this.usageService.getCurrentMonthRequests(tenantId) : Promise.resolve(0),
    ]);

    const effectivePlan = snapshot?.effective_plan ?? current.plan;
    const limits = snapshot?.limits ?? effectivePlan.limits_json;
    const features = snapshot?.features ?? effectivePlan.features_json;
    const activeMembers = snapshot?.usage.active_members ?? 0;
    const pendingInvites = snapshot?.usage.pending_invitations ?? 0;

    return {
      tenant_id: tenantId,
      plan: current.plan,
      effective_plan: effectivePlan,
      billing_warning: snapshot?.billing_warning ?? null,
      subscription: {
        status: current.tenant.subscription_status,
        stripe_customer_id: current.tenant.stripe_customer_id,
        stripe_subscription_id: current.tenant.stripe_subscription_id,
        current_period_end: current.tenant.current_period_end,
        cancel_at_period_end: current.tenant.cancel_at_period_end,
        past_due_since: current.tenant.past_due_since,
      },
      limits,
      features,
      quota_usage: {
        members: {
          used: activeMembers + pendingInvites,
          active: activeMembers,
          pending_invitations: pendingInvites,
          limit: limits.max_members,
        },
        projects: {
          used: snapshot?.usage.projects ?? 0,
          limit: limits.max_projects,
        },
        api_keys: {
          used: snapshot?.usage.active_api_keys ?? 0,
          limit: limits.max_api_keys,
        },
        monthly_api_requests: {
          used: monthlyRequests,
          limit: limits.monthly_api_quota,
        },
        rate_limit_per_min: limits.rate_limit_per_min,
      },
    };
  }

  async getBillingSummary(
    actorRole: MembershipRole,
    tenantId: string,
  ): Promise<BillingSummaryResponse> {
    requirePermission(actorRole, 'projects:read');

    const [current, plans] = await Promise.all([
      this.billingRepo.getTenantBilling(tenantId),
      this.billingRepo.listPlans(),
    ]);
    if (!current) {
      throw new AuthError(404, 'Organization not found.');
    }

    const resolved = this.entitlementsService
      ? await this.entitlementsService.resolveEffectivePlan(tenantId)
      : null;

    return {
      tenant_id: tenantId,
      plan: current.plan,
      ...(resolved
        ? {
            effective_plan: resolved.effectivePlan,
            billing_warning: resolved.billingWarning,
          }
        : {}),
      subscription: {
        status: current.tenant.subscription_status,
        stripe_customer_id: current.tenant.stripe_customer_id,
        stripe_subscription_id: current.tenant.stripe_subscription_id,
        current_period_end: current.tenant.current_period_end,
        cancel_at_period_end: current.tenant.cancel_at_period_end,
        past_due_since: current.tenant.past_due_since,
      },
      available_plans: plans,
    };
  }

  /**
   * Owner-only checkout initiation. Attaches `tenant_id` and `plan_id` to
   * Stripe customer & session/subscription metadata; never mutates `tenants.plan_id`
   * until a verified webhook confirms payment.
   */
  async createCheckoutSession(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    tenantId: string;
    targetPlanId: string;
    successUrl?: string;
    cancelUrl?: string;
    requestMeta?: RequestMetadata;
  }): Promise<{ checkout_url: string; session_id: string }> {
    requirePermission(input.actorRole, 'org:manage');

    if (!input.targetPlanId) {
      throw new AuthError(400, 'plan_id is required.');
    }

    const [billing, targetPlan, actor] = await Promise.all([
      this.billingRepo.getTenantBilling(input.tenantId),
      this.billingRepo.findPlanById(input.targetPlanId),
      this.authRepo.findUserById(input.actorUserId),
    ]);

    if (!billing) {
      throw new AuthError(404, 'Organization not found.');
    }
    if (!targetPlan) {
      throw new AuthError(404, 'Requested plan not found.');
    }
    if (!targetPlan.stripe_price_id) {
      throw new AuthError(400, `Plan '${targetPlan.id}' does not require Stripe Checkout.`);
    }

    let customerId = billing.tenant.stripe_customer_id;
    if (!customerId) {
      const createdCustomer = await this.stripe.createCustomer({
        email: actor?.email ?? `billing+${input.tenantId}@saas.local`,
        name: billing.tenant.name,
        tenantId: input.tenantId,
      });
      customerId = createdCustomer.id;
      await this.billingRepo.setStripeCustomerId(input.tenantId, customerId);
    }

    const baseUrl = this.config.appBaseUrl.replace(/\/+$/, '');
    const successUrl = input.successUrl ?? `${baseUrl}/billing?success=true`;
    const cancelUrl = input.cancelUrl ?? `${baseUrl}/billing?canceled=true`;

    const session = await this.stripe.createCheckoutSession({
      customerId,
      priceId: targetPlan.stripe_price_id,
      tenantId: input.tenantId,
      planId: targetPlan.id,
      successUrl,
      cancelUrl,
    });

    if (this.auditService) {
      await this.auditService.record({
        tenantId: input.tenantId,
        actorId: input.actorUserId,
        action: 'billing.checkout_initiated',
        targetType: 'tenant',
        targetId: input.tenantId,
        metadata: {
          after: { target_plan_id: targetPlan.id, session_id: session.id },
        },
        ipAddress: input.requestMeta?.ipAddress ?? null,
        userAgent: input.requestMeta?.userAgent ?? null,
      });
    }

    return {
      checkout_url: session.url,
      session_id: session.id,
    };
  }

  /**
   * Owner-only redirect into Stripe's hosted Customer Portal for payment method
   * updates, invoices, plan switches, and cancellations.
   */
  async createPortalSession(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    tenantId: string;
    returnUrl?: string;
    requestMeta?: RequestMetadata;
  }): Promise<{ portal_url: string }> {
    requirePermission(input.actorRole, 'org:manage');

    const billing = await this.billingRepo.getTenantBilling(input.tenantId);
    if (!billing) {
      throw new AuthError(404, 'Organization not found.');
    }
    if (!billing.tenant.stripe_customer_id) {
      throw new AuthError(
        400,
        'Organization does not have an active Stripe billing customer yet.',
      );
    }

    const baseUrl = this.config.appBaseUrl.replace(/\/+$/, '');
    const returnUrl = input.returnUrl ?? `${baseUrl}/billing`;

    const session = await this.stripe.createPortalSession({
      customerId: billing.tenant.stripe_customer_id,
      returnUrl,
    });

    if (this.auditService) {
      await this.auditService.record({
        tenantId: input.tenantId,
        actorId: input.actorUserId,
        action: 'billing.portal_opened',
        targetType: 'tenant',
        targetId: input.tenantId,
        metadata: { after: { stripe_customer_id: billing.tenant.stripe_customer_id } },
        ipAddress: input.requestMeta?.ipAddress ?? null,
        userAgent: input.requestMeta?.userAgent ?? null,
      });
    }

    return { portal_url: session.url };
  }
}
