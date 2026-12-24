import { verifyStripeWebhookSignature, type StripeWebhookEvent } from '../billing/stripeClient.ts';
import type { AuthConfig } from '../config.ts';
import type { TenantRateLimiter } from '../rateLimit/rateLimiter.ts';
import type {
  BillingRepository,
  RedisClient,
  SubscriptionStatus,
  TenantPlan,
  TenantRecord,
} from '../stores/types.ts';
import type { AuditService } from './auditService.ts';

export interface BackgroundSideEffect {
  type: 'billing.payment_failed_email' | 'billing.subscription_updated_email';
  tenantId: string;
  eventId: string;
  payload: Record<string, unknown>;
}

export interface BackgroundJobQueue {
  enqueue(job: BackgroundSideEffect): void;
}

export class InProcessBackgroundQueue implements BackgroundJobQueue {
  private readonly handler?: (job: BackgroundSideEffect) => Promise<void> | void;
  private readonly pending: Promise<void>[] = [];

  constructor(handler?: (job: BackgroundSideEffect) => Promise<void> | void) {
    this.handler = handler;
  }

  enqueue(job: BackgroundSideEffect): void {
    const task = Promise.resolve()
      .then(() => this.handler?.(job))
      .catch((err) => {
        console.error('[WEBHOOK_BG_JOB_ERROR]', job.type, err);
      });
    this.pending.push(task);
  }

  async drain(): Promise<void> {
    await Promise.all(this.pending.splice(0, this.pending.length));
  }
}

const VALID_SUBSCRIPTION_STATUSES = new Set<SubscriptionStatus>([
  'active',
  'trialing',
  'past_due',
  'canceled',
  'unpaid',
]);

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function asMetadata(obj: Record<string, unknown>): Record<string, unknown> {
  const m = obj.metadata;
  return m && typeof m === 'object' ? (m as Record<string, unknown>) : {};
}

function unixSecondsToDate(value: unknown): Date | null {
  return typeof value === 'number' && Number.isFinite(value) ? new Date(value * 1000) : null;
}

export class BillingWebhookService {
  private readonly billingRepo: BillingRepository;
  private readonly redis: RedisClient;
  private readonly rateLimiter?: TenantRateLimiter;
  private readonly auditService?: AuditService;
  private readonly backgroundQueue: BackgroundJobQueue;
  private readonly config: AuthConfig;
  private readonly nowSeconds: () => number;

  constructor(deps: {
    billingRepo: BillingRepository;
    redis: RedisClient;
    rateLimiter?: TenantRateLimiter;
    auditService?: AuditService;
    backgroundQueue?: BackgroundJobQueue;
    config: AuthConfig;
    nowSeconds?: () => number;
  }) {
    this.billingRepo = deps.billingRepo;
    this.redis = deps.redis;
    this.rateLimiter = deps.rateLimiter;
    this.auditService = deps.auditService;
    this.backgroundQueue = deps.backgroundQueue ?? new InProcessBackgroundQueue();
    this.config = deps.config;
    this.nowSeconds = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  private async invalidateTenantPlanCache(tenantId: string): Promise<void> {
    if (this.rateLimiter) {
      await this.rateLimiter.invalidatePlanCache(tenantId);
    } else {
      await this.redis.del(`tenant_plan:${tenantId}`);
    }
  }

  private async resolveTenant(obj: Record<string, unknown>): Promise<TenantRecord | null> {
    const meta = asMetadata(obj);
    const subDetails =
      obj.subscription_details && typeof obj.subscription_details === 'object'
        ? (obj.subscription_details as Record<string, unknown>)
        : null;
    const subMeta = subDetails ? asMetadata(subDetails) : {};

    const metaTenantId = asString(meta.tenant_id) ?? asString(subMeta.tenant_id);
    if (metaTenantId) {
      const found = await this.billingRepo.getTenantBilling(metaTenantId);
      if (found) {
        return found.tenant;
      }
    }

    const customerId = asString(obj.customer);
    if (customerId) {
      return this.billingRepo.findTenantByStripeCustomerId(customerId);
    }

    return null;
  }

  private extractStripePriceId(obj: Record<string, unknown>): string | null {
    const items = obj.items as { data?: Array<{ price?: { id?: string } }> } | undefined;
    const itemPrice = items?.data?.[0]?.price?.id;
    if (typeof itemPrice === 'string' && itemPrice) {
      return itemPrice;
    }
    const planObj = obj.plan as { id?: string } | undefined;
    return typeof planObj?.id === 'string' && planObj.id ? planObj.id : null;
  }

  async handleStripeWebhook(
    rawBody: string,
    signatureHeader: string | undefined,
  ): Promise<{ received: true; deduplicated?: boolean; status: 'processed' | 'ignored' }> {
    const event: StripeWebhookEvent = verifyStripeWebhookSignature(
      rawBody,
      signatureHeader,
      this.config.stripeWebhookSecret,
      300,
      this.nowSeconds(),
    );

    // Atomic deduplication by Stripe event_id inside webhook_events
    const isNew = await this.billingRepo.recordWebhookEventIfNew({
      eventId: event.id,
      eventType: event.type,
      status: 'processed',
      payload: event as unknown as Record<string, unknown>,
    });

    if (!isNew) {
      return { received: true, deduplicated: true, status: 'ignored' };
    }

    try {
      const outcome = await this.dispatchEvent(event);
      if (outcome === 'ignored') {
        await this.billingRepo.updateWebhookEventStatus(event.id, 'ignored');
      }
      return { received: true, status: outcome };
    } catch (err) {
      await this.billingRepo.updateWebhookEventStatus(event.id, 'failed').catch(() => {});
      throw err;
    }
  }

  private async dispatchEvent(event: StripeWebhookEvent): Promise<'processed' | 'ignored'> {
    const obj = event.data?.object ?? {};
    const tenant = await this.resolveTenant(obj);
    if (!tenant) {
      return 'ignored';
    }

    const previousPlanId = tenant.plan_id;
    const previousStatus = tenant.subscription_status;

    if (event.type === 'checkout.session.completed') {
      const meta = asMetadata(obj);
      const customerId = asString(obj.customer);
      const subscriptionId = asString(obj.subscription);
      const metaPlanId = asString(meta.plan_id);
      const paidPlan =
        metaPlanId && obj.payment_status === 'paid' && tenant.plan_id === 'free'
          ? await this.billingRepo.findPlanById(metaPlanId)
          : null;

      await this.billingRepo.updateTenantSubscription({
        tenantId: tenant.id,
        ...(customerId ? { stripeCustomerId: customerId } : {}),
        ...(subscriptionId ? { stripeSubscriptionId: subscriptionId } : {}),
        ...(paidPlan ? { planId: paidPlan.id, subscriptionStatus: 'active' } : {}),
      });

      if (paidPlan && paidPlan.id !== previousPlanId) {
        await this.invalidateTenantPlanCache(tenant.id);
      }

      await this.recordBillingAudit(
        tenant.id,
        'billing.checkout_completed',
        event.id,
        { plan_id: previousPlanId, subscription_status: previousStatus },
        {
          plan_id: paidPlan?.id ?? previousPlanId,
          stripe_customer_id: customerId ?? tenant.stripe_customer_id,
          stripe_subscription_id: subscriptionId ?? tenant.stripe_subscription_id,
        },
      );
      if (paidPlan && paidPlan.id !== previousPlanId) {
        await this.recordBillingAudit(
          tenant.id,
          'billing.plan_changed',
          event.id,
          { plan_id: previousPlanId, subscription_status: previousStatus },
          { plan_id: paidPlan.id, subscription_status: 'active', trigger: event.type },
        );
      }
      return 'processed';
    }

    if (
      event.type === 'customer.subscription.created' ||
      event.type === 'customer.subscription.updated' ||
      event.type === 'customer.subscription.deleted'
    ) {
      const meta = asMetadata(obj);
      const customerId = asString(obj.customer);
      const subscriptionId = asString(obj.id);
      const rawStatus = asString(obj.status);
      const isDeleted = event.type === 'customer.subscription.deleted' || rawStatus === 'canceled';

      let nextPlanId: TenantPlan | undefined;
      if (isDeleted) {
        nextPlanId = 'free';
      } else {
        const priceId = this.extractStripePriceId(obj);
        const byPrice = priceId ? await this.billingRepo.findPlanByStripePriceId(priceId) : null;
        if (byPrice) {
          nextPlanId = byPrice.id;
        } else {
          const metaPlanId = asString(meta.plan_id);
          const byMeta = metaPlanId ? await this.billingRepo.findPlanById(metaPlanId) : null;
          if (byMeta) {
            nextPlanId = byMeta.id;
          }
        }
      }

      const nextStatus: SubscriptionStatus = isDeleted
        ? 'canceled'
        : rawStatus && VALID_SUBSCRIPTION_STATUSES.has(rawStatus as SubscriptionStatus)
          ? (rawStatus as SubscriptionStatus)
          : tenant.subscription_status;

      const currentPeriodEnd = unixSecondsToDate(obj.current_period_end);
      const cancelAtPeriodEnd =
        typeof obj.cancel_at_period_end === 'boolean' ? obj.cancel_at_period_end : undefined;
      const nextPastDueSince =
        nextStatus === 'past_due'
          ? previousStatus === 'past_due' && tenant.past_due_since
            ? tenant.past_due_since
            : new Date()
          : null;

      await this.billingRepo.updateTenantSubscription({
        tenantId: tenant.id,
        ...(nextPlanId !== undefined ? { planId: nextPlanId } : {}),
        ...(customerId ? { stripeCustomerId: customerId } : {}),
        ...(subscriptionId ? { stripeSubscriptionId: subscriptionId } : {}),
        subscriptionStatus: nextStatus,
        ...(currentPeriodEnd !== null ? { currentPeriodEnd } : {}),
        ...(cancelAtPeriodEnd !== undefined ? { cancelAtPeriodEnd } : {}),
        pastDueSince: nextPastDueSince,
      });

      if (nextPlanId !== previousPlanId || nextStatus !== previousStatus) {
        await this.invalidateTenantPlanCache(tenant.id);
      }

      const subAuditAction =
        event.type === 'customer.subscription.created'
          ? 'billing.subscription_created'
          : event.type === 'customer.subscription.deleted'
            ? 'billing.subscription_deleted'
            : 'billing.subscription_updated';
      await this.recordBillingAudit(
        tenant.id,
        subAuditAction,
        event.id,
        {
          plan_id: previousPlanId,
          subscription_status: previousStatus,
          cancel_at_period_end: tenant.cancel_at_period_end,
        },
        {
          plan_id: nextPlanId ?? previousPlanId,
          subscription_status: nextStatus,
          cancel_at_period_end: cancelAtPeriodEnd ?? tenant.cancel_at_period_end,
          current_period_end: currentPeriodEnd?.toISOString() ?? null,
        },
      );
      if (nextPlanId && nextPlanId !== previousPlanId) {
        await this.recordBillingAudit(
          tenant.id,
          'billing.plan_changed',
          event.id,
          { plan_id: previousPlanId, subscription_status: previousStatus },
          { plan_id: nextPlanId, subscription_status: nextStatus, trigger: event.type },
        );
      }

      this.backgroundQueue.enqueue({
        type: 'billing.subscription_updated_email',
        tenantId: tenant.id,
        eventId: event.id,
        payload: {
          previous_plan_id: previousPlanId,
          plan_id: nextPlanId ?? previousPlanId,
          subscription_status: nextStatus,
        },
      });
      return 'processed';
    }

    if (event.type === 'invoice.paid') {
      const lines = obj.lines as { data?: Array<{ period?: { end?: number } }> } | undefined;
      const periodEnd = unixSecondsToDate(lines?.data?.[0]?.period?.end);

      await this.billingRepo.updateTenantSubscription({
        tenantId: tenant.id,
        subscriptionStatus: 'active',
        ...(periodEnd !== null ? { currentPeriodEnd: periodEnd } : {}),
        pastDueSince: null,
      });

      if (previousStatus !== 'active') {
        await this.invalidateTenantPlanCache(tenant.id);
      }

      await this.recordBillingAudit(
        tenant.id,
        'billing.invoice_paid',
        event.id,
        { subscription_status: previousStatus },
        {
          subscription_status: 'active',
          invoice_id: asString(obj.id),
          current_period_end: periodEnd?.toISOString() ?? null,
        },
      );
      return 'processed';
    }

    if (event.type === 'invoice.payment_failed') {
      const pastDueSince =
        previousStatus === 'past_due' && tenant.past_due_since ? tenant.past_due_since : new Date();
      await this.billingRepo.updateTenantSubscription({
        tenantId: tenant.id,
        subscriptionStatus: 'past_due',
        pastDueSince,
      });

      if (previousStatus !== 'past_due') {
        await this.invalidateTenantPlanCache(tenant.id);
      }

      await this.recordBillingAudit(
        tenant.id,
        'billing.payment_failed',
        event.id,
        { subscription_status: previousStatus },
        { subscription_status: 'past_due', invoice_id: asString(obj.id) },
      );

      // Offload dunning email / alert off the webhook HTTP critical path
      this.backgroundQueue.enqueue({
        type: 'billing.payment_failed_email',
        tenantId: tenant.id,
        eventId: event.id,
        payload: {
          invoice_id: asString(obj.id),
          amount_due: obj.amount_due ?? null,
        },
      });
      return 'processed';
    }

    return 'ignored';
  }

  private async recordBillingAudit(
    tenantId: string,
    action: string,
    eventId: string,
    before: Record<string, unknown>,
    after: Record<string, unknown>,
  ): Promise<void> {
    if (!this.auditService) {
      return;
    }
    await this.auditService.record({
      tenantId,
      actorId: null, // System webhook event
      action,
      targetType: 'tenant',
      targetId: tenantId,
      metadata: { event_id: eventId, before, after },
    });
  }
}
