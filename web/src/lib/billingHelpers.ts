import type { ApiError } from './apiClient.ts';
import type { BillingSubscriptionStatus } from './types.ts';

export interface SubscriptionStatusBadge {
  label: string;
  tone: 'active' | 'warning' | 'danger' | 'neutral';
}

export interface QuotaBarMetrics {
  used: number;
  limit: number;
  percent: number;
  atLimit: boolean;
  nearLimit: boolean;
}

export interface UpgradePromptContext {
  title: string;
  description: string;
  recommendedPlan: 'pro' | 'enterprise';
  badgeText: string;
}

export function formatShortDate(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return date.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

export function formatPlanPrice(
  priceCents: number,
  currency: string,
  interval: 'monthly' | 'annual',
): string {
  const symbol = currency.toLowerCase() === 'usd' ? '$' : `${currency.toUpperCase()} `;
  const dollars = priceCents % 100 === 0 ? String(priceCents / 100) : (priceCents / 100).toFixed(2);
  return `${symbol}${dollars} / ${interval === 'annual' ? 'yr' : 'mo'}`;
}

export function getSubscriptionStatusBadge(input: {
  status: BillingSubscriptionStatus;
  cancelAtPeriodEnd: boolean;
  currentPeriodEnd: string | null;
}): SubscriptionStatusBadge {
  const formattedEnd = formatShortDate(input.currentPeriodEnd);

  if (input.status === 'past_due') {
    return { label: 'Past Due', tone: 'warning' };
  }
  if (input.status === 'unpaid') {
    return { label: 'Unpaid', tone: 'danger' };
  }
  if (input.status === 'canceled') {
    return { label: 'Canceled', tone: 'neutral' };
  }
  if (input.cancelAtPeriodEnd) {
    return {
      label: formattedEnd ? `Cancels on ${formattedEnd}` : 'Cancels at period end',
      tone: 'warning',
    };
  }
  if (input.status === 'trialing') {
    return { label: 'Trialing', tone: 'active' };
  }
  return { label: 'Active', tone: 'active' };
}

export function computeQuotaBar(used: number, limit: number): QuotaBarMetrics {
  const safeLimit = Math.max(1, limit);
  const rawPct = Math.round((used / safeLimit) * 100);
  const percent = Math.min(100, Math.max(0, rawPct));
  return {
    used,
    limit,
    percent,
    atLimit: used >= limit,
    nearLimit: used < limit && percent >= 80,
  };
}

export function describeUpgradePrompt(input: {
  resource?: 'members' | 'projects' | 'api_keys';
  feature?: 'audit_log_export' | 'custom_webhooks' | 'priority_support';
  current?: number;
  limit?: number;
  planId?: string;
}): UpgradePromptContext {
  if (input.feature === 'audit_log_export') {
    return {
      title: 'Unlock Audit Log CSV Export',
      description:
        'Audit log CSV exports are included on the Pro and Enterprise plans so compliance teams can archive full workspace activity.',
      recommendedPlan: 'pro',
      badgeText: 'Pro Feature',
    };
  }

  if (input.resource === 'members') {
    return {
      title: 'Seat Limit Reached',
      description:
        input.current !== undefined && input.limit !== undefined
          ? `Your workspace is using ${input.current} of ${input.limit} seats (active members + pending invites). Upgrade to Pro for up to 25 seats.`
          : 'Your workspace has reached its plan seat limit. Upgrade to Pro for up to 25 seats.',
      recommendedPlan: input.planId === 'pro' ? 'enterprise' : 'pro',
      badgeText: 'Seat Limit',
    };
  }

  if (input.resource === 'api_keys') {
    return {
      title: 'API Key Limit Reached',
      description:
        input.current !== undefined && input.limit !== undefined
          ? `Your workspace already has ${input.current} of ${input.limit} active API keys. Upgrade to Pro for up to 20 API keys.`
          : 'Your workspace has reached its active API key limit. Upgrade to Pro for up to 20 API keys.',
      recommendedPlan: input.planId === 'pro' ? 'enterprise' : 'pro',
      badgeText: 'API Key Limit',
    };
  }

  return {
    title: 'Project Limit Reached',
    description:
      input.current !== undefined && input.limit !== undefined
        ? `Your workspace currently has ${input.current} projects on a ${input.limit}-project limit. Upgrade to Pro for up to 50 projects.`
        : 'Your workspace has reached its project limit. Upgrade to Pro to create more projects.',
    recommendedPlan: input.planId === 'pro' ? 'enterprise' : 'pro',
    badgeText: 'Plan Limit',
  };
}

export function upgradeContextFromApiError(err: ApiError): UpgradePromptContext {
  const details = err.details ?? {};
  return describeUpgradePrompt({
    resource: details.resource as 'members' | 'projects' | 'api_keys' | undefined,
    feature: details.feature as 'audit_log_export' | 'custom_webhooks' | 'priority_support' | undefined,
    current: typeof details.current === 'number' ? details.current : undefined,
    limit: typeof details.limit === 'number' ? details.limit : undefined,
    planId: typeof details.plan_id === 'string' ? details.plan_id : undefined,
  });
}
