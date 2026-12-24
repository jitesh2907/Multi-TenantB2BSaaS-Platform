'use client';

import { useMutation, useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'next/navigation';
import { Suspense, useState } from 'react';
import { WorkspaceShell } from '@/components/WorkspaceShell';
import {
  computeQuotaBar,
  formatPlanPrice,
  formatShortDate,
  getSubscriptionStatusBadge,
} from '@/lib/billingHelpers';
import { hasRolePermission } from '@/lib/rbac';
import type { PlanTier } from '@/lib/types';
import { useAuth } from '@/providers/AppProviders';

function QuotaBarRow({
  label,
  used,
  limit,
  note,
}: {
  label: string;
  used: number;
  limit: number;
  note?: string;
}) {
  const bar = computeQuotaBar(used, limit);
  const fillClass = bar.atLimit
    ? 'progress-fill is-danger'
    : bar.nearLimit
      ? 'progress-fill is-warning'
      : 'progress-fill';

  return (
    <div className="quota-card">
      <div className="quota-card-head">
        <strong>{label}</strong>
        <span>
          {used.toLocaleString()} / {limit.toLocaleString()}
        </span>
      </div>
      <div
        className="progress-track"
        role="progressbar"
        aria-label={label}
        aria-valuenow={used}
        aria-valuemin={0}
        aria-valuemax={limit}
      >
        <div className={fillClass} style={{ width: `${bar.percent}%` }} />
      </div>
      <div className="quota-card-foot">
        <span className="muted">{note ?? `${bar.percent}% used`}</span>
        {bar.atLimit && <span className="lock-badge">Limit reached</span>}
      </div>
    </div>
  );
}

function BillingSettingsContent() {
  const searchParams = useSearchParams();
  const { api, activeTenant, isSwitching } = useAuth();
  const [actionError, setActionError] = useState<string | null>(null);

  const checkoutSuccess = searchParams.get('success') === 'true';
  const checkoutCanceled = searchParams.get('canceled') === 'true';

  const statusQuery = useQuery({
    queryKey: ['billing-status', activeTenant?.id],
    queryFn: () => api.getBillingStatus(),
    enabled: Boolean(activeTenant && !isSwitching),
  });

  const plansQuery = useQuery({
    queryKey: ['billing-plans', activeTenant?.id],
    queryFn: () => api.listBillingPlans(),
    enabled: Boolean(activeTenant && !isSwitching),
  });

  const checkoutMutation = useMutation({
    mutationFn: (planId: PlanTier) => api.createCheckoutSession({ planId }),
    onSuccess: (data) => {
      setActionError(null);
      window.location.assign(data.checkout_url);
    },
    onError: (err) => setActionError(err.message),
  });

  const portalMutation = useMutation({
    mutationFn: () => api.createPortalSession(),
    onSuccess: (data) => {
      setActionError(null);
      window.location.assign(data.portal_url);
    },
    onError: (err) => setActionError(err.message),
  });

  if (!activeTenant) {
    return null;
  }

  const canManageBilling = hasRolePermission(activeTenant.role, 'org:manage');
  const statusData = statusQuery.data;
  const plans = plansQuery.data?.plans ?? [];

  const statusBadge = statusData
    ? getSubscriptionStatusBadge({
        status: statusData.subscription.status,
        cancelAtPeriodEnd: statusData.subscription.cancel_at_period_end,
        currentPeriodEnd: statusData.subscription.current_period_end,
      })
    : null;

  const renewalDateFormatted = formatShortDate(
    statusData?.subscription.current_period_end ?? null,
  );
  const hasCustomer = Boolean(statusData?.subscription.stripe_customer_id);

  return (
    <>
      <header className="page-header page-header-row">
        <div>
          <h1>Billing &amp; Plans — {activeTenant.name}</h1>
          <p>Subscription status, live quota usage, and Stripe billing management.</p>
        </div>

        {canManageBilling && hasCustomer && (
          <button
            type="button"
            className="btn-secondary"
            disabled={portalMutation.isPending}
            onClick={() => portalMutation.mutate()}
          >
            {portalMutation.isPending ? 'Opening Portal…' : 'Manage Billing & Invoices'}
          </button>
        )}
      </header>

      {checkoutSuccess && (
        <div className="info-banner" role="status">
          Stripe Checkout completed. Plan changes activate automatically once the verified Stripe
          webhook settles.
        </div>
      )}

      {checkoutCanceled && (
        <div className="info-banner" role="status">
          Checkout was canceled. Your current subscription has not changed.
        </div>
      )}

      {statusData?.billing_warning && (
        <div className="warning-banner" role="alert">
          <div className="page-header-row">
            <div>
              <strong>Payment Past Due:</strong> {statusData.billing_warning.message}
            </div>
            {canManageBilling && hasCustomer && (
              <button
                type="button"
                className="btn-secondary"
                disabled={portalMutation.isPending}
                onClick={() => portalMutation.mutate()}
              >
                Update Payment Method
              </button>
            )}
          </div>
        </div>
      )}

      {actionError && <p className="form-error">{actionError}</p>}

      {!canManageBilling && (
        <div className="info-banner">
          You have read-only billing visibility as <strong>{activeTenant.role}</strong>. Only
          organization Owners can upgrade plans or open the Stripe Customer Portal.
        </div>
      )}

      <section className="panel">
        {statusQuery.isPending ? (
          <p className="muted">Loading subscription status…</p>
        ) : statusQuery.error ? (
          <p className="form-error">{statusQuery.error.message}</p>
        ) : statusData && statusBadge ? (
          <>
            <div className="billing-summary-header">
              <div className="billing-plan-headline">
                <span className="plan-badge">{statusData.effective_plan.name} Plan</span>
                <span className={`billing-status-pill tone-${statusBadge.tone}`}>
                  {statusBadge.label}
                </span>
                {statusData.effective_plan.id !== statusData.plan.id && (
                  <span className="muted" style={{ fontSize: '0.84rem' }}>
                    (Subscribed: {statusData.plan.name})
                  </span>
                )}
              </div>

              <div className="muted" style={{ fontSize: '0.88rem' }}>
                {renewalDateFormatted ? (
                  statusData.subscription.cancel_at_period_end ? (
                    <span>Ends on {renewalDateFormatted}</span>
                  ) : (
                    <span>Renews on {renewalDateFormatted}</span>
                  )
                ) : (
                  <span>Free tier — no renewal scheduled</span>
                )}
              </div>
            </div>

            <div className="quota-grid">
              <QuotaBarRow
                label="Seats used"
                used={statusData.quota_usage.members.used}
                limit={statusData.quota_usage.members.limit}
                note={`${statusData.quota_usage.members.active} active, ${statusData.quota_usage.members.pending_invitations} pending invites`}
              />
              <QuotaBarRow
                label="Projects used"
                used={statusData.quota_usage.projects.used}
                limit={statusData.quota_usage.projects.limit}
              />
              <QuotaBarRow
                label="API Keys used"
                used={statusData.quota_usage.api_keys.used}
                limit={statusData.quota_usage.api_keys.limit}
              />
              <QuotaBarRow
                label="Monthly API requests"
                used={statusData.quota_usage.monthly_api_requests.used}
                limit={statusData.quota_usage.monthly_api_requests.limit}
                note={`Rate limit: ${statusData.quota_usage.rate_limit_per_min.toLocaleString()} req/min`}
              />
            </div>
          </>
        ) : null}
      </section>

      <section className="panel">
        <h2>Compare Plans</h2>
        {plansQuery.isPending ? (
          <p className="muted">Loading plans…</p>
        ) : plansQuery.error ? (
          <p className="form-error">{plansQuery.error.message}</p>
        ) : (
          <div className="plans-grid">
            {plans.map((plan) => {
              const isCurrent = statusData?.effective_plan.id === plan.id;
              const canCheckoutThis = Boolean(plan.stripe_price_id) && !isCurrent;

              return (
                <article
                  key={plan.id}
                  className={`plan-card ${isCurrent ? 'is-current' : ''}`}
                >
                  <div className="plan-card-head">
                    <h3>{plan.name}</h3>
                    {isCurrent && <span className="plan-badge">Current</span>}
                  </div>
                  <div className="plan-price">
                    {formatPlanPrice(plan.price_cents, plan.currency, plan.billing_interval)}
                  </div>

                  <ul className="plan-feature-list">
                    <li>Up to {plan.limits_json.max_members.toLocaleString()} team seats</li>
                    <li>Up to {plan.limits_json.max_projects.toLocaleString()} projects</li>
                    <li>Up to {plan.limits_json.max_api_keys.toLocaleString()} active API keys</li>
                    <li>
                      {plan.limits_json.rate_limit_per_min.toLocaleString()} req/min rate limit
                    </li>
                    <li>
                      {plan.limits_json.monthly_api_quota.toLocaleString()} monthly API requests
                    </li>
                    <li>
                      {plan.features_json.audit_log_export ? '✓' : '—'} Audit Log CSV Export
                    </li>
                    <li>
                      {plan.features_json.custom_webhooks ? '✓' : '—'} Custom Webhooks
                    </li>
                    <li>
                      {plan.features_json.priority_support ? '✓' : '—'} Priority Support
                    </li>
                  </ul>

                  <div className="plan-card-actions">
                    {isCurrent ? (
                      <button type="button" className="btn-secondary" disabled>
                        Current Plan
                      </button>
                    ) : canCheckoutThis ? (
                      <button
                        type="button"
                        disabled={!canManageBilling || checkoutMutation.isPending}
                        onClick={() => checkoutMutation.mutate(plan.id)}
                      >
                        {checkoutMutation.isPending
                          ? 'Redirecting…'
                          : `Upgrade to ${plan.name}`}
                      </button>
                    ) : (
                      <button type="button" className="btn-secondary" disabled>
                        Included Base Tier
                      </button>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>
    </>
  );
}

export default function BillingSettingsPage() {
  return (
    <WorkspaceShell>
      <Suspense fallback={<p className="muted">Loading billing settings…</p>}>
        <BillingSettingsContent />
      </Suspense>
    </WorkspaceShell>
  );
}
