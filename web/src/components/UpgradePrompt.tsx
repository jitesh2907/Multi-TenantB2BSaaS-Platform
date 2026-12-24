'use client';

import Link from 'next/link';
import { useState } from 'react';
import type { UpgradePromptContext } from '@/lib/billingHelpers';
import { hasRolePermission } from '@/lib/rbac';
import { useAuth } from '@/providers/AppProviders';

interface UpgradePromptProps {
  context: UpgradePromptContext;
  onDismiss?: () => void;
}

export function LockBadge({ label = 'Pro' }: { label?: string }) {
  return (
    <span className="lock-badge" aria-label={`Locked: ${label}`}>
      <span aria-hidden="true">🔒</span> {label}
    </span>
  );
}

export function UpgradeBanner({ context, onDismiss }: UpgradePromptProps) {
  const { api, activeTenant } = useAuth();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const isOwner = activeTenant ? hasRolePermission(activeTenant.role, 'org:manage') : false;

  async function handleQuickUpgrade() {
    setErr(null);
    setBusy(true);
    try {
      const { checkout_url } = await api.createCheckoutSession({
        planId: context.recommendedPlan,
      });
      window.location.assign(checkout_url);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Unable to start checkout.');
      setBusy(false);
    }
  }

  return (
    <div className="upgrade-banner" role="status">
      <div className="upgrade-banner-copy">
        <div className="upgrade-banner-title">
          <LockBadge label={context.badgeText} />
          <strong>{context.title}</strong>
        </div>
        <p className="muted" style={{ margin: '0.25rem 0 0' }}>
          {context.description}
        </p>
        {err && <p className="form-error">{err}</p>}
      </div>

      <div className="row-actions">
        {isOwner ? (
          <button type="button" disabled={busy} onClick={handleQuickUpgrade}>
            {busy
              ? 'Redirecting…'
              : `Upgrade to ${context.recommendedPlan === 'enterprise' ? 'Enterprise' : 'Pro'}`}
          </button>
        ) : (
          <Link href="/settings/billing" className="btn-link-secondary">
            View Plans
          </Link>
        )}
        {onDismiss && (
          <button type="button" className="btn-secondary" onClick={onDismiss}>
            Dismiss
          </button>
        )}
      </div>
    </div>
  );
}

export function UpgradeModal({
  context,
  onClose,
}: {
  context: UpgradePromptContext;
  onClose: () => void;
}) {
  const { api, activeTenant } = useAuth();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const isOwner = activeTenant ? hasRolePermission(activeTenant.role, 'org:manage') : false;

  async function handleCheckout() {
    setErr(null);
    setBusy(true);
    try {
      const { checkout_url } = await api.createCheckoutSession({
        planId: context.recommendedPlan,
      });
      window.location.assign(checkout_url);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Unable to start Stripe Checkout.');
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <section
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-label={context.title}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="upgrade-banner-title" style={{ marginBottom: '0.6rem' }}>
          <LockBadge label={context.badgeText} />
        </div>
        <h2 style={{ marginTop: 0 }}>{context.title}</h2>
        <p className="muted" style={{ marginTop: 0, lineHeight: 1.5 }}>
          {context.description}
        </p>
        {!isOwner && (
          <p className="muted" style={{ fontSize: '0.84rem' }}>
            Only workspace Owners can initiate billing changes. Ask your organization Owner to
            upgrade on the Billing &amp; Plans page.
          </p>
        )}
        {err && <p className="form-error">{err}</p>}

        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Close
          </button>
          <Link href="/settings/billing" className="btn-link-secondary" onClick={onClose}>
            Compare Plans
          </Link>
          {isOwner && (
            <button type="button" disabled={busy} onClick={handleCheckout}>
              {busy
                ? 'Launching Stripe…'
                : `Upgrade to ${context.recommendedPlan === 'enterprise' ? 'Enterprise' : 'Pro'}`}
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
