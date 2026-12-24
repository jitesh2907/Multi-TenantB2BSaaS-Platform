'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { LockBadge, UpgradeBanner } from '@/components/UpgradePrompt';
import { WorkspaceShell } from '@/components/WorkspaceShell';
import { isUpgradeRequiredError } from '@/lib/apiClient';
import {
  describeUpgradePrompt,
  upgradeContextFromApiError,
  type UpgradePromptContext,
} from '@/lib/billingHelpers';
import { hasRolePermission } from '@/lib/rbac';
import type { ApiKeyScope } from '@/lib/types';
import { useAuth } from '@/providers/AppProviders';

const AVAILABLE_SCOPES: Array<{ scope: ApiKeyScope; label: string }> = [
  { scope: 'projects:read', label: 'projects:read — Read projects & usage' },
  { scope: 'projects:write', label: 'projects:write — Create & edit projects' },
  { scope: 'projects:delete', label: 'projects:delete — Delete any project in org' },
  { scope: 'members:read', label: 'members:read — Read organization member list' },
  { scope: 'audit_logs:read', label: 'audit_logs:read — View & export audit logs' },
];

type ExpiryOption = 'never' | '7d' | '30d' | '90d' | '1y';

function computeExpiresAtIso(option: ExpiryOption): string | null {
  if (option === 'never') return null;
  const daysMap: Record<Exclude<ExpiryOption, 'never'>, number> = {
    '7d': 7,
    '30d': 30,
    '90d': 90,
    '1y': 365,
  };
  return new Date(Date.now() + daysMap[option] * 24 * 60 * 60 * 1000).toISOString();
}

function ApiKeysContent() {
  const queryClient = useQueryClient();
  const { api, activeTenant, isSwitching } = useAuth();

  const [isModalOpen, setIsModalOpen] = useState(false);
  const [keyName, setKeyName] = useState('');
  const [environment, setEnvironment] = useState<'live' | 'test'>('live');
  const [selectedScopes, setSelectedScopes] = useState<ApiKeyScope[]>(['projects:read']);
  const [expiryOption, setExpiryOption] = useState<ExpiryOption>('90d');
  const [createdPlaintextKey, setCreatedPlaintextKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [upgradePrompt, setUpgradePrompt] = useState<UpgradePromptContext | null>(null);

  const canManageKeys = activeTenant
    ? hasRolePermission(activeTenant.role, 'api_keys:manage')
    : false;

  const billingStatusQuery = useQuery({
    queryKey: ['billing-status', activeTenant?.id],
    queryFn: () => api.getBillingStatus(),
    enabled: Boolean(activeTenant && !isSwitching && canManageKeys),
  });

  const keysQuery = useQuery({
    queryKey: ['api-keys', activeTenant?.id],
    queryFn: () => api.listApiKeys(),
    enabled: Boolean(activeTenant && !isSwitching && canManageKeys),
  });

  const createMutation = useMutation({
    mutationFn: (input: {
      name: string;
      scopes: string[];
      environment: 'live' | 'test';
      expires_at: string | null;
    }) => api.createApiKey(input),
    onSuccess: async (res) => {
      setActionError(null);
      setUpgradePrompt(null);
      setCreatedPlaintextKey(res.plaintext_key);
      setCopiedKey(false);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['api-keys', activeTenant?.id] }),
        queryClient.invalidateQueries({ queryKey: ['billing-status', activeTenant?.id] }),
      ]);
    },
    onError: (err) => {
      if (isUpgradeRequiredError(err)) {
        setActionError(null);
        setUpgradePrompt(upgradeContextFromApiError(err));
      } else {
        setActionError(err.message);
      }
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (apiKeyId: string) => api.revokeApiKey(apiKeyId),
    onSuccess: async () => {
      setActionError(null);
      await queryClient.invalidateQueries({ queryKey: ['api-keys', activeTenant?.id] });
    },
    onError: (err) => setActionError(err.message),
  });

  if (!activeTenant) {
    return null;
  }

  if (!canManageKeys) {
    return (
      <section className="panel">
        <h1>API Keys</h1>
        <p className="muted">
          Only organization Owners and Admins can create or manage API keys.
        </p>
      </section>
    );
  }

  function toggleScope(scope: ApiKeyScope) {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  function openCreateModal() {
    setActionError(null);
    setKeyName('');
    setEnvironment('live');
    setSelectedScopes(['projects:read']);
    setExpiryOption('90d');
    setCreatedPlaintextKey(null);
    setCopiedKey(false);
    setIsModalOpen(true);
  }

  function closeModal() {
    // Wipe show-once secret from client memory when closing
    setCreatedPlaintextKey(null);
    setIsModalOpen(false);
  }

  function handleCreateSubmit(e: FormEvent) {
    e.preventDefault();
    setActionError(null);
    if (!keyName.trim()) {
      setActionError('Key name is required.');
      return;
    }
    if (selectedScopes.length === 0) {
      setActionError('Select at least one scope.');
      return;
    }
    createMutation.mutate({
      name: keyName.trim(),
      scopes: selectedScopes,
      environment,
      expires_at: computeExpiresAtIso(expiryOption),
    });
  }

  async function handleCopyKey(secret: string) {
    try {
      await navigator.clipboard.writeText(secret);
      setCopiedKey(true);
    } catch {
      setCopiedKey(false);
    }
  }

  const apiKeyQuota = billingStatusQuery.data?.quota_usage.api_keys;
  const keysAtLimit = apiKeyQuota ? apiKeyQuota.used >= apiKeyQuota.limit : false;
  const effectiveUpgradePrompt =
    upgradePrompt ??
    (keysAtLimit && apiKeyQuota
      ? describeUpgradePrompt({
          resource: 'api_keys',
          current: apiKeyQuota.used,
          limit: apiKeyQuota.limit,
          planId: billingStatusQuery.data?.effective_plan.id,
        })
      : null);

  return (
    <>
      <header className="page-header page-header-row">
        <div>
          <h1>API Keys — {activeTenant.name}</h1>
          <p>Scoped machine credentials authenticated via Bearer or X-API-Key.</p>
        </div>
        <button
          type="button"
          className={keysAtLimit ? 'btn-secondary' : undefined}
          onClick={openCreateModal}
        >
          + Create API Key {keysAtLimit && <LockBadge label="Limit" />}
        </button>
      </header>

      {effectiveUpgradePrompt && !isModalOpen && (
        <div style={{ marginBottom: '1rem' }}>
          <UpgradeBanner
            context={effectiveUpgradePrompt}
            onDismiss={upgradePrompt ? () => setUpgradePrompt(null) : undefined}
          />
        </div>
      )}

      {actionError && !isModalOpen && <p className="form-error">{actionError}</p>}

      <section className="panel">
        {keysQuery.isPending ? (
          <p className="muted">Loading API keys…</p>
        ) : keysQuery.error ? (
          <p className="form-error">{keysQuery.error.message}</p>
        ) : keysQuery.data.api_keys.length === 0 ? (
          <p className="muted">No API keys created for this workspace yet.</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Key Prefix</th>
                <th>Scopes</th>
                <th>Status</th>
                <th>Last Used</th>
                <th>Expires</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {keysQuery.data.api_keys.map((key) => (
                <tr key={key.id}>
                  <td>
                    <strong>{key.name}</strong>
                  </td>
                  <td>
                    <code>{key.masked_key}</code>
                  </td>
                  <td>
                    <div className="scope-list">
                      {key.scopes.map((s) => (
                        <span key={s} className="role-pill">
                          {s}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`status-badge ${
                        key.status === 'active'
                          ? 'status-accepted'
                          : key.status === 'revoked'
                            ? 'status-revoked'
                            : 'status-expired'
                      }`}
                    >
                      {key.status}
                    </span>
                  </td>
                  <td>
                    {key.last_used_at ? new Date(key.last_used_at).toLocaleString() : 'Never'}
                  </td>
                  <td>
                    {key.expires_at ? new Date(key.expires_at).toLocaleDateString() : 'Never'}
                  </td>
                  <td>
                    {key.status === 'active' ? (
                      <button
                        type="button"
                        className="btn-danger"
                        disabled={revokeMutation.isPending}
                        onClick={() => revokeMutation.mutate(key.id)}
                      >
                        Revoke
                      </button>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {isModalOpen && (
        <div className="modal-backdrop" role="presentation" onClick={closeModal}>
          <section
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-label="Create API Key"
            onClick={(e) => e.stopPropagation()}
          >
            {!createdPlaintextKey ? (
              <>
                <h2>Create API Key</h2>
                <form className="auth-form" onSubmit={handleCreateSubmit}>
                  <label>
                    Key Name
                    <input
                      type="text"
                      placeholder="CI Pipeline Key"
                      value={keyName}
                      onChange={(e) => setKeyName(e.target.value)}
                      required
                    />
                  </label>

                  <div className="inline-form">
                    <label style={{ flex: 1 }}>
                      Environment
                      <select
                        value={environment}
                        onChange={(e) => setEnvironment(e.target.value as 'live' | 'test')}
                      >
                        <option value="live">Production (org_live_)</option>
                        <option value="test">Test (org_test_)</option>
                      </select>
                    </label>

                    <label style={{ flex: 1 }}>
                      Expiration
                      <select
                        value={expiryOption}
                        onChange={(e) => setExpiryOption(e.target.value as ExpiryOption)}
                      >
                        <option value="7d">7 days</option>
                        <option value="30d">30 days</option>
                        <option value="90d">90 days</option>
                        <option value="1y">1 year</option>
                        <option value="never">Never expires</option>
                      </select>
                    </label>
                  </div>

                  <fieldset className="scope-fieldset">
                    <legend>Scopes</legend>
                    {AVAILABLE_SCOPES.map((item) => (
                      <label key={item.scope} className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedScopes.includes(item.scope)}
                          onChange={() => toggleScope(item.scope)}
                        />
                        <span>{item.label}</span>
                      </label>
                    ))}
                  </fieldset>

                  {upgradePrompt ? (
                    <UpgradeBanner
                      context={upgradePrompt}
                      onDismiss={() => setUpgradePrompt(null)}
                    />
                  ) : (
                    actionError && <p className="form-error">{actionError}</p>
                  )}

                  <div className="modal-actions">
                    <button type="button" className="btn-secondary" onClick={closeModal}>
                      Cancel
                    </button>
                    <button type="submit" disabled={createMutation.isPending}>
                      {createMutation.isPending ? 'Generating…' : 'Create Key'}
                    </button>
                  </div>
                </form>
              </>
            ) : (
              <>
                <h2>Copy Your API Key</h2>
                <div className="warning-banner">
                  <strong>Save this secret now:</strong> For your security, this full key will
                  never be shown again.
                </div>

                <div className="secret-copy-box">
                  <code>{createdPlaintextKey}</code>
                </div>

                <div className="modal-actions">
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => handleCopyKey(createdPlaintextKey)}
                  >
                    {copiedKey ? 'Copied!' : 'Copy Your Key'}
                  </button>
                  <button type="button" onClick={closeModal}>
                    Done
                  </button>
                </div>
              </>
            )}
          </section>
        </div>
      )}
    </>
  );
}

export default function ApiKeysPage() {
  return (
    <WorkspaceShell>
      <ApiKeysContent />
    </WorkspaceShell>
  );
}
