'use client';

import { useQuery } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { useAuth } from '@/providers/AppProviders';

export function WorkspaceSwitcher() {
  const { api, activeTenant, isSwitching, switchOrg, createOrg } = useAuth();
  const [isOpen, setIsOpen] = useState(false);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [orgName, setOrgName] = useState('');
  const [orgSlug, setOrgSlug] = useState('');
  const [error, setError] = useState<string | null>(null);

  const tenantsQuery = useQuery({
    queryKey: ['tenants'],
    queryFn: () => api.listTenants(),
    enabled: Boolean(activeTenant),
  });

  const tenants = tenantsQuery.data?.tenants ?? (activeTenant ? [activeTenant] : []);

  async function handleSelectTenant(tenantId: string) {
    setError(null);
    setIsOpen(false);
    setShowCreateForm(false);
    try {
      await switchOrg(tenantId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to switch organization.');
    }
  }

  async function handleCreateOrg(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!orgName.trim()) {
      setError('Organization name is required.');
      return;
    }

    try {
      await createOrg({
        name: orgName.trim(),
        slug: orgSlug.trim() || undefined,
      });
      setOrgName('');
      setOrgSlug('');
      setShowCreateForm(false);
      setIsOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create organization.');
    }
  }

  if (!activeTenant) {
    return null;
  }

  return (
    <div className="workspace-switcher">
      <button
        type="button"
        className="switcher-trigger"
        aria-expanded={isOpen}
        aria-haspopup="listbox"
        disabled={isSwitching}
        onClick={() => setIsOpen((prev) => !prev)}
      >
        <div className="switcher-active">
          <span className="switcher-avatar" aria-hidden="true">
            {activeTenant.name.slice(0, 1).toUpperCase()}
          </span>
          <div className="switcher-meta">
            <span className="switcher-name">
              {isSwitching ? 'Switching workspace…' : activeTenant.name}
            </span>
            <span className="switcher-role">{activeTenant.role}</span>
          </div>
        </div>
        <span className="switcher-chevron" aria-hidden="true">
          {isOpen ? '▲' : '▼'}
        </span>
      </button>

      {error && <p className="form-error">{error}</p>}

      {isOpen && (
        <div className="switcher-menu" role="listbox" aria-label="Organizations">
          <div className="switcher-section-label">Your Organizations</div>

          <ul className="switcher-list">
            {tenants.map((tenant) => {
              const isCurrent = tenant.id === activeTenant.id;
              return (
                <li key={tenant.id}>
                  <button
                    type="button"
                    role="option"
                    aria-selected={isCurrent}
                    className={`switcher-item ${isCurrent ? 'is-active' : ''}`}
                    disabled={isSwitching}
                    onClick={() => handleSelectTenant(tenant.id)}
                  >
                    <span>{tenant.name}</span>
                    <span className="switcher-badge">{tenant.role}</span>
                  </button>
                </li>
              );
            })}
          </ul>

          <div className="switcher-divider" />

          {!showCreateForm ? (
            <button
              type="button"
              className="switcher-create-btn"
              onClick={() => {
                setError(null);
                setShowCreateForm(true);
              }}
            >
              + Create Organization
            </button>
          ) : (
            <form className="switcher-create-form" onSubmit={handleCreateOrg}>
              <input
                type="text"
                placeholder="Organization name"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                required
              />
              <input
                type="text"
                placeholder="URL slug (optional, e.g. acme-corp)"
                value={orgSlug}
                onChange={(e) => setOrgSlug(e.target.value)}
              />
              <div className="switcher-create-actions">
                <button type="submit" disabled={isSwitching}>
                  Create
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => setShowCreateForm(false)}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}
        </div>
      )}
    </div>
  );
}
