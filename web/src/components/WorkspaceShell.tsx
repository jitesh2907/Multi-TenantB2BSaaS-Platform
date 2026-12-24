'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, type ReactNode } from 'react';
import { WorkspaceSwitcher } from '@/components/WorkspaceSwitcher';
import { hasRolePermission } from '@/lib/rbac';
import { useAuth } from '@/providers/AppProviders';

export function WorkspaceShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, activeTenant, isHydrating, logout } = useAuth();

  useEffect(() => {
    if (!isHydrating && !user) {
      router.replace('/login');
    }
  }, [isHydrating, router, user]);

  if (isHydrating || !user || !activeTenant) {
    return (
      <div className="loading-screen">
        <p>Loading workspace…</p>
      </div>
    );
  }

  const canViewAuditLogs = hasRolePermission(activeTenant.role, 'audit_logs:read');
  const canManageApiKeys = hasRolePermission(activeTenant.role, 'api_keys:manage');

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <WorkspaceSwitcher />

        <nav className="sidebar-nav" aria-label="Workspace navigation">
          <Link href="/" className={`nav-item ${pathname === '/' ? 'is-active' : ''}`}>
            Projects
          </Link>
          <Link
            href="/settings/team"
            className={`nav-item ${pathname === '/settings/team' ? 'is-active' : ''}`}
          >
            Team Settings
          </Link>
          {canManageApiKeys && (
            <Link
              href="/settings/api-keys"
              className={`nav-item ${pathname === '/settings/api-keys' ? 'is-active' : ''}`}
            >
              API Keys
            </Link>
          )}
          <Link
            href="/usage"
            className={`nav-item ${pathname === '/usage' ? 'is-active' : ''}`}
          >
            Usage &amp; Limits
          </Link>
          <Link
            href="/settings/billing"
            className={`nav-item ${pathname === '/settings/billing' ? 'is-active' : ''}`}
          >
            Billing &amp; Plans
          </Link>
          {canViewAuditLogs && (
            <Link
              href="/audit-logs"
              className={`nav-item ${pathname === '/audit-logs' ? 'is-active' : ''}`}
            >
              Audit Logs
            </Link>
          )}
        </nav>

        <div className="sidebar-footer">
          <div className="user-summary">
            <strong>{user.fullName}</strong>
            <span>{user.email}</span>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={async () => {
              await logout();
              router.replace('/login');
            }}
          >
            Log out
          </button>
        </div>
      </aside>

      <main className="main-content">{children}</main>
    </div>
  );
}
