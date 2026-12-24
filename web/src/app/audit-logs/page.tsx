'use client';

import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { LockBadge, UpgradeModal } from '@/components/UpgradePrompt';
import { WorkspaceShell } from '@/components/WorkspaceShell';
import { isUpgradeRequiredError } from '@/lib/apiClient';
import {
  describeUpgradePrompt,
  upgradeContextFromApiError,
  type UpgradePromptContext,
} from '@/lib/billingHelpers';
import { hasRolePermission } from '@/lib/rbac';
import type { AuditLogItem } from '@/lib/types';
import { useAuth } from '@/providers/AppProviders';

function getActionBadgeVariant(action: string): 'create' | 'update' | 'danger' | 'neutral' {
  if (/(created|accepted|invited)$/.test(action)) return 'create';
  if (/(updated|resent|transferred)$/.test(action)) return 'update';
  if (/(deleted|revoked|removed|left)$/.test(action)) return 'danger';
  return 'neutral';
}

function AuditLogsContent() {
  const { api, activeTenant, isSwitching } = useAuth();

  const [searchText, setSearchText] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [actorIdFilter, setActorIdFilter] = useState('');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [page, setPage] = useState(1);
  const [selectedLog, setSelectedLog] = useState<AuditLogItem | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [upgradeModal, setUpgradeModal] = useState<UpgradePromptContext | null>(null);

  const canReadAuditLogs = activeTenant
    ? hasRolePermission(activeTenant.role, 'audit_logs:read')
    : false;

  const billingStatusQuery = useQuery({
    queryKey: ['billing-status', activeTenant?.id],
    queryFn: () => api.getBillingStatus(),
    enabled: Boolean(activeTenant && !isSwitching && canReadAuditLogs),
  });

  const exportLocked = billingStatusQuery.data
    ? !billingStatusQuery.data.features.audit_log_export
    : false;

  const logsQuery = useQuery({
    queryKey: [
      'audit-logs',
      activeTenant?.id,
      actionFilter,
      actorIdFilter,
      fromDate,
      toDate,
      page,
    ],
    queryFn: () =>
      api.listAuditLogs({
        action: actionFilter.trim() || undefined,
        actorId: actorIdFilter.trim() || undefined,
        from: fromDate ? new Date(fromDate).toISOString() : undefined,
        to: toDate ? new Date(toDate).toISOString() : undefined,
        page,
        limit: 20,
      }),
    enabled: Boolean(activeTenant && !isSwitching && canReadAuditLogs),
  });

  const visibleLogs = useMemo(() => {
    const items = logsQuery.data?.audit_logs ?? [];
    const q = searchText.trim().toLowerCase();
    if (!q) {
      return items;
    }
    return items.filter(
      (log) =>
        log.action.toLowerCase().includes(q) ||
        log.target_type.toLowerCase().includes(q) ||
        log.target_id.toLowerCase().includes(q) ||
        (log.actor_id ?? 'system').toLowerCase().includes(q) ||
        JSON.stringify(log.metadata).toLowerCase().includes(q),
    );
  }, [logsQuery.data?.audit_logs, searchText]);

  async function handleDownloadCsv() {
    if (!activeTenant) return;
    if (exportLocked) {
      setUpgradeModal(
        describeUpgradePrompt({
          feature: 'audit_log_export',
          planId: billingStatusQuery.data?.effective_plan.id,
        }),
      );
      return;
    }
    setExportError(null);
    setDownloading(true);
    try {
      const blob = await api.downloadAuditLogsCsv({
        action: actionFilter.trim() || undefined,
        actorId: actorIdFilter.trim() || undefined,
        from: fromDate ? new Date(fromDate).toISOString() : undefined,
        to: toDate ? new Date(toDate).toISOString() : undefined,
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `audit-logs-${activeTenant.slug}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      if (isUpgradeRequiredError(err)) {
        setUpgradeModal(upgradeContextFromApiError(err));
      } else {
        setExportError(err instanceof Error ? err.message : 'Failed to export CSV.');
      }
    } finally {
      setDownloading(false);
    }
  }

  if (!activeTenant) {
    return null;
  }

  if (!canReadAuditLogs) {
    return (
      <section className="panel">
        <h1>Audit Logs</h1>
        <p className="muted">
          Access denied. Only organization Owners and Admins can view or export audit logs.
        </p>
      </section>
    );
  }

  return (
    <>
      <header className="page-header page-header-row">
        <div>
          <h1>Audit Logs — {activeTenant.name}</h1>
          <p>Append-only activity history scoped to the active organization.</p>
        </div>
        <button
          type="button"
          className={exportLocked ? 'btn-secondary' : undefined}
          disabled={downloading}
          onClick={handleDownloadCsv}
        >
          {downloading ? 'Exporting…' : 'Download CSV'}{' '}
          {exportLocked && <LockBadge label="Pro" />}
        </button>
      </header>

      {exportError && <p className="form-error">{exportError}</p>}

      <section className="panel">
        <div className="filter-grid">
          <input
            type="search"
            placeholder="Search table (action, target, metadata…)"
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
          />
          <input
            type="text"
            placeholder="Filter action (e.g. member.invited)"
            value={actionFilter}
            onChange={(e) => {
              setPage(1);
              setActionFilter(e.target.value);
            }}
          />
          <input
            type="text"
            placeholder="Filter actor UUID"
            value={actorIdFilter}
            onChange={(e) => {
              setPage(1);
              setActorIdFilter(e.target.value);
            }}
          />
          <input
            type="datetime-local"
            aria-label="From date"
            value={fromDate}
            onChange={(e) => {
              setPage(1);
              setFromDate(e.target.value);
            }}
          />
          <input
            type="datetime-local"
            aria-label="To date"
            value={toDate}
            onChange={(e) => {
              setPage(1);
              setToDate(e.target.value);
            }}
          />
        </div>
      </section>

      <section className="panel">
        {logsQuery.isPending ? (
          <p className="muted">Loading audit logs…</p>
        ) : logsQuery.error ? (
          <p className="form-error">{logsQuery.error.message}</p>
        ) : visibleLogs.length === 0 ? (
          <p className="muted">No audit log events match the current filters.</p>
        ) : (
          <>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Action</th>
                  <th>Actor</th>
                  <th>Target</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {visibleLogs.map((log) => {
                  const variant = getActionBadgeVariant(log.action);
                  return (
                    <tr key={log.id}>
                      <td>{new Date(log.created_at).toLocaleString()}</td>
                      <td>
                        <span className={`action-badge action-${variant}`}>{log.action}</span>
                      </td>
                      <td>
                        <code>{log.actor_id ?? 'system'}</code>
                      </td>
                      <td>
                        {log.target_type}: <code>{log.target_id}</code>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => setSelectedLog(log)}
                        >
                          View diff
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            <div className="pagination-bar">
              <span className="muted">
                Page {logsQuery.data.page} — {logsQuery.data.total} total event(s)
              </span>
              <div className="row-actions">
                <button
                  type="button"
                  className="btn-secondary"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  disabled={!logsQuery.data.has_more}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </section>

      {selectedLog && (
        <div
          className="drawer-backdrop"
          role="presentation"
          onClick={() => setSelectedLog(null)}
        >
          <aside
            className="audit-drawer"
            aria-label="Audit event diff"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="drawer-header">
              <h2>{selectedLog.action}</h2>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setSelectedLog(null)}
              >
                Close
              </button>
            </div>

            <dl className="drawer-meta">
              <dt>Event ID</dt>
              <dd>
                <code>{selectedLog.id}</code>
              </dd>
              <dt>Timestamp</dt>
              <dd>{new Date(selectedLog.created_at).toISOString()}</dd>
              <dt>Actor ID</dt>
              <dd>
                <code>{selectedLog.actor_id ?? 'system'}</code>
              </dd>
              <dt>Target</dt>
              <dd>
                {selectedLog.target_type} (<code>{selectedLog.target_id}</code>)
              </dd>
              <dt>IP / User Agent</dt>
              <dd>
                {selectedLog.ip_address ?? '—'} / {selectedLog.user_agent ?? '—'}
              </dd>
            </dl>

            <div className="diff-section">
              <h3>Before</h3>
              <pre className="json-box">
                {JSON.stringify(selectedLog.metadata?.before ?? null, null, 2)}
              </pre>
            </div>

            <div className="diff-section">
              <h3>After</h3>
              <pre className="json-box">
                {JSON.stringify(selectedLog.metadata?.after ?? null, null, 2)}
              </pre>
            </div>

            <div className="diff-section">
              <h3>Full Metadata</h3>
              <pre className="json-box">{JSON.stringify(selectedLog.metadata, null, 2)}</pre>
            </div>
          </aside>
        </div>
      )}

      {upgradeModal && (
        <UpgradeModal context={upgradeModal} onClose={() => setUpgradeModal(null)} />
      )}
    </>
  );
}

export default function AuditLogsPage() {
  return (
    <WorkspaceShell>
      <AuditLogsContent />
    </WorkspaceShell>
  );
}
