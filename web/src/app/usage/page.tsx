'use client';

import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { WorkspaceShell } from '@/components/WorkspaceShell';
import type { UsageRange, UsageSeriesBucket } from '@/lib/types';
import { useAuth } from '@/providers/AppProviders';

function aggregateDailyBuckets(series: UsageSeriesBucket[]): UsageSeriesBucket[] {
  const byDay = new Map<string, UsageSeriesBucket>();
  for (const item of series) {
    const dayKey = item.period_start.slice(0, 10);
    const existing = byDay.get(dayKey) ?? {
      period_start: `${dayKey}T00:00:00.000Z`,
      api_requests: 0,
      rate_limited_requests: 0,
      projects_created: 0,
      metrics: {},
    };
    existing.api_requests += item.api_requests;
    existing.rate_limited_requests += item.rate_limited_requests;
    existing.projects_created += item.projects_created;
    byDay.set(dayKey, existing);
  }
  return Array.from(byDay.values()).sort((a, b) =>
    a.period_start.localeCompare(b.period_start),
  );
}

function UsageDashboardContent() {
  const { api, activeTenant, isSwitching } = useAuth();
  const [range, setRange] = useState<UsageRange>('24h');

  const usageQuery = useQuery({
    queryKey: ['usage', activeTenant?.id, range],
    queryFn: () => api.getUsage(range),
    enabled: Boolean(activeTenant && !isSwitching),
  });

  const chartBuckets = useMemo(() => {
    const raw = usageQuery.data?.series ?? [];
    return range === '24h' ? raw : aggregateDailyBuckets(raw);
  }, [range, usageQuery.data?.series]);

  const maxBucketTotal = useMemo(() => {
    let max = 1;
    for (const b of chartBuckets) {
      max = Math.max(max, b.api_requests + b.rate_limited_requests);
    }
    return max;
  }, [chartBuckets]);

  if (!activeTenant) {
    return null;
  }

  const quota = usageQuery.data?.quota;
  const monthlyUsed = quota?.current_month_requests ?? 0;
  const monthlyLimit = quota?.monthly_limit ?? 10_000;
  const pctUsed = Math.min(100, Math.round((monthlyUsed / Math.max(1, monthlyLimit)) * 100));

  return (
    <>
      <header className="page-header page-header-row">
        <div>
          <h1>Usage &amp; Rate Limits — {activeTenant.name}</h1>
          <p>
            Active plan: <strong style={{ textTransform: 'uppercase' }}>{usageQuery.data?.plan ?? 'free'}</strong>{' '}
            ({quota?.rate_limit_per_minute ?? 60} req/min sliding window)
          </p>
        </div>

        <div className="row-actions" role="group" aria-label="Time range">
          {(['24h', '7d', '30d'] as const).map((r) => (
            <button
              key={r}
              type="button"
              className={range === r ? '' : 'btn-secondary'}
              onClick={() => setRange(r)}
            >
              {r}
            </button>
          ))}
        </div>
      </header>

      <section className="panel">
        <div className="quota-header">
          <div>
            <h2>Monthly Request Quota</h2>
            <p className="muted">
              {monthlyUsed.toLocaleString()} / {monthlyLimit.toLocaleString()} Current Month
              Requests ({pctUsed}%)
            </p>
          </div>
          <div className="quota-stats">
            <span className="role-pill">
              Range requests: {(quota?.range_total_requests ?? 0).toLocaleString()}
            </span>
            <span className="status-badge status-revoked">
              429 throttled: {(quota?.range_throttled_requests ?? 0).toLocaleString()}
            </span>
          </div>
        </div>

        <div
          className="progress-track"
          role="progressbar"
          aria-valuenow={monthlyUsed}
          aria-valuemin={0}
          aria-valuemax={monthlyLimit}
        >
          <div className="progress-fill" style={{ width: `${pctUsed}%` }} />
        </div>
      </section>

      <section className="panel">
        <div className="quota-header">
          <h2>
            {range === '24h' ? 'Hourly' : 'Daily'} API Traffic &amp; 429 Throttled Spikes
          </h2>
          <div className="chart-legend">
            <span className="legend-item">
              <span className="legend-swatch swatch-ok" /> API Requests
            </span>
            <span className="legend-item">
              <span className="legend-swatch swatch-429" /> Throttled (429)
            </span>
          </div>
        </div>

        {usageQuery.isPending ? (
          <p className="muted">Loading usage metrics…</p>
        ) : usageQuery.error ? (
          <p className="form-error">{usageQuery.error.message}</p>
        ) : chartBuckets.length === 0 ? (
          <p className="muted">No API traffic recorded in this {range} window yet.</p>
        ) : (
          <div className="usage-chart" role="img" aria-label="API traffic and throttled requests bar chart">
            {chartBuckets.map((bucket) => {
              const okPct = Math.round((bucket.api_requests / maxBucketTotal) * 100);
              const throttledPct = Math.round(
                (bucket.rate_limited_requests / maxBucketTotal) * 100,
              );
              const label =
                range === '24h'
                  ? new Date(bucket.period_start).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                    })
                  : bucket.period_start.slice(5, 10);

              return (
                <div
                  key={bucket.period_start}
                  className="chart-col"
                  title={`${label} — ${bucket.api_requests} requests, ${bucket.rate_limited_requests} throttled (429)`}
                >
                  <div className="chart-bars">
                    {bucket.rate_limited_requests > 0 && (
                      <div
                        className="bar-throttled"
                        style={{ height: `${Math.max(4, throttledPct)}%` }}
                      />
                    )}
                    {bucket.api_requests > 0 && (
                      <div
                        className="bar-requests"
                        style={{ height: `${Math.max(4, okPct)}%` }}
                      />
                    )}
                  </div>
                  <span className="chart-label">{label}</span>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </>
  );
}

export default function UsageDashboardPage() {
  return (
    <WorkspaceShell>
      <UsageDashboardContent />
    </WorkspaceShell>
  );
}
