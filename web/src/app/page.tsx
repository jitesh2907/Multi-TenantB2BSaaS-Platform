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
import { useAuth } from '@/providers/AppProviders';

function ProjectsContent() {
  const queryClient = useQueryClient();
  const { api, activeTenant, isSwitching } = useAuth();
  const [projectName, setProjectName] = useState('');
  const [projectDesc, setProjectDesc] = useState('');
  const [upgradePrompt, setUpgradePrompt] = useState<UpgradePromptContext | null>(null);

  const projectsQuery = useQuery({
    queryKey: ['projects', activeTenant?.id],
    queryFn: () => api.listProjects(),
    enabled: Boolean(activeTenant && !isSwitching),
  });

  const billingStatusQuery = useQuery({
    queryKey: ['billing-status', activeTenant?.id],
    queryFn: () => api.getBillingStatus(),
    enabled: Boolean(activeTenant && !isSwitching),
  });

  const createProjectMutation = useMutation({
    mutationFn: (input: { name: string; description?: string }) => api.createProject(input),
    onSuccess: async () => {
      setUpgradePrompt(null);
      setProjectName('');
      setProjectDesc('');
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['projects', activeTenant?.id] }),
        queryClient.invalidateQueries({ queryKey: ['billing-status', activeTenant?.id] }),
      ]);
    },
    onError: (err) => {
      if (isUpgradeRequiredError(err)) {
        setUpgradePrompt(upgradeContextFromApiError(err));
      }
    },
  });

  function handleCreateProject(e: FormEvent) {
    e.preventDefault();
    if (!projectName.trim()) {
      return;
    }
    createProjectMutation.mutate({
      name: projectName.trim(),
      description: projectDesc.trim() || undefined,
    });
  }

  if (!activeTenant) {
    return null;
  }

  const canCreate = hasRolePermission(activeTenant.role, 'projects:write_own');
  const projectQuota = billingStatusQuery.data?.quota_usage.projects;
  const projectsAtLimit = projectQuota ? projectQuota.used >= projectQuota.limit : false;
  const effectiveUpgradePrompt =
    upgradePrompt ??
    (projectsAtLimit && projectQuota
      ? describeUpgradePrompt({
          resource: 'projects',
          current: projectQuota.used,
          limit: projectQuota.limit,
          planId: billingStatusQuery.data?.effective_plan.id,
        })
      : null);

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{activeTenant.name} — Projects</h1>
          <p>
            Tenant ID: <code>{activeTenant.id}</code> (Role: <strong>{activeTenant.role}</strong>)
          </p>
        </div>
      </header>

      {canCreate && (
        <section className="panel">
          <div className="quota-header" style={{ marginBottom: '0.75rem' }}>
            <h2>Create Project</h2>
            {projectsAtLimit && <LockBadge label="Project Limit Reached" />}
          </div>
          <form className="inline-form" onSubmit={handleCreateProject}>
            <input
              type="text"
              placeholder="Project name"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              required
            />
            <input
              type="text"
              placeholder="Description (optional)"
              value={projectDesc}
              onChange={(e) => setProjectDesc(e.target.value)}
            />
            <button
              type="submit"
              className={projectsAtLimit ? 'btn-secondary' : undefined}
              disabled={createProjectMutation.isPending}
            >
              {createProjectMutation.isPending ? 'Creating…' : 'Create Project'}
            </button>
          </form>
          {effectiveUpgradePrompt ? (
            <UpgradeBanner
              context={effectiveUpgradePrompt}
              onDismiss={upgradePrompt ? () => setUpgradePrompt(null) : undefined}
            />
          ) : (
            createProjectMutation.error &&
            !isUpgradeRequiredError(createProjectMutation.error) && (
              <p className="form-error">{createProjectMutation.error.message}</p>
            )
          )}
        </section>
      )}

      <section className="panel">
        <h2>Tenant Projects</h2>
        {projectsQuery.isPending || isSwitching ? (
          <p className="muted">Loading projects for {activeTenant.name}…</p>
        ) : projectsQuery.error ? (
          <p className="form-error">{projectsQuery.error.message}</p>
        ) : projectsQuery.data.projects.length === 0 ? (
          <p className="muted">No projects in {activeTenant.name} yet.</p>
        ) : (
          <ul className="project-list">
            {projectsQuery.data.projects.map((proj) => (
              <li key={proj.id} className="project-card">
                <strong>{proj.name}</strong>
                {proj.description && <p>{proj.description}</p>}
                <span className="muted">Project ID: {proj.id}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

export default function WorkspaceDashboardPage() {
  return (
    <WorkspaceShell>
      <ProjectsContent />
    </WorkspaceShell>
  );
}
