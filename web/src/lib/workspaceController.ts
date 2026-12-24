import type { ApiClient } from './apiClient.ts';
import type { ProjectsListPayload, TenantSummary, TenantsListPayload } from './types.ts';

export interface QueryClientLike {
  clear(): void;
  fetchQuery<T>(options: { queryKey: readonly unknown[]; queryFn: () => Promise<T> }): Promise<T>;
  cancelQueries?(filters?: { queryKey?: readonly unknown[] }): Promise<void>;
}

/**
 * Switches the active organization, updates the in-memory Access Token,
 * immediately wipes all TanStack Query client caches (`queryClient.clear()`)
 * so Org A's cached UI data never flashes inside Org B, and eagerly
 * refetches `/tenants` and `/projects` under the new tenant context.
 */
export async function switchOrganization(params: {
  api: ApiClient;
  queryClient: QueryClientLike;
  targetTenantId: string;
  onTenantChanged: (tenant: TenantSummary) => void;
}): Promise<{
  activeTenant: TenantSummary;
  projects: ProjectsListPayload;
}> {
  const { api, queryClient, targetTenantId, onTenantChanged } = params;

  await queryClient.cancelQueries?.();
  const switched = await api.switchTenant(targetTenantId);

  // Wipe every cached query from the previous organization BEFORE updating
  // React state or refetching so Org A's data can never render inside Org B.
  queryClient.clear();
  onTenantChanged(switched.active_tenant);

  const [projects] = await Promise.all([
    queryClient.fetchQuery({
      queryKey: ['projects', switched.active_tenant.id],
      queryFn: () => api.listProjects(),
    }),
    queryClient.fetchQuery<TenantsListPayload>({
      queryKey: ['tenants'],
      queryFn: () => api.listTenants(),
    }),
  ]);

  return {
    activeTenant: switched.active_tenant,
    projects,
  };
}

export async function createAndSwitchOrganization(params: {
  api: ApiClient;
  queryClient: QueryClientLike;
  name: string;
  slug?: string;
  onTenantChanged: (tenant: TenantSummary) => void;
}): Promise<{
  activeTenant: TenantSummary;
  projects: ProjectsListPayload;
}> {
  const created = await params.api.createTenant({
    name: params.name,
    slug: params.slug,
  });

  return switchOrganization({
    api: params.api,
    queryClient: params.queryClient,
    targetTenantId: created.tenant.id,
    onTenantChanged: params.onTenantChanged,
  });
}

export async function logoutAndClearCache(params: {
  api: ApiClient;
  queryClient: QueryClientLike;
  onLoggedOut: () => void;
}): Promise<void> {
  try {
    await params.api.logout();
  } finally {
    params.queryClient.clear();
    params.onLoggedOut();
  }
}

export async function acceptInvitationAndSwitch(params: {
  api: ApiClient;
  queryClient: QueryClientLike;
  token: string;
  onTenantChanged: (tenant: TenantSummary) => void;
}): Promise<{
  activeTenant: TenantSummary;
  projects: ProjectsListPayload;
}> {
  await params.queryClient.cancelQueries?.();
  const accepted = await params.api.acceptInvitation(params.token);

  params.queryClient.clear();
  params.onTenantChanged(accepted.active_tenant);

  const [projects] = await Promise.all([
    params.queryClient.fetchQuery({
      queryKey: ['projects', accepted.active_tenant.id],
      queryFn: () => params.api.listProjects(),
    }),
    params.queryClient.fetchQuery<TenantsListPayload>({
      queryKey: ['tenants'],
      queryFn: () => params.api.listTenants(),
    }),
  ]);

  return {
    activeTenant: accepted.active_tenant,
    projects,
  };
}
