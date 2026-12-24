import type {
  AcceptInvitationPayload,
  ApiKeyItem,
  ApiKeysListPayload,
  AuditLogsPagePayload,
  AuthTokenPayload,
  BillingCheckoutPayload,
  BillingPlansPayload,
  BillingPortalPayload,
  BillingStatusPayload,
  CreateApiKeyPayload,
  CreateInvitationPayload,
  CreateTenantPayload,
  InvitationItem,
  InvitationPreviewPayload,
  InvitationRole,
  InvitationsListPayload,
  MembershipRole,
  MembersListPayload,
  PlanTier,
  ProjectItem,
  ProjectsListPayload,
  SwitchTenantPayload,
  TenantsListPayload,
  UsageRange,
  UsageSummaryPayload,
} from './types.ts';

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    message: string,
    code?: string,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function isUpgradeRequiredError(err: unknown): err is ApiError {
  return (
    err instanceof ApiError &&
    (err.status === 402 || err.code === 'upgrade_required')
  );
}

export type FetchLike = typeof fetch;

export class ApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;
  private accessToken: string | null = null;
  private refreshInFlight: Promise<AuthTokenPayload> | null = null;
  private onSessionExpired?: () => void;

  constructor(options?: {
    baseUrl?: string;
    fetchImpl?: FetchLike;
    onSessionExpired?: () => void;
  }) {
    this.baseUrl = options?.baseUrl ?? '/api';
    this.fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.onSessionExpired = options?.onSessionExpired;
  }

  setAccessToken(token: string | null): void {
    this.accessToken = token;
  }

  getAccessToken(): string | null {
    return this.accessToken;
  }

  setOnSessionExpired(cb: (() => void) | undefined): void {
    this.onSessionExpired = cb;
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    options: { auth?: boolean; retryOn401?: boolean } = {},
  ): Promise<T> {
    const auth = options.auth ?? true;
    const retryOn401 = options.retryOn401 ?? true;

    const headers = new Headers(init.headers);
    if (init.body && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (auth && this.accessToken) {
      headers.set('Authorization', `Bearer ${this.accessToken}`);
    }

    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      ...init,
      headers,
      credentials: 'include',
    });

    if (res.status === 401 && auth && retryOn401) {
      try {
        await this.refresh();
        return this.request<T>(path, init, { auth, retryOn401: false });
      } catch (err) {
        this.accessToken = null;
        this.onSessionExpired?.();
        throw err;
      }
    }

    const data = (await res.json().catch(() => ({}))) as {
      error?: string;
      code?: string;
      details?: Record<string, unknown>;
    } & T;
    if (!res.ok) {
      throw new ApiError(
        res.status,
        data.error ?? `Request failed with status ${res.status}`,
        data.code,
        data.details,
      );
    }
    return data;
  }

  async register(input: {
    email: string;
    password: string;
    fullName: string;
    tenantName?: string;
    tenantSlug?: string;
  }): Promise<AuthTokenPayload> {
    const data = await this.request<AuthTokenPayload>(
      '/auth/register',
      {
        method: 'POST',
        body: JSON.stringify({
          email: input.email,
          password: input.password,
          full_name: input.fullName,
          ...(input.tenantName ? { tenant_name: input.tenantName } : {}),
          ...(input.tenantSlug ? { tenant_slug: input.tenantSlug } : {}),
        }),
      },
      { auth: false, retryOn401: false },
    );
    this.accessToken = data.access_token;
    return data;
  }

  async login(input: { email: string; password: string }): Promise<AuthTokenPayload> {
    const data = await this.request<AuthTokenPayload>(
      '/auth/login',
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      { auth: false, retryOn401: false },
    );
    this.accessToken = data.access_token;
    return data;
  }

  async refresh(): Promise<AuthTokenPayload> {
    if (!this.refreshInFlight) {
      this.refreshInFlight = this.request<AuthTokenPayload>(
        '/auth/refresh',
        { method: 'POST' },
        { auth: false, retryOn401: false },
      )
        .then((data) => {
          this.accessToken = data.access_token;
          return data;
        })
        .finally(() => {
          this.refreshInFlight = null;
        });
    }
    return this.refreshInFlight;
  }

  async logout(): Promise<void> {
    try {
      await this.request<{ ok: boolean }>(
        '/auth/logout',
        { method: 'POST' },
        { auth: false, retryOn401: false },
      );
    } finally {
      this.accessToken = null;
    }
  }

  async listTenants(): Promise<TenantsListPayload> {
    return this.request<TenantsListPayload>('/tenants', { method: 'GET' });
  }

  async createTenant(input: { name: string; slug?: string }): Promise<CreateTenantPayload> {
    return this.request<CreateTenantPayload>('/tenants', {
      method: 'POST',
      body: JSON.stringify({
        name: input.name,
        ...(input.slug ? { slug: input.slug } : {}),
      }),
    });
  }

  async switchTenant(tenantId: string): Promise<SwitchTenantPayload> {
    const data = await this.request<SwitchTenantPayload>('/tenants/switch', {
      method: 'POST',
      body: JSON.stringify({ tenant_id: tenantId }),
    });
    this.accessToken = data.access_token;
    return data;
  }

  async listProjects(): Promise<ProjectsListPayload> {
    return this.request<ProjectsListPayload>('/projects', { method: 'GET' });
  }

  async createProject(input: {
    name: string;
    description?: string;
  }): Promise<{ project: ProjectItem }> {
    return this.request<{ project: ProjectItem }>('/projects', {
      method: 'POST',
      body: JSON.stringify({
        name: input.name,
        description: input.description ?? null,
      }),
    });
  }

  async previewInvitation(token: string): Promise<InvitationPreviewPayload> {
    return this.request<InvitationPreviewPayload>(
      `/invitations/preview?token=${encodeURIComponent(token)}`,
      { method: 'GET' },
      { auth: false, retryOn401: false },
    );
  }

  async acceptInvitation(token: string): Promise<AcceptInvitationPayload> {
    const data = await this.request<AcceptInvitationPayload>('/invitations/accept', {
      method: 'POST',
      body: JSON.stringify({ token }),
    });
    this.accessToken = data.access_token;
    return data;
  }

  async listMembers(): Promise<MembersListPayload> {
    return this.request<MembersListPayload>('/members', { method: 'GET' });
  }

  async changeMemberRole(membershipId: string, role: MembershipRole): Promise<void> {
    await this.request(`/members/${encodeURIComponent(membershipId)}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
  }

  async removeMember(membershipId: string): Promise<void> {
    await this.request(`/members/${encodeURIComponent(membershipId)}`, {
      method: 'DELETE',
    });
  }

  async listInvitations(): Promise<InvitationsListPayload> {
    return this.request<InvitationsListPayload>('/invitations', { method: 'GET' });
  }

  async createInvitation(input: {
    email: string;
    role: InvitationRole;
  }): Promise<CreateInvitationPayload> {
    return this.request<CreateInvitationPayload>('/invitations', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  async revokeInvitation(invitationId: string): Promise<{ invitation: InvitationItem }> {
    return this.request<{ invitation: InvitationItem }>(
      `/invitations/${encodeURIComponent(invitationId)}`,
      { method: 'DELETE' },
    );
  }

  async resendInvitation(invitationId: string): Promise<CreateInvitationPayload> {
    return this.request<CreateInvitationPayload>(
      `/invitations/${encodeURIComponent(invitationId)}/resend`,
      { method: 'POST' },
    );
  }

  private buildAuditQueryString(filters: {
    actorId?: string;
    action?: string;
    from?: string;
    to?: string;
    page?: number;
    limit?: number;
  }): string {
    const params = new URLSearchParams();
    if (filters.actorId) params.set('actor_id', filters.actorId);
    if (filters.action) params.set('action', filters.action);
    if (filters.from) params.set('from', filters.from);
    if (filters.to) params.set('to', filters.to);
    if (filters.page) params.set('page', String(filters.page));
    if (filters.limit) params.set('limit', String(filters.limit));
    const qs = params.toString();
    return qs ? `?${qs}` : '';
  }

  async listAuditLogs(filters: {
    actorId?: string;
    action?: string;
    from?: string;
    to?: string;
    page?: number;
    limit?: number;
  }): Promise<AuditLogsPagePayload> {
    const qs = this.buildAuditQueryString(filters);
    return this.request<AuditLogsPagePayload>(`/audit-logs${qs}`, { method: 'GET' });
  }

  async downloadAuditLogsCsv(filters: {
    actorId?: string;
    action?: string;
    from?: string;
    to?: string;
  }): Promise<Blob> {
    const qs = this.buildAuditQueryString(filters);
    const performFetch = () => {
      const headers = new Headers();
      if (this.accessToken) {
        headers.set('Authorization', `Bearer ${this.accessToken}`);
      }
      return this.fetchImpl(`${this.baseUrl}/audit-logs/export${qs}`, {
        method: 'GET',
        headers,
        credentials: 'include',
      });
    };

    let res = await performFetch();
    if (res.status === 401) {
      await this.refresh();
      res = await performFetch();
    }
    if (!res.ok) {
      const errBody = (await res.json().catch(() => ({}))) as {
        error?: string;
        code?: string;
        details?: Record<string, unknown>;
      };
      throw new ApiError(
        res.status,
        errBody.error ?? `CSV export failed (${res.status})`,
        errBody.code,
        errBody.details,
      );
    }
    return res.blob();
  }

  async listApiKeys(): Promise<ApiKeysListPayload> {
    return this.request<ApiKeysListPayload>('/api-keys', { method: 'GET' });
  }

  async createApiKey(input: {
    name: string;
    scopes: string[];
    environment?: 'live' | 'test';
    expires_at?: string | null;
  }): Promise<CreateApiKeyPayload> {
    return this.request<CreateApiKeyPayload>('/api-keys', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  async revokeApiKey(apiKeyId: string): Promise<{ api_key: ApiKeyItem }> {
    return this.request<{ api_key: ApiKeyItem }>(
      `/api-keys/${encodeURIComponent(apiKeyId)}`,
      { method: 'DELETE' },
    );
  }

  async getUsage(range: UsageRange = '24h'): Promise<UsageSummaryPayload> {
    return this.request<UsageSummaryPayload>(`/usage?range=${encodeURIComponent(range)}`, {
      method: 'GET',
    });
  }

  async listBillingPlans(): Promise<BillingPlansPayload> {
    return this.request<BillingPlansPayload>(
      '/billing/plans',
      { method: 'GET' },
      { auth: Boolean(this.accessToken), retryOn401: Boolean(this.accessToken) },
    );
  }

  async getBillingStatus(): Promise<BillingStatusPayload> {
    return this.request<BillingStatusPayload>('/billing/status', { method: 'GET' });
  }

  async createCheckoutSession(input: {
    planId: PlanTier;
    successUrl?: string;
    cancelUrl?: string;
  }): Promise<BillingCheckoutPayload> {
    return this.request<BillingCheckoutPayload>('/billing/checkout', {
      method: 'POST',
      body: JSON.stringify({
        plan_id: input.planId,
        ...(input.successUrl ? { success_url: input.successUrl } : {}),
        ...(input.cancelUrl ? { cancel_url: input.cancelUrl } : {}),
      }),
    });
  }

  async createPortalSession(input?: {
    returnUrl?: string;
  }): Promise<BillingPortalPayload> {
    return this.request<BillingPortalPayload>('/billing/portal', {
      method: 'POST',
      body: JSON.stringify({
        ...(input?.returnUrl ? { return_url: input.returnUrl } : {}),
      }),
    });
  }
}
