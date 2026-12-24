import type { IncomingMessage, ServerResponse } from 'node:http';
import { isApiKeyToken } from '../auth/apiKey.ts';
import {
  parseCookies,
  serializeClearedCookie,
  serializeCookie,
} from '../auth/cookies.ts';
import { verifyAccessToken, type MembershipRole } from '../auth/jwt.ts';
import {
  hasPermission,
  requireApiKeyScopes,
  requirePermission,
  requireProjectDeletePermission,
} from '../auth/rbac.ts';
import type { AuthConfig } from '../config.ts';
import type { UsageMeter } from '../metering/usageMeter.ts';
import {
  RateLimiterUnavailableError,
  RateLimitExceededError,
  type TenantRateLimiter,
} from '../rateLimit/rateLimiter.ts';
import type { ApiKeyService } from '../services/apiKeyService.ts';
import type { AuditService } from '../services/auditService.ts';
import type { AuthService } from '../services/authService.ts';
import { AuthError } from '../services/authService.ts';
import type { BillingService } from '../services/billingService.ts';
import {
  EntitlementError,
  type EntitlementsService,
} from '../services/entitlementsService.ts';
import type { InvitationService } from '../services/invitationService.ts';
import type { MemberService, RequestMetadata } from '../services/memberService.ts';
import type { TenantService } from '../services/tenantService.ts';
import type { UsageService } from '../services/usageService.ts';
import type { BillingWebhookService } from '../services/webhookService.ts';
import type { ProjectRepository, UsageRepository } from '../stores/types.ts';

export interface AppDependencies {
  authService: AuthService;
  tenantService: TenantService;
  memberService?: MemberService;
  invitationService?: InvitationService;
  auditService?: AuditService;
  apiKeyService?: ApiKeyService;
  rateLimiter?: TenantRateLimiter;
  usageMeter?: UsageMeter;
  usageRepo?: UsageRepository;
  usageService?: UsageService;
  billingService?: BillingService;
  webhookService?: BillingWebhookService;
  entitlementsService?: EntitlementsService;
  projectRepo: ProjectRepository;
  config: AuthConfig;
  nowSeconds?: () => number;
}

export interface RequestAuthContext {
  authType: 'jwt' | 'api_key';
  user_id: string;
  tenant_id: string;
  role: MembershipRole;
  sid?: string;
  api_key_id?: string;
  scopes?: string[];
}

function extractRequestMeta(req: IncomingMessage): RequestMetadata {
  const forwarded = req.headers['x-forwarded-for'];
  const rawIp = Array.isArray(forwarded)
    ? forwarded[0]
    : typeof forwarded === 'string'
      ? forwarded.split(',')[0]?.trim()
      : req.socket?.remoteAddress;
  const ipAddress = rawIp ? rawIp.replace(/^::ffff:/, '') : null;
  const userAgent =
    typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null;
  return { ipAddress, userAgent };
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function readRawBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

async function readJsonBody<T extends Record<string, unknown>>(
  req: IncomingMessage,
  expectedTenantId?: string,
): Promise<T> {
  const rawBuf = await readRawBody(req);
  const raw = rawBuf.toString('utf8').trim();
  if (!raw) {
    return {} as T;
  }
  let parsed: T;
  try {
    parsed = JSON.parse(raw) as T;
  } catch {
    throw new AuthError(400, 'Malformed JSON request body.');
  }
  if (expectedTenantId && parsed && typeof parsed === 'object') {
    const bodyTenantId =
      typeof parsed.tenant_id === 'string'
        ? parsed.tenant_id
        : typeof parsed.tenantId === 'string'
          ? parsed.tenantId
          : null;
    if (bodyTenantId && bodyTenantId !== expectedTenantId) {
      throw new AuthError(
        403,
        'Forbidden: tenant_id in request body does not match active tenant.',
      );
    }
  }
  return parsed;
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  headers: Record<string, string | string[]> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    ...headers,
  });
  res.end(payload);
}

function extractBearerToken(req: IncomingMessage): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return null;
  }
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  return match ? match[1].trim() : null;
}

function requireJwtSession(auth: RequestAuthContext): void {
  if (auth.authType !== 'jwt') {
    throw new AuthError(403, 'API keys cannot perform user session or organization management actions.');
  }
}

async function authenticateRequest(
  req: IncomingMessage,
  config: AuthConfig,
  nowSeconds: () => number,
  apiKeyService?: ApiKeyService,
): Promise<RequestAuthContext> {
  const apiKeyHeader = req.headers['x-api-key'];
  const xApiKey =
    typeof apiKeyHeader === 'string' && apiKeyHeader.trim() ? apiKeyHeader.trim() : null;
  const bearerToken = extractBearerToken(req);

  const rawApiKey = xApiKey ?? (bearerToken && isApiKeyToken(bearerToken) ? bearerToken : null);
  if (rawApiKey) {
    if (!apiKeyService) {
      throw new AuthError(401, 'API key authentication is not enabled.');
    }
    const authenticated = await apiKeyService.authenticateKey(rawApiKey);
    return {
      authType: 'api_key',
      user_id: authenticated.created_by,
      tenant_id: authenticated.tenant_id,
      role: authenticated.creator_role,
      api_key_id: authenticated.id,
      scopes: authenticated.scopes,
    };
  }

  if (!bearerToken) {
    throw new AuthError(401, 'Missing Authorization: Bearer token or X-API-Key header.');
  }
  try {
    const claims = verifyAccessToken(bearerToken, config.jwtSecret, nowSeconds());
    return {
      authType: 'jwt',
      user_id: claims.user_id,
      tenant_id: claims.tenant_id,
      role: claims.role,
      sid: claims.sid,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid access token.';
    throw new AuthError(401, message);
  }
}

export function createRequestHandler(deps: AppDependencies) {
  const {
    authService,
    tenantService,
    memberService,
    invitationService,
    auditService,
    apiKeyService,
    rateLimiter,
    usageMeter,
    usageRepo,
    usageService,
    billingService,
    webhookService,
    entitlementsService,
    projectRepo,
    config,
  } = deps;
  const nowSeconds = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));

  const buildRefreshCookie = (rawToken: string): string =>
    serializeCookie(config.refreshCookieName, rawToken, {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: config.cookieSameSite,
      path: config.cookiePath,
      maxAgeSeconds: config.refreshTokenTtlSeconds,
    });

  const clearRefreshCookie = (): string =>
    serializeClearedCookie(config.refreshCookieName, {
      httpOnly: true,
      secure: config.cookieSecure,
      sameSite: config.cookieSameSite,
      path: config.cookiePath,
    });

  const corsHeadersFor = (req: IncomingMessage): Record<string, string> => {
    const origin = req.headers.origin;
    if (!origin || origin !== config.corsOrigin) {
      return {};
    }
    return {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key',
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
      'Access-Control-Expose-Headers':
        'X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After',
      Vary: 'Origin',
    };
  };

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = req.method ?? 'GET';
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    const corsHeaders = corsHeadersFor(req);

    if (method === 'OPTIONS') {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    let rateLimitHeaders: Record<string, string> = {};
    let activeTenantId: string | null = null;

    const send = (
      statusCode: number,
      body: unknown,
      extraHeaders: Record<string, string | string[]> = {},
    ) => {
      if (usageMeter && activeTenantId && statusCode < 400) {
        void usageMeter.increment(activeTenantId, 'api_requests');
      }
      sendJson(res, statusCode, body, { ...corsHeaders, ...rateLimitHeaders, ...extraHeaders });
    };

    const authenticateAndLimit = async (): Promise<RequestAuthContext> => {
      const auth = await authenticateRequest(req, config, nowSeconds, apiKeyService);
      const queryTenantId =
        url.searchParams.get('tenant_id') ?? url.searchParams.get('tenantId');
      if (queryTenantId && queryTenantId !== auth.tenant_id) {
        throw new AuthError(
          403,
          'Forbidden: tenant_id query parameter does not match active tenant.',
        );
      }
      activeTenantId = auth.tenant_id;
      if (rateLimiter) {
        const rl = await rateLimiter.checkLimit({
          tenantId: auth.tenant_id,
          method,
          path,
        });
        rateLimitHeaders = rl.headers;
      }
      return auth;
    };

    try {
      if (method === 'GET' && (path === '/healthz' || path === '/health')) {
        send(200, { status: 'ok' });
        return;
      }

      // Raw-body Stripe webhook route: exempt from JWT/API-key auth, rate limiter, and CSRF checks
      if (method === 'POST' && path === '/webhooks/stripe' && webhookService) {
        const rawBody = (await readRawBody(req)).toString('utf8');
        const sigHeader =
          typeof req.headers['stripe-signature'] === 'string'
            ? req.headers['stripe-signature']
            : undefined;
        const result = await webhookService.handleStripeWebhook(rawBody, sigHeader);
        send(200, result);
        return;
      }

      if (method === 'POST' && path === '/auth/register') {
        const body = await readJsonBody<{
          email?: string;
          password?: string;
          fullName?: string;
          full_name?: string;
          tenantName?: string;
          tenant_name?: string;
          tenantSlug?: string;
          tenant_slug?: string;
        }>(req);

        const result = await authService.register({
          email: body.email ?? '',
          password: body.password ?? '',
          fullName: body.fullName ?? body.full_name ?? '',
          tenantName: body.tenantName ?? body.tenant_name,
          tenantSlug: body.tenantSlug ?? body.tenant_slug,
        });

        send(
          201,
          {
            access_token: result.accessToken,
            token_type: result.tokenType,
            expires_in: result.expiresIn,
            user: result.user,
            active_tenant: result.activeTenant,
          },
          { 'Set-Cookie': buildRefreshCookie(result.rawRefreshToken) },
        );
        return;
      }

      if (method === 'POST' && path === '/auth/login') {
        const body = await readJsonBody<{
          email?: string;
          password?: string;
          tenantId?: string;
          tenant_id?: string;
        }>(req);

        const result = await authService.login({
          email: body.email ?? '',
          password: body.password ?? '',
          tenantId: body.tenantId ?? body.tenant_id,
        });

        send(
          200,
          {
            access_token: result.accessToken,
            token_type: result.tokenType,
            expires_in: result.expiresIn,
            user: result.user,
            active_tenant: result.activeTenant,
          },
          { 'Set-Cookie': buildRefreshCookie(result.rawRefreshToken) },
        );
        return;
      }

      if (method === 'POST' && path === '/auth/refresh') {
        const cookies = parseCookies(req.headers.cookie);
        const rawRefreshToken = cookies[config.refreshCookieName];

        try {
          const result = await authService.refresh(rawRefreshToken);
          send(
            200,
            {
              access_token: result.accessToken,
              token_type: result.tokenType,
              expires_in: result.expiresIn,
              user: result.user,
              active_tenant: result.activeTenant,
            },
            { 'Set-Cookie': buildRefreshCookie(result.rawRefreshToken) },
          );
        } catch (err) {
          if (err instanceof AuthError && err.statusCode === 401) {
            send(
              401,
              { error: err.message },
              { 'Set-Cookie': clearRefreshCookie() },
            );
            return;
          }
          throw err;
        }
        return;
      }

      if (method === 'POST' && path === '/auth/logout') {
        const cookies = parseCookies(req.headers.cookie);
        const rawRefreshToken = cookies[config.refreshCookieName];
        await authService.logout(rawRefreshToken);

        send(
          200,
          { ok: true },
          { 'Set-Cookie': clearRefreshCookie() },
        );
        return;
      }

      if (method === 'GET' && path === '/tenants') {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const memberships = await tenantService.listTenants(claims.user_id);
        send(200, {
          active_tenant_id: claims.tenant_id,
          tenants: memberships.map((m) => ({
            id: m.tenant_id,
            name: m.tenant_name,
            slug: m.tenant_slug,
            role: m.role,
          })),
        });
        return;
      }

      if (method === 'POST' && path === '/tenants') {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const body = await readJsonBody<{ name?: string; slug?: string }>(req);
        const tenant = await tenantService.createTenant({
          userId: claims.user_id,
          name: body.name ?? '',
          slug: body.slug,
        });
        send(201, { tenant });
        return;
      }

      if (method === 'POST' && path === '/tenants/switch') {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const body = await readJsonBody<{
          tenant_id?: string;
          tenantId?: string;
          target_tenant_id?: string;
          targetTenantId?: string;
        }>(req);

        const targetTenantId =
          body.tenant_id ??
          body.tenantId ??
          body.target_tenant_id ??
          body.targetTenantId ??
          '';

        const switched = await tenantService.switchTenant({
          userId: claims.user_id,
          sessionId: claims.sid,
          targetTenantId,
        });

        send(200, {
          access_token: switched.accessToken,
          token_type: switched.tokenType,
          expires_in: switched.expiresIn,
          active_tenant: switched.activeTenant,
        });
        return;
      }

      if (method === 'DELETE' && path === '/tenants') {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const deleted = await tenantService.deleteTenant(claims.role, claims.tenant_id);
        if (!deleted) {
          send(404, { error: 'Organization not found.' });
          return;
        }
        send(200, { deleted: true, id: claims.tenant_id });
        return;
      }

      if (method === 'POST' && path === '/tenants/transfer-ownership' && memberService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const body = await readJsonBody<{ target_user_id?: string; targetUserId?: string }>(
          req,
          claims.tenant_id,
        );
        const result = await memberService.transferOwnership({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          sessionId: claims.sid,
          tenantId: claims.tenant_id,
          targetUserId: body.target_user_id ?? body.targetUserId ?? '',
          requestMeta: extractRequestMeta(req),
        });
        send(200, {
          access_token: result.accessToken,
          previous_owner: result.previousOwner,
          new_owner: result.newOwner,
        });
        return;
      }

      if (method === 'GET' && path === '/members' && memberService) {
        const claims = await authenticateAndLimit();
        requireApiKeyScopes(claims.scopes, ['members:read']);
        const members = await memberService.listMembers(claims.role, claims.tenant_id);
        send(200, { tenant_id: claims.tenant_id, members });
        return;
      }

      const memberRoleMatch = /^\/members\/([^/]+)\/role$/.exec(path);
      if (memberRoleMatch && method === 'PATCH' && memberService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        if (!UUID_REGEX.test(memberRoleMatch[1])) {
          send(404, { error: 'Membership not found in organization.' });
          return;
        }
        const body = await readJsonBody<{ role?: unknown }>(req, claims.tenant_id);
        const membership = await memberService.changeMemberRole({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          membershipId: memberRoleMatch[1],
          nextRole: body.role,
          requestMeta: extractRequestMeta(req),
        });
        send(200, { membership });
        return;
      }

      const memberMatch = /^\/members\/([^/]+)$/.exec(path);
      if (memberMatch && method === 'DELETE' && memberService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        if (!UUID_REGEX.test(memberMatch[1])) {
          send(404, { error: 'Membership not found in organization.' });
          return;
        }
        const { removedUserId } = await memberService.removeMember({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          membershipId: memberMatch[1],
          requestMeta: extractRequestMeta(req),
        });
        send(200, { removed: true, id: memberMatch[1], user_id: removedUserId });
        return;
      }

      if (method === 'GET' && path === '/audit-logs/export') {
        const claims = await authenticateAndLimit();
        requireApiKeyScopes(claims.scopes, ['audit_logs:read']);
        requirePermission(claims.role, 'audit_logs:read');
        if (entitlementsService) {
          await entitlementsService.assertFeatureEnabled(claims.tenant_id, 'audit_log_export');
        }
        if (!auditService) {
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': `attachment; filename="audit-logs-${claims.tenant_id}.csv"`,
            ...corsHeaders,
            ...rateLimitHeaders,
          });
          if (usageMeter) {
            void usageMeter.increment(claims.tenant_id, 'api_requests');
          }
          res.end('id,tenant_id,actor_id,action,target_type,target_id,metadata,ip_address,user_agent,created_at\n');
          return;
        }
        if (usageMeter) {
          void usageMeter.increment(claims.tenant_id, 'api_requests');
        }
        await auditService.streamCsvExport(
          claims.role,
          claims.tenant_id,
          {
            actorId: url.searchParams.get('actor_id') ?? undefined,
            action: url.searchParams.get('action') ?? undefined,
            from: url.searchParams.get('from') ?? url.searchParams.get('start_date') ?? undefined,
            to: url.searchParams.get('to') ?? url.searchParams.get('end_date') ?? undefined,
          },
          res,
          { ...corsHeaders, ...rateLimitHeaders },
        );
        return;
      }

      if (method === 'GET' && path === '/audit-logs') {
        const claims = await authenticateAndLimit();
        requireApiKeyScopes(claims.scopes, ['audit_logs:read']);
        if (!auditService) {
          requirePermission(claims.role, 'audit_logs:read');
          send(200, { tenant_id: claims.tenant_id, page: 1, limit: 25, total: 0, has_more: false, audit_logs: [] });
          return;
        }
        const pageParam = url.searchParams.get('page');
        const limitParam = url.searchParams.get('limit') ?? url.searchParams.get('page_size');
        const result = await auditService.listLogs(claims.role, claims.tenant_id, {
          actorId: url.searchParams.get('actor_id') ?? undefined,
          action: url.searchParams.get('action') ?? undefined,
          from: url.searchParams.get('from') ?? url.searchParams.get('start_date') ?? undefined,
          to: url.searchParams.get('to') ?? url.searchParams.get('end_date') ?? undefined,
          page: pageParam ? Number(pageParam) : undefined,
          limit: limitParam ? Number(limitParam) : undefined,
        });
        send(200, { tenant_id: claims.tenant_id, ...result });
        return;
      }

      if (method === 'GET' && path === '/api-keys' && apiKeyService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const apiKeys = await apiKeyService.listApiKeys(claims.role, claims.tenant_id);
        send(200, { tenant_id: claims.tenant_id, api_keys: apiKeys });
        return;
      }

      if (method === 'POST' && path === '/api-keys' && apiKeyService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        requirePermission(claims.role, 'api_keys:manage');
        if (entitlementsService) {
          await entitlementsService.assertCanCreateApiKey(claims.tenant_id);
        }
        const body = await readJsonBody<{
          name?: string;
          scopes?: unknown;
          environment?: unknown;
          expires_at?: string | null;
        }>(req, claims.tenant_id);
        const created = await apiKeyService.createApiKey({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          name: body.name ?? '',
          scopes: body.scopes,
          environment: body.environment,
          expiresAt: body.expires_at ?? null,
          requestMeta: extractRequestMeta(req),
        });
        send(201, {
          api_key: created.apiKey,
          plaintext_key: created.plaintextKey,
        });
        return;
      }

      const apiKeyIdMatch = /^\/api-keys\/([^/]+)$/.exec(path);
      if (apiKeyIdMatch && method === 'DELETE' && apiKeyService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        if (!UUID_REGEX.test(apiKeyIdMatch[1])) {
          send(404, { error: 'API key not found.' });
          return;
        }
        const revoked = await apiKeyService.revokeApiKey({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          apiKeyId: apiKeyIdMatch[1],
          requestMeta: extractRequestMeta(req),
        });
        send(200, { api_key: revoked });
        return;
      }

      if (method === 'GET' && path === '/invitations/preview' && invitationService) {
        const token = url.searchParams.get('token') ?? '';
        const preview = await invitationService.previewInvitation(token);
        send(200, preview);
        return;
      }

      if (method === 'POST' && path === '/invitations/accept' && invitationService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const body = await readJsonBody<{ token?: string }>(req);
        const result = await invitationService.acceptInvitation({
          rawToken: body.token ?? '',
          userId: claims.user_id,
          sessionId: claims.sid,
          requestMeta: extractRequestMeta(req),
        });
        send(200, {
          access_token: result.accessToken,
          token_type: result.tokenType,
          expires_in: result.expiresIn,
          active_tenant: result.activeTenant,
        });
        return;
      }

      if (method === 'GET' && path === '/invitations' && invitationService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const invitations = await invitationService.listInvitations(claims.role, claims.tenant_id);
        send(200, { tenant_id: claims.tenant_id, invitations });
        return;
      }

      if (method === 'POST' && path === '/invitations' && invitationService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        requirePermission(claims.role, 'members:invite');
        if (entitlementsService) {
          await entitlementsService.assertCanInviteMember(claims.tenant_id);
        }
        const body = await readJsonBody<{ email?: string; role?: unknown }>(
          req,
          claims.tenant_id,
        );
        const result = await invitationService.createInvitation({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          email: body.email ?? '',
          role: body.role,
          requestMeta: extractRequestMeta(req),
        });
        send(201, {
          invitation: result.invitation,
          ...(result.inviteUrl ? { invite_url: result.inviteUrl } : {}),
        });
        return;
      }

      const inviteIdMatch = /^\/invitations\/([^/]+)$/.exec(path);
      if (inviteIdMatch && method === 'DELETE' && invitationService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        if (!UUID_REGEX.test(inviteIdMatch[1])) {
          send(404, { error: 'Invitation not found.' });
          return;
        }
        const invitation = await invitationService.revokeInvitation({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          invitationId: inviteIdMatch[1],
          requestMeta: extractRequestMeta(req),
        });
        send(200, { invitation });
        return;
      }

      const revokeMatch = /^\/invitations\/([^/]+)\/revoke$/.exec(path);
      if (revokeMatch && method === 'POST' && invitationService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        if (!UUID_REGEX.test(revokeMatch[1])) {
          send(404, { error: 'Invitation not found.' });
          return;
        }
        const invitation = await invitationService.revokeInvitation({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          invitationId: revokeMatch[1],
          requestMeta: extractRequestMeta(req),
        });
        send(200, { invitation });
        return;
      }

      const resendMatch = /^\/invitations\/([^/]+)\/resend$/.exec(path);
      if (resendMatch && method === 'POST' && invitationService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        if (!UUID_REGEX.test(resendMatch[1])) {
          send(404, { error: 'Invitation not found.' });
          return;
        }
        const result = await invitationService.resendInvitation({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          invitationId: resendMatch[1],
          requestMeta: extractRequestMeta(req),
        });
        send(200, {
          invitation: result.invitation,
          ...(result.inviteUrl ? { invite_url: result.inviteUrl } : {}),
        });
        return;
      }

      if (method === 'GET' && path === '/billing/plans' && billingService) {
        if (req.headers.authorization || req.headers['x-api-key']) {
          const claims = await authenticateAndLimit();
          requireApiKeyScopes(claims.scopes, ['projects:read']);
        }
        const plans = await billingService.listPlans();
        send(200, { plans });
        return;
      }

      if (method === 'GET' && path === '/billing/status' && billingService) {
        const claims = await authenticateAndLimit();
        requireApiKeyScopes(claims.scopes, ['projects:read']);
        const status = await billingService.getBillingStatus(claims.role, claims.tenant_id);
        send(200, status);
        return;
      }

      if (method === 'GET' && path === '/billing' && billingService) {
        const claims = await authenticateAndLimit();
        const summary = await billingService.getBillingSummary(claims.role, claims.tenant_id);
        send(200, summary);
        return;
      }

      if (method === 'GET' && path === '/entitlements' && entitlementsService) {
        const claims = await authenticateAndLimit();
        requirePermission(claims.role, 'projects:read');
        requireApiKeyScopes(claims.scopes, ['projects:read']);
        const snapshot = await entitlementsService.getSnapshot(claims.tenant_id);
        send(200, snapshot);
        return;
      }

      if (method === 'POST' && path === '/billing/checkout' && billingService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const body = await readJsonBody<{
          plan_id?: string;
          planId?: string;
          success_url?: string;
          cancel_url?: string;
        }>(req, claims.tenant_id);
        const result = await billingService.createCheckoutSession({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          targetPlanId: body.plan_id ?? body.planId ?? '',
          successUrl: body.success_url,
          cancelUrl: body.cancel_url,
          requestMeta: extractRequestMeta(req),
        });
        send(200, result);
        return;
      }

      if (method === 'POST' && path === '/billing/portal' && billingService) {
        const claims = await authenticateAndLimit();
        requireJwtSession(claims);
        const body = await readJsonBody<{ return_url?: string }>(req, claims.tenant_id);
        const result = await billingService.createPortalSession({
          actorUserId: claims.user_id,
          actorRole: claims.role,
          tenantId: claims.tenant_id,
          returnUrl: body.return_url,
          requestMeta: extractRequestMeta(req),
        });
        send(200, result);
        return;
      }

      if (method === 'GET' && path === '/usage' && (usageService || usageRepo)) {
        const claims = await authenticateAndLimit();
        requirePermission(claims.role, 'projects:read');
        requireApiKeyScopes(claims.scopes, ['projects:read']);

        const metric = url.searchParams.get('metric') ?? undefined;
        const range = url.searchParams.get('range') ?? undefined;
        const fromParam = url.searchParams.get('from') ?? undefined;
        const toParam = url.searchParams.get('to') ?? undefined;

        if (usageService) {
          const summary = await usageService.getUsageSummary(claims.role, claims.tenant_id, {
            range,
            metric,
            from: fromParam,
            to: toParam,
          });
          const rlLimit = Number(rateLimitHeaders['X-RateLimit-Limit'] ?? summary.quota.rate_limit_per_minute);
          const rlRemaining = rateLimitHeaders['X-RateLimit-Remaining']
            ? Number(rateLimitHeaders['X-RateLimit-Remaining'])
            : undefined;
          const currentMinuteUsed =
            rlRemaining !== undefined ? Math.max(0, rlLimit - rlRemaining) : undefined;

          send(200, {
            ...summary,
            quota: {
              ...summary.quota,
              ...(currentMinuteUsed !== undefined
                ? {
                    current_minute_used: currentMinuteUsed,
                    current_minute_remaining: rlRemaining,
                  }
                : {}),
            },
          });
          return;
        }

        const from = fromParam ? new Date(fromParam) : undefined;
        const to = toParam ? new Date(toParam) : undefined;
        if ((from && Number.isNaN(from.getTime())) || (to && Number.isNaN(to.getTime()))) {
          throw new AuthError(400, 'from and to must be valid ISO-8601 dates.');
        }
        const usage = await usageRepo!.listUsage(claims.tenant_id, { metric, from, to });
        send(200, { tenant_id: claims.tenant_id, usage });
        return;
      }

      if (method === 'GET' && path === '/projects') {
        const claims = await authenticateAndLimit();
        requirePermission(claims.role, 'projects:read');
        requireApiKeyScopes(claims.scopes, ['projects:read']);
        const projects = await projectRepo.listProjects(claims.tenant_id);
        send(200, { tenant_id: claims.tenant_id, projects });
        return;
      }

      if (method === 'POST' && path === '/projects') {
        const claims = await authenticateAndLimit();
        requirePermission(claims.role, 'projects:write_own');
        requireApiKeyScopes(claims.scopes, ['projects:write']);
        const body = await readJsonBody<{ name?: string; description?: string | null }>(
          req,
          claims.tenant_id,
        );
        if (!body.name || !body.name.trim()) {
          throw new AuthError(400, 'Project name is required.');
        }
        if (entitlementsService) {
          await entitlementsService.assertCanCreateProject(claims.tenant_id);
        }

        const project = await projectRepo.createProject({
          tenantId: claims.tenant_id,
          name: body.name,
          description: body.description ?? null,
          createdBy: claims.user_id,
        });
        if (auditService) {
          const meta = extractRequestMeta(req);
          await auditService.record({
            tenantId: claims.tenant_id,
            actorId: claims.user_id,
            action: 'project.created',
            targetType: 'project',
            targetId: project.id,
            metadata: { after: { name: project.name, description: project.description } },
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
          });
        }
        if (usageMeter) {
          void usageMeter.increment(claims.tenant_id, 'projects_created');
        }
        send(201, { project });
        return;
      }

      const projectIdMatch = /^\/projects\/([^/]+)$/.exec(path);
      if (projectIdMatch && (method === 'GET' || method === 'PATCH' || method === 'DELETE')) {
        const claims = await authenticateAndLimit();
        const projectId = projectIdMatch[1];
        const uuidRegex =
          /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

        if (method === 'GET') {
          requirePermission(claims.role, 'projects:read');
          requireApiKeyScopes(claims.scopes, ['projects:read']);
          if (!uuidRegex.test(projectId)) {
            send(404, { error: 'Project not found.' });
            return;
          }
          const project = await projectRepo.getProjectById(claims.tenant_id, projectId);
          if (!project) {
            send(404, { error: 'Project not found.' });
            return;
          }
          send(200, { project });
          return;
        }

        if (method === 'PATCH') {
          requirePermission(claims.role, 'projects:write_own');
          requireApiKeyScopes(claims.scopes, ['projects:write']);
          if (!uuidRegex.test(projectId)) {
            send(404, { error: 'Project not found.' });
            return;
          }
          const existing = await projectRepo.getProjectById(claims.tenant_id, projectId);
          if (!existing) {
            send(404, { error: 'Project not found.' });
            return;
          }
          if (
            !hasPermission(claims.role, 'projects:delete_any') &&
            existing.created_by !== claims.user_id
          ) {
            throw new AuthError(403, 'Forbidden: you can only edit your own projects.');
          }
          const body = await readJsonBody<{ name?: string; description?: string | null }>(
          req,
          claims.tenant_id,
        );
          const updated = await projectRepo.updateProjectById(claims.tenant_id, projectId, {
            name: body.name,
            description: body.description,
          });
          if (auditService && updated) {
            const meta = extractRequestMeta(req);
            await auditService.record({
              tenantId: claims.tenant_id,
              actorId: claims.user_id,
              action: 'project.updated',
              targetType: 'project',
              targetId: updated.id,
              metadata: {
                before: { name: existing.name, description: existing.description },
                after: { name: updated.name, description: updated.description },
              },
              ipAddress: meta.ipAddress,
              userAgent: meta.userAgent,
            });
          }
          send(200, { project: updated });
          return;
        }

        // DELETE /projects/:id
        requirePermission(claims.role, 'projects:write_own');
        requireApiKeyScopes(claims.scopes, ['projects:delete', 'projects:write']);
        if (!uuidRegex.test(projectId)) {
          send(404, { error: 'Project not found.' });
          return;
        }
        const existing = await projectRepo.getProjectById(claims.tenant_id, projectId);
        if (!existing) {
          send(404, { error: 'Project not found.' });
          return;
        }
        requireProjectDeletePermission(claims.role, claims.user_id, existing.created_by);
        await projectRepo.deleteProjectById(claims.tenant_id, projectId);
        if (auditService) {
          const meta = extractRequestMeta(req);
          await auditService.record({
            tenantId: claims.tenant_id,
            actorId: claims.user_id,
            action: 'project.deleted',
            targetType: 'project',
            targetId: existing.id,
            metadata: { before: { name: existing.name, description: existing.description } },
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
          });
        }
        send(200, { deleted: true, id: projectId });
        return;
      }

      send(404, { error: 'Not found.' });
    } catch (err) {
      if (err instanceof RateLimitExceededError) {
        if (usageMeter && activeTenantId) {
          void usageMeter.increment(activeTenantId, 'rate_limited_requests');
        }
        sendJson(
          res,
          429,
          { error: err.message, retry_after: err.retryAfterSeconds },
          { ...corsHeaders, ...err.headers },
        );
        return;
      }
      if (err instanceof RateLimiterUnavailableError) {
        send(503, { error: err.message });
        return;
      }
      if (err instanceof EntitlementError) {
        send(err.statusCode, {
          error: err.message,
          code: err.code,
          details: err.details,
        });
        return;
      }
      if (err instanceof AuthError) {
        send(err.statusCode, { error: err.message });
        return;
      }
      send(500, { error: 'Internal server error.' });
    }
  };
}
