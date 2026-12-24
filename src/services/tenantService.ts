import { signAccessToken, type MembershipRole } from '../auth/jwt.ts';
import { requirePermission } from '../auth/rbac.ts';
import type { AuthConfig } from '../config.ts';
import { TENANT_SLUG_REGEX } from '../stores/inMemoryStores.ts';
import type { RedisSessionStore } from '../stores/sessionStore.ts';
import type { AuthRepository, MembershipWithTenant } from '../stores/types.ts';
import { AuthError, generatePersonalSlug, mapRepositoryError } from './authService.ts';

export interface SwitchTenantResponse {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  activeTenant: {
    id: string;
    name: string;
    slug: string;
    role: MembershipRole;
  };
}

export class TenantService {
  private readonly authRepo: AuthRepository;
  private readonly sessionStore: RedisSessionStore;
  private readonly config: AuthConfig;
  private readonly nowSeconds: () => number;

  constructor(deps: {
    authRepo: AuthRepository;
    sessionStore: RedisSessionStore;
    config: AuthConfig;
    nowSeconds?: () => number;
  }) {
    this.authRepo = deps.authRepo;
    this.sessionStore = deps.sessionStore;
    this.config = deps.config;
    this.nowSeconds = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  async listTenants(userId: string): Promise<MembershipWithTenant[]> {
    return this.authRepo.listMemberships(userId);
  }

  async createTenant(input: {
    userId: string;
    name: string;
    slug?: string;
  }): Promise<{
    id: string;
    name: string;
    slug: string;
    role: MembershipRole;
    created_at: Date;
  }> {
    if (!input.name || !input.name.trim()) {
      throw new AuthError(400, 'Organization name is required.');
    }

    const slug = input.slug?.trim().toLowerCase() || generatePersonalSlug(input.name);
    if (!TENANT_SLUG_REGEX.test(slug)) {
      throw new AuthError(400, 'slug must be URL-safe lowercase alphanumeric with hyphens.');
    }

    try {
      const { tenant, membership } = await this.authRepo.createTenantWithOwner({
        userId: input.userId,
        name: input.name,
        slug,
      });

      return {
        id: tenant.id,
        name: tenant.name,
        slug: tenant.slug,
        role: membership.role,
        created_at: tenant.created_at,
      };
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }
  }

  async switchTenant(input: {
    userId: string;
    sessionId?: string;
    targetTenantId: string;
  }): Promise<SwitchTenantResponse> {
    if (!input.targetTenantId) {
      throw new AuthError(400, 'tenant_id is required.');
    }

    const membership = await this.authRepo.findMembership(input.userId, input.targetTenantId);
    if (!membership) {
      throw new AuthError(403, 'Membership not found for target organization.');
    }

    if (input.sessionId) {
      await this.sessionStore.updateSessionTenant(input.sessionId, membership.tenant_id);
    }

    const accessToken = signAccessToken(
      {
        user_id: input.userId,
        tenant_id: membership.tenant_id,
        role: membership.role,
        ...(input.sessionId ? { sid: input.sessionId } : {}),
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSeconds,
      this.nowSeconds(),
    );

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn: this.config.accessTokenTtlSeconds,
      activeTenant: {
        id: membership.tenant_id,
        name: membership.tenant_name,
        slug: membership.tenant_slug,
        role: membership.role,
      },
    };
  }

  async deleteTenant(actorRole: MembershipRole, tenantId: string): Promise<boolean> {
    requirePermission(actorRole, 'org:manage');
    return this.authRepo.deleteTenant(tenantId);
  }
}
