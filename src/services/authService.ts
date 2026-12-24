import { randomBytes } from 'node:crypto';
import { signAccessToken, type MembershipRole } from '../auth/jwt.ts';
import { hashPassword, verifyPassword, type Argon2Options } from '../auth/password.ts';
import type { AuthConfig } from '../config.ts';
import {
  RepositoryConflictError,
  RepositoryValidationError,
  TENANT_SLUG_REGEX,
} from '../stores/inMemoryStores.ts';
import type { RedisSessionStore } from '../stores/sessionStore.ts';
import type { AuthRepository, MembershipWithTenant } from '../stores/types.ts';

// Dummy Argon2id PHC hash (m=65536,t=3,p=1) used when email is not found
// to equalize login response timing and hinder email enumeration.
const DUMMY_ARGON2_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

export class AuthError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.name = 'AuthError';
    this.statusCode = statusCode;
  }
}

export interface AuthTokenResponse {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  user: {
    id: string;
    email: string;
    fullName: string;
  };
  activeTenant: {
    id: string;
    name: string;
    slug: string;
    role: MembershipRole;
  };
  rawRefreshToken: string;
}

export function generatePersonalSlug(baseName: string): string {
  const cleaned = baseName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  const prefix = cleaned || 'personal';
  return `${prefix}-${randomBytes(3).toString('hex')}`;
}

export function mapRepositoryError(err: unknown): AuthError | null {
  if (err instanceof RepositoryConflictError) {
    return new AuthError(409, err.message);
  }
  if (err instanceof RepositoryValidationError) {
    return new AuthError(400, err.message);
  }
  if (err && typeof err === 'object' && 'code' in err) {
    const code = (err as { code?: string }).code;
    if (code === '23505') {
      return new AuthError(409, 'Resource already exists.');
    }
    if (code === '23514' || code === '22P02') {
      return new AuthError(400, 'Invalid input format.');
    }
  }
  return null;
}

export class AuthService {
  private readonly authRepo: AuthRepository;
  private readonly sessionStore: RedisSessionStore;
  private readonly config: AuthConfig;
  private readonly argon2Options: Argon2Options;
  private readonly nowSeconds: () => number;

  constructor(deps: {
    authRepo: AuthRepository;
    sessionStore: RedisSessionStore;
    config: AuthConfig;
    argon2Options?: Argon2Options;
    nowSeconds?: () => number;
  }) {
    this.authRepo = deps.authRepo;
    this.sessionStore = deps.sessionStore;
    this.config = deps.config;
    this.argon2Options = deps.argon2Options ?? {};
    this.nowSeconds = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  async register(input: {
    email: string;
    password: string;
    fullName: string;
    tenantName?: string;
    tenantSlug?: string;
  }): Promise<AuthTokenResponse> {
    if (!input.email || !input.password || input.password.length < 8 || !input.fullName?.trim()) {
      throw new AuthError(400, 'Valid email, full_name, and password (min 8 chars) are required.');
    }

    const existing = await this.authRepo.findUserByEmail(input.email);
    if (existing) {
      throw new AuthError(409, 'An account with this email already exists.');
    }

    const tenantName = input.tenantName?.trim() || `${input.fullName.trim()}'s Personal Org`;
    const tenantSlug = input.tenantSlug?.trim().toLowerCase() || generatePersonalSlug(input.fullName);
    if (!TENANT_SLUG_REGEX.test(tenantSlug)) {
      throw new AuthError(400, 'tenant_slug must be URL-safe lowercase alphanumeric with hyphens.');
    }

    const passwordHash = await hashPassword(input.password, this.argon2Options);

    let created: Awaited<ReturnType<AuthRepository['createAccountWithTenant']>>;
    try {
      created = await this.authRepo.createAccountWithTenant({
        email: input.email,
        passwordHash,
        fullName: input.fullName,
        tenantName,
        tenantSlug,
      });
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }

    const { user, tenant, membership } = created;
    const session = await this.sessionStore.createSession(user.id, tenant.id);
    const accessToken = signAccessToken(
      {
        user_id: user.id,
        tenant_id: tenant.id,
        role: membership.role,
        sid: session.sessionId,
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSeconds,
      this.nowSeconds(),
    );

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn: this.config.accessTokenTtlSeconds,
      user: { id: user.id, email: user.email, fullName: user.full_name },
      activeTenant: {
        id: tenant.id,
        name: tenant.name,
        slug: tenant.slug,
        role: membership.role,
      },
      rawRefreshToken: session.rawToken,
    };
  }

  async login(input: {
    email: string;
    password: string;
    tenantId?: string;
  }): Promise<AuthTokenResponse> {
    if (!input.email || !input.password) {
      throw new AuthError(400, 'email and password are required.');
    }

    const user = await this.authRepo.findUserByEmail(input.email);
    if (!user) {
      await verifyPassword(input.password, DUMMY_ARGON2_HASH);
      throw new AuthError(401, 'Invalid email or password.');
    }

    const valid = await verifyPassword(input.password, user.password_hash);
    if (!valid) {
      throw new AuthError(401, 'Invalid email or password.');
    }

    const membership: MembershipWithTenant | null = input.tenantId
      ? await this.authRepo.findMembership(user.id, input.tenantId)
      : await this.authRepo.findDefaultMembership(user.id);

    if (!membership) {
      throw new AuthError(403, 'No active organization membership found for this user.');
    }

    const session = await this.sessionStore.createSession(user.id, membership.tenant_id);
    const accessToken = signAccessToken(
      {
        user_id: user.id,
        tenant_id: membership.tenant_id,
        role: membership.role,
        sid: session.sessionId,
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSeconds,
      this.nowSeconds(),
    );

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn: this.config.accessTokenTtlSeconds,
      user: { id: user.id, email: user.email, fullName: user.full_name },
      activeTenant: {
        id: membership.tenant_id,
        name: membership.tenant_name,
        slug: membership.tenant_slug,
        role: membership.role,
      },
      rawRefreshToken: session.rawToken,
    };
  }

  async refresh(rawRefreshToken: string | undefined): Promise<AuthTokenResponse> {
    if (!rawRefreshToken) {
      throw new AuthError(401, 'Missing refresh token.');
    }

    const rotated = await this.sessionStore.rotateRefreshToken(rawRefreshToken);
    if (!rotated) {
      throw new AuthError(401, 'Invalid, expired, or revoked refresh token.');
    }

    const user = await this.authRepo.findUserById(rotated.session.userId);
    if (!user) {
      await this.sessionStore.revokeAllUserSessions(rotated.session.userId);
      throw new AuthError(401, 'User account no longer exists.');
    }

    const membership = await this.authRepo.findMembership(
      user.id,
      rotated.session.activeTenantId,
    );
    if (!membership) {
      throw new AuthError(403, 'User is no longer a member of the active organization.');
    }

    const accessToken = signAccessToken(
      {
        user_id: user.id,
        tenant_id: membership.tenant_id,
        role: membership.role,
        sid: rotated.session.sessionId,
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSeconds,
      this.nowSeconds(),
    );

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn: this.config.accessTokenTtlSeconds,
      user: { id: user.id, email: user.email, fullName: user.full_name },
      activeTenant: {
        id: membership.tenant_id,
        name: membership.tenant_name,
        slug: membership.tenant_slug,
        role: membership.role,
      },
      rawRefreshToken: rotated.newRawToken,
    };
  }

  async logout(rawRefreshToken: string | undefined): Promise<void> {
    if (!rawRefreshToken) {
      return;
    }
    await this.sessionStore.revokeSessionByToken(rawRefreshToken);
  }
}
