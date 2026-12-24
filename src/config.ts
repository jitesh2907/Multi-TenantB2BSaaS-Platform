export interface AuthConfig {
  jwtSecret: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  refreshCookieName: string;
  cookieSecure: boolean;
  cookieSameSite: 'Lax' | 'Strict' | 'None';
  cookiePath: string;
  corsOrigin: string;
  appBaseUrl: string;
  includeInviteUrlInResponse: boolean;
  usageFlushIntervalMs: number;
  stripeSecretKey: string;
  stripeWebhookSecret: string;
  port: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AuthConfig {
  const jwtSecret = env.JWT_SECRET ?? 'dev-only-insecure-secret-change-before-production-32bytes';
  if (jwtSecret.length < 32) {
    throw new Error('JWT_SECRET must be at least 32 characters long.');
  }

  return {
    jwtSecret,
    accessTokenTtlSeconds: Number(env.ACCESS_TOKEN_TTL_SECONDS ?? 900), // 15 minutes
    refreshTokenTtlSeconds: Number(env.REFRESH_TOKEN_TTL_SECONDS ?? 604_800), // 7 days
    refreshCookieName: env.REFRESH_COOKIE_NAME ?? 'refresh_token',
    cookieSecure: env.COOKIE_SECURE !== 'false',
    cookieSameSite: (env.COOKIE_SAME_SITE as AuthConfig['cookieSameSite']) ?? 'Lax',
    cookiePath: env.COOKIE_PATH ?? '/',
    corsOrigin: env.CORS_ORIGIN ?? 'http://localhost:3000',
    appBaseUrl: env.APP_BASE_URL ?? 'http://localhost:3000',
    includeInviteUrlInResponse:
      env.INCLUDE_INVITE_URL_IN_RESPONSE !== 'false' && env.NODE_ENV !== 'production',
    usageFlushIntervalMs: Number(env.USAGE_FLUSH_INTERVAL_MS ?? 60_000),
    stripeSecretKey: env.STRIPE_SECRET_KEY ?? '',
    stripeWebhookSecret: env.STRIPE_WEBHOOK_SECRET ?? '',
    port: Number(env.PORT ?? 3001),
  };
}
