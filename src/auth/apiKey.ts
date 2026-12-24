import { createHash, randomBytes } from 'node:crypto';

export type ApiKeyEnvironment = 'live' | 'test';

export const API_KEY_SCOPES = [
  'projects:read',
  'projects:write',
  'projects:delete',
  'members:read',
  'audit_logs:read',
] as const;

export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];

export function isApiKeyScope(value: unknown): value is ApiKeyScope {
  return typeof value === 'string' && (API_KEY_SCOPES as readonly string[]).includes(value);
}

export function isApiKeyToken(token: string): boolean {
  return token.startsWith('org_live_') || token.startsWith('org_test_');
}

export function generateApiKey(environment: ApiKeyEnvironment = 'live'): {
  plaintextKey: string;
  keyPrefix: string;
  keyHash: string;
} {
  const prefix = environment === 'test' ? 'org_test_' : 'org_live_';
  const secret = randomBytes(32).toString('base64url');
  const plaintextKey = `${prefix}${secret}`;
  // First 14 chars (e.g. `org_live_a1b2c`) for UI identification & prefix lookup
  const keyPrefix = plaintextKey.slice(0, 14);
  const keyHash = hashApiKey(plaintextKey);
  return { plaintextKey, keyPrefix, keyHash };
}

export function hashApiKey(plaintextKey: string): string {
  return createHash('sha256').update(plaintextKey, 'utf8').digest('hex');
}

export function maskApiKeyPrefix(keyPrefix: string): string {
  return `${keyPrefix}••••••••`;
}
