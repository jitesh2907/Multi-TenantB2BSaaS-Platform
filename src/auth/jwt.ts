import { createHmac, timingSafeEqual } from 'node:crypto';

export const MEMBERSHIP_ROLES = ['owner', 'admin', 'member', 'viewer'] as const;
export type MembershipRole = (typeof MEMBERSHIP_ROLES)[number];

export function isMembershipRole(value: unknown): value is MembershipRole {
  return typeof value === 'string' && (MEMBERSHIP_ROLES as readonly string[]).includes(value);
}

export interface AccessTokenClaims {
  user_id: string;
  tenant_id: string;
  role: MembershipRole;
  sid?: string;
  iat: number;
  exp: number;
}

export interface SignAccessTokenInput {
  user_id: string;
  tenant_id: string;
  role: MembershipRole;
  sid?: string;
}

function encodeBase64Url(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

function decodeJsonBase64Url<T>(segment: string): T | null {
  try {
    const raw = Buffer.from(segment, 'base64url').toString('utf8');
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function signAccessToken(
  payload: SignAccessTokenInput,
  secret: string,
  ttlSeconds = 900,
  nowSeconds = Math.floor(Date.now() / 1000),
): string {
  const header = encodeBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const claims: AccessTokenClaims = {
    user_id: payload.user_id,
    tenant_id: payload.tenant_id,
    role: payload.role,
    ...(payload.sid ? { sid: payload.sid } : {}),
    iat: nowSeconds,
    exp: nowSeconds + ttlSeconds,
  };
  const body = encodeBase64Url(JSON.stringify(claims));
  const signingInput = `${header}.${body}`;
  const signature = createHmac('sha256', secret).update(signingInput).digest('base64url');
  return `${signingInput}.${signature}`;
}

export function verifyAccessToken(
  token: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): AccessTokenClaims {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid JWT format.');
  }

  const [headerSeg, payloadSeg, sigSeg] = parts;
  const header = decodeJsonBase64Url<{ alg?: string; typ?: string }>(headerSeg);
  if (!header || header.alg !== 'HS256' || header.typ !== 'JWT') {
    throw new Error('Unsupported JWT algorithm or header.');
  }

  const expectedSig = createHmac('sha256', secret)
    .update(`${headerSeg}.${payloadSeg}`)
    .digest();
  const actualSig = Buffer.from(sigSeg, 'base64url');

  if (actualSig.length !== expectedSig.length || !timingSafeEqual(actualSig, expectedSig)) {
    throw new Error('Invalid JWT signature.');
  }

  const claims = decodeJsonBase64Url<Partial<AccessTokenClaims>>(payloadSeg);
  if (
    !claims ||
    typeof claims.user_id !== 'string' ||
    typeof claims.tenant_id !== 'string' ||
    !isMembershipRole(claims.role) ||
    typeof claims.exp !== 'number' ||
    typeof claims.iat !== 'number'
  ) {
    throw new Error('Invalid JWT claims.');
  }

  if (claims.exp <= nowSeconds) {
    throw new Error('Access token expired.');
  }

  return claims as AccessTokenClaims;
}
