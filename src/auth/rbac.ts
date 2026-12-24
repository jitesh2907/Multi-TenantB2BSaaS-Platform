import type { ApiKeyScope } from './apiKey.ts';
import type { MembershipRole } from './jwt.ts';
import { AuthError } from '../services/authService.ts';

export const PERMISSIONS = [
  'projects:read',
  'projects:write_own',
  'projects:delete_any',
  'members:invite',
  'members:update_basic_role',
  'members:manage_admin_or_owner',
  'audit_logs:read',
  'api_keys:manage',
  'org:manage',
] as const;

export type Permission = (typeof PERMISSIONS)[number];

/**
 * Central RBAC permission matrix — single source of truth for all role checks.
 *
 * Action / Capability                      | Owner | Admin | Member | Viewer
 * -----------------------------------------+-------+-------+--------+-------
 * View projects & workspace data           |  Yes  |  Yes  |  Yes   |  Yes
 * Create / edit / delete own projects      |  Yes  |  Yes  |  Yes   |  No
 * Delete any project in org                |  Yes  |  Yes  |  No    |  No
 * Invite / revoke members                  |  Yes  |  Yes  |  No    |  No
 * Change Member / Viewer roles             |  Yes  |  Yes  |  No    |  No
 * Promote / demote Admin or transfer Owner |  Yes  |  No   |  No    |  No
 * View & export audit logs                 |  Yes  |  Yes  |  No    |  No
 * Delete organization / manage billing     |  Yes  |  No   |  No    |  No
 */
export const ROLE_PERMISSIONS: Readonly<Record<MembershipRole, ReadonlySet<Permission>>> = {
  owner: new Set<Permission>([
    'projects:read',
    'projects:write_own',
    'projects:delete_any',
    'members:invite',
    'members:update_basic_role',
    'members:manage_admin_or_owner',
    'audit_logs:read',
    'api_keys:manage',
    'org:manage',
  ]),
  admin: new Set<Permission>([
    'projects:read',
    'projects:write_own',
    'projects:delete_any',
    'members:invite',
    'members:update_basic_role',
    'audit_logs:read',
    'api_keys:manage',
  ]),
  member: new Set<Permission>([
    'projects:read',
    'projects:write_own',
  ]),
  viewer: new Set<Permission>([
    'projects:read',
  ]),
};

export function hasPermission(role: MembershipRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].has(permission);
}

export function requirePermission(role: MembershipRole, permission: Permission): void {
  if (!hasPermission(role, permission)) {
    throw new AuthError(403, `Forbidden: role '${role}' lacks permission '${permission}'.`);
  }
}

export function canDeleteProject(
  role: MembershipRole,
  actorUserId: string,
  projectCreatedBy: string,
): boolean {
  if (hasPermission(role, 'projects:delete_any')) {
    return true;
  }
  return hasPermission(role, 'projects:write_own') && projectCreatedBy === actorUserId;
}

export function requireProjectDeletePermission(
  role: MembershipRole,
  actorUserId: string,
  projectCreatedBy: string,
): void {
  if (!canDeleteProject(role, actorUserId, projectCreatedBy)) {
    throw new AuthError(403, 'Forbidden: you can only delete your own projects.');
  }
}

export function canChangeMemberRole(
  actorRole: MembershipRole,
  currentTargetRole: MembershipRole,
  nextTargetRole: MembershipRole,
): boolean {
  const involvesPrivilegedRole =
    currentTargetRole === 'admin' ||
    currentTargetRole === 'owner' ||
    nextTargetRole === 'admin' ||
    nextTargetRole === 'owner';

  if (involvesPrivilegedRole) {
    return hasPermission(actorRole, 'members:manage_admin_or_owner');
  }

  return hasPermission(actorRole, 'members:update_basic_role');
}

export function requireRoleChangePermission(
  actorRole: MembershipRole,
  currentTargetRole: MembershipRole,
  nextTargetRole: MembershipRole,
): void {
  if (!canChangeMemberRole(actorRole, currentTargetRole, nextTargetRole)) {
    throw new AuthError(
      403,
      `Forbidden: role '${actorRole}' cannot change a member from '${currentTargetRole}' to '${nextTargetRole}'.`,
    );
  }
}

export const SCOPE_TO_PERMISSION: Readonly<Record<ApiKeyScope, Permission>> = {
  'projects:read': 'projects:read',
  'projects:write': 'projects:write_own',
  'projects:delete': 'projects:delete_any',
  'members:read': 'projects:read',
  'audit_logs:read': 'audit_logs:read',
};

export function requireApiKeyScopes(
  grantedScopes: readonly string[] | undefined,
  requiredAnyOf: readonly ApiKeyScope[],
): void {
  if (!grantedScopes) {
    return;
  }
  const hasMatch = requiredAnyOf.some((scope) => grantedScopes.includes(scope));
  if (!hasMatch) {
    throw new AuthError(
      403,
      `Forbidden: API key lacks required scope (${requiredAnyOf.join(' or ')}).`,
    );
  }
}
