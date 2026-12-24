import type { MembershipRole } from './types.ts';

export type FrontendPermission =
  | 'projects:read'
  | 'projects:write_own'
  | 'projects:delete_any'
  | 'members:invite'
  | 'members:update_basic_role'
  | 'members:manage_admin_or_owner'
  | 'audit_logs:read'
  | 'api_keys:manage'
  | 'org:manage';

const ROLE_PERMISSIONS: Readonly<Record<MembershipRole, ReadonlySet<FrontendPermission>>> = {
  owner: new Set<FrontendPermission>([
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
  admin: new Set<FrontendPermission>([
    'projects:read',
    'projects:write_own',
    'projects:delete_any',
    'members:invite',
    'members:update_basic_role',
    'audit_logs:read',
    'api_keys:manage',
  ]),
  member: new Set<FrontendPermission>(['projects:read', 'projects:write_own']),
  viewer: new Set<FrontendPermission>(['projects:read']),
};

export function hasRolePermission(role: MembershipRole, perm: FrontendPermission): boolean {
  return ROLE_PERMISSIONS[role].has(perm);
}

export function canEditMemberRole(
  actorRole: MembershipRole,
  targetRole: MembershipRole,
): boolean {
  if (targetRole === 'owner') {
    return false;
  }
  if (targetRole === 'admin') {
    return hasRolePermission(actorRole, 'members:manage_admin_or_owner');
  }
  return hasRolePermission(actorRole, 'members:update_basic_role');
}

export function getAssignableRolesForTarget(
  actorRole: MembershipRole,
): Array<Exclude<MembershipRole, 'owner'>> {
  if (hasRolePermission(actorRole, 'members:manage_admin_or_owner')) {
    return ['admin', 'member', 'viewer'];
  }
  if (hasRolePermission(actorRole, 'members:update_basic_role')) {
    return ['member', 'viewer'];
  }
  return [];
}

export function canRemoveMember(
  actorRole: MembershipRole,
  actorUserId: string,
  targetUserId: string,
  targetRole: MembershipRole,
  ownerCount: number,
): boolean {
  if (actorUserId === targetUserId) {
    // Sole owner cannot leave without transferring ownership first
    return !(targetRole === 'owner' && ownerCount <= 1);
  }
  if (!hasRolePermission(actorRole, 'members:invite')) {
    return false;
  }
  if (targetRole === 'admin' || targetRole === 'owner') {
    return hasRolePermission(actorRole, 'members:manage_admin_or_owner');
  }
  return true;
}
