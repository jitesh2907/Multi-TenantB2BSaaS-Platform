import { isMembershipRole, signAccessToken, type MembershipRole } from '../auth/jwt.ts';
import {
  hasPermission,
  requirePermission,
  requireRoleChangePermission,
} from '../auth/rbac.ts';
import type { AuthConfig } from '../config.ts';
import type { RedisSessionStore } from '../stores/sessionStore.ts';
import type { AuthRepository, MembershipRecord, TenantMemberSummary } from '../stores/types.ts';
import type { AuditService } from './auditService.ts';
import { AuthError, mapRepositoryError } from './authService.ts';

export interface RequestMetadata {
  ipAddress?: string | null;
  userAgent?: string | null;
}

export class MemberService {
  private readonly authRepo: AuthRepository;
  private readonly sessionStore?: RedisSessionStore;
  private readonly auditService?: AuditService;
  private readonly config: AuthConfig;
  private readonly nowSeconds: () => number;

  constructor(deps: {
    authRepo: AuthRepository;
    sessionStore?: RedisSessionStore;
    auditService?: AuditService;
    config: AuthConfig;
    nowSeconds?: () => number;
  }) {
    this.authRepo = deps.authRepo;
    this.sessionStore = deps.sessionStore;
    this.auditService = deps.auditService;
    this.config = deps.config;
    this.nowSeconds = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  async listMembers(actorRole: MembershipRole, tenantId: string): Promise<TenantMemberSummary[]> {
    requirePermission(actorRole, 'projects:read');
    return this.authRepo.listTenantMembers(tenantId);
  }

  async changeMemberRole(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    tenantId: string;
    membershipId: string;
    nextRole: unknown;
    requestMeta?: RequestMetadata;
  }): Promise<MembershipRecord> {
    if (!isMembershipRole(input.nextRole)) {
      throw new AuthError(400, "role must be one of 'owner', 'admin', 'member', 'viewer'.");
    }

    const target = await this.authRepo.findMembershipById(input.tenantId, input.membershipId);
    if (!target) {
      throw new AuthError(404, 'Membership not found in organization.');
    }

    requireRoleChangePermission(input.actorRole, target.role, input.nextRole);
    const previousRole = target.role;

    try {
      const updated = await this.authRepo.updateMemberRole(
        input.tenantId,
        target.user_id,
        input.nextRole,
      );
      if (!updated) {
        throw new AuthError(404, 'Membership not found in organization.');
      }

      if (this.auditService) {
        await this.auditService.record({
          tenantId: input.tenantId,
          actorId: input.actorUserId,
          action: 'member.role_updated',
          targetType: 'membership',
          targetId: updated.id,
          metadata: {
            user_id: target.user_id,
            before: { role: previousRole },
            after: { role: input.nextRole },
          },
          ipAddress: input.requestMeta?.ipAddress ?? null,
          userAgent: input.requestMeta?.userAgent ?? null,
        });
      }

      return updated;
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }
  }

  async removeMember(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    tenantId: string;
    membershipId: string;
    requestMeta?: RequestMetadata;
  }): Promise<{ removedUserId: string }> {
    const target = await this.authRepo.findMembershipById(input.tenantId, input.membershipId);
    if (!target) {
      throw new AuthError(404, 'Membership not found in organization.');
    }

    const isSelfLeave = input.actorUserId === target.user_id;
    if (!isSelfLeave) {
      requirePermission(input.actorRole, 'members:invite');
      if (
        (target.role === 'admin' || target.role === 'owner') &&
        !hasPermission(input.actorRole, 'members:manage_admin_or_owner')
      ) {
        throw new AuthError(403, `Forbidden: role '${input.actorRole}' cannot remove '${target.role}'.`);
      }
    }

    try {
      const removed = await this.authRepo.removeMember(input.tenantId, target.user_id);
      if (!removed) {
        throw new AuthError(404, 'Membership not found in organization.');
      }

      // Immediately revoke all active Redis refresh sessions for the removed user
      // so stale refresh tokens cannot linger.
      if (this.sessionStore) {
        await this.sessionStore.revokeAllUserSessions(target.user_id);
      }

      if (this.auditService) {
        await this.auditService.record({
          tenantId: input.tenantId,
          actorId: input.actorUserId,
          action: isSelfLeave ? 'member.left' : 'member.removed',
          targetType: 'membership',
          targetId: target.id,
          metadata: {
            user_id: target.user_id,
            before: { role: target.role },
          },
          ipAddress: input.requestMeta?.ipAddress ?? null,
          userAgent: input.requestMeta?.userAgent ?? null,
        });
      }

      return { removedUserId: target.user_id };
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }
  }

  async transferOwnership(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    sessionId?: string;
    tenantId: string;
    targetUserId: string;
    requestMeta?: RequestMetadata;
  }): Promise<{
    previousOwner: MembershipRecord;
    newOwner: MembershipRecord;
    accessToken: string;
  }> {
    requirePermission(input.actorRole, 'members:manage_admin_or_owner');

    if (!input.targetUserId || input.targetUserId === input.actorUserId) {
      throw new AuthError(400, 'target_user_id must reference another member of the organization.');
    }

    const result = await this.authRepo.transferOwnership(
      input.tenantId,
      input.actorUserId,
      input.targetUserId,
    );
    if (!result) {
      throw new AuthError(404, 'Target member not found in organization.');
    }

    if (this.auditService) {
      await this.auditService.record({
        tenantId: input.tenantId,
        actorId: input.actorUserId,
        action: 'tenant.ownership_transferred',
        targetType: 'tenant',
        targetId: input.tenantId,
        metadata: {
          before: { owner_user_id: input.actorUserId },
          after: { owner_user_id: input.targetUserId },
        },
        ipAddress: input.requestMeta?.ipAddress ?? null,
        userAgent: input.requestMeta?.userAgent ?? null,
      });
    }

    const accessToken = signAccessToken(
      {
        user_id: input.actorUserId,
        tenant_id: input.tenantId,
        role: result.previousOwner.role,
        ...(input.sessionId ? { sid: input.sessionId } : {}),
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSeconds,
      this.nowSeconds(),
    );

    return {
      ...result,
      accessToken,
    };
  }
}
