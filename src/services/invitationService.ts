import { createHash, randomBytes } from 'node:crypto';
import { signAccessToken, type MembershipRole } from '../auth/jwt.ts';
import { requirePermission } from '../auth/rbac.ts';
import type { AuthConfig } from '../config.ts';
import type { RedisSessionStore } from '../stores/sessionStore.ts';
import {
  INVITATION_ROLES,
  type AuthRepository,
  type InvitationPreview,
  type InvitationRecord,
  type InvitationRepository,
  type InvitationRole,
} from '../stores/types.ts';
import type { AuditService } from './auditService.ts';
import { AuthError, mapRepositoryError } from './authService.ts';
import type { RequestMetadata } from './memberService.ts';

const INVITE_TTL_MS = 48 * 60 * 60 * 1000; // 48 hours
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export interface SanitizedInvitation {
  id: string;
  tenant_id: string;
  email: string;
  role: InvitationRole;
  invited_by: string;
  status: InvitationRecord['status'];
  expires_at: Date;
  created_at: Date;
}

export interface InviteEmailMessage {
  to: string;
  orgName: string;
  role: InvitationRole;
  inviteUrl: string;
  expiresAt: Date;
}

export interface InviteMailer {
  sendInvite(message: InviteEmailMessage): Promise<void>;
}

export class ConsoleInviteMailer implements InviteMailer {
  async sendInvite(message: InviteEmailMessage): Promise<void> {
    console.log(
      `[INVITE] To: ${message.to} | Org: ${message.orgName} | Role: ${message.role} | Expires: ${message.expiresAt.toISOString()} | Link: ${message.inviteUrl}`,
    );
  }
}

export function generateInviteToken(): string {
  return randomBytes(32).toString('base64url');
}

export function hashInviteToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

export function sanitizeInvitation(inv: InvitationRecord): SanitizedInvitation {
  return {
    id: inv.id,
    tenant_id: inv.tenant_id,
    email: inv.email,
    role: inv.role,
    invited_by: inv.invited_by,
    status: inv.status,
    expires_at: inv.expires_at,
    created_at: inv.created_at,
  };
}

function isInvitationRole(value: unknown): value is InvitationRole {
  return typeof value === 'string' && (INVITATION_ROLES as readonly string[]).includes(value);
}

export class InvitationService {
  private readonly invitationRepo: InvitationRepository;
  private readonly authRepo: AuthRepository;
  private readonly sessionStore: RedisSessionStore;
  private readonly mailer: InviteMailer;
  private readonly auditService?: AuditService;
  private readonly config: AuthConfig;
  private readonly nowMs: () => number;

  constructor(deps: {
    invitationRepo: InvitationRepository;
    authRepo: AuthRepository;
    sessionStore: RedisSessionStore;
    mailer?: InviteMailer;
    auditService?: AuditService;
    config: AuthConfig;
    nowMs?: () => number;
  }) {
    this.invitationRepo = deps.invitationRepo;
    this.authRepo = deps.authRepo;
    this.sessionStore = deps.sessionStore;
    this.mailer = deps.mailer ?? new ConsoleInviteMailer();
    this.auditService = deps.auditService;
    this.config = deps.config;
    this.nowMs = deps.nowMs ?? (() => Date.now());
  }

  private buildInviteUrl(rawToken: string): string {
    const base = this.config.appBaseUrl.replace(/\/+$/, '');
    return `${base}/invite?token=${encodeURIComponent(rawToken)}`;
  }

  async createInvitation(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    tenantId: string;
    email: string;
    role: unknown;
    requestMeta?: RequestMetadata;
  }): Promise<{ invitation: SanitizedInvitation; inviteUrl?: string }> {
    requirePermission(input.actorRole, 'members:invite');

    const normalizedEmail = (input.email ?? '').trim().toLowerCase();
    if (!EMAIL_REGEX.test(normalizedEmail)) {
      throw new AuthError(400, 'A valid email address is required.');
    }
    if (!isInvitationRole(input.role)) {
      throw new AuthError(
        400,
        "Invitations can only assign 'admin', 'member', or 'viewer' roles (never 'owner').",
      );
    }

    const rawToken = generateInviteToken();
    const tokenHash = hashInviteToken(rawToken);
    const expiresAt = new Date(this.nowMs() + INVITE_TTL_MS);

    try {
      const { invitation, tenantName } = await this.invitationRepo.createInvitation({
        tenantId: input.tenantId,
        email: normalizedEmail,
        role: input.role,
        tokenHash,
        invitedBy: input.actorUserId,
        expiresAt,
      });

      const inviteUrl = this.buildInviteUrl(rawToken);
      await this.mailer.sendInvite({
        to: invitation.email,
        orgName: tenantName,
        role: invitation.role,
        inviteUrl,
        expiresAt: invitation.expires_at,
      });

      if (this.auditService) {
        await this.auditService.record({
          tenantId: input.tenantId,
          actorId: input.actorUserId,
          action: 'member.invited',
          targetType: 'invitation',
          targetId: invitation.id,
          metadata: { after: { email: invitation.email, role: invitation.role } },
          ipAddress: input.requestMeta?.ipAddress ?? null,
          userAgent: input.requestMeta?.userAgent ?? null,
        });
      }

      return {
        invitation: sanitizeInvitation(invitation),
        ...(this.config.includeInviteUrlInResponse ? { inviteUrl } : {}),
      };
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }
  }

  async listInvitations(actorRole: MembershipRole, tenantId: string): Promise<SanitizedInvitation[]> {
    requirePermission(actorRole, 'members:invite');
    const rows = await this.invitationRepo.listInvitations(tenantId);
    return rows.map(sanitizeInvitation);
  }

  async previewInvitation(rawToken: string): Promise<InvitationPreview> {
    if (!rawToken || !rawToken.trim()) {
      throw new AuthError(400, 'Invitation token is required.');
    }
    const tokenHash = hashInviteToken(rawToken.trim());
    const preview = await this.invitationRepo.findPendingByTokenHash(
      tokenHash,
      new Date(this.nowMs()),
    );
    if (!preview) {
      throw new AuthError(404, 'Invitation is invalid or has expired.');
    }
    return preview;
  }

  async acceptInvitation(input: {
    rawToken: string;
    userId: string;
    sessionId?: string;
    requestMeta?: RequestMetadata;
  }): Promise<{
    accessToken: string;
    tokenType: 'Bearer';
    expiresIn: number;
    activeTenant: {
      id: string;
      name: string;
      slug: string;
      role: MembershipRole;
    };
  }> {
    if (!input.rawToken || !input.rawToken.trim()) {
      throw new AuthError(400, 'Invitation token is required.');
    }

    const user = await this.authRepo.findUserById(input.userId);
    if (!user) {
      throw new AuthError(401, 'Authenticated user not found.');
    }

    const tokenHash = hashInviteToken(input.rawToken.trim());
    let membership;
    try {
      membership = await this.invitationRepo.acceptInvitationByTokenHash({
        tokenHash,
        userId: user.id,
        userEmail: user.email,
        now: new Date(this.nowMs()),
      });
    } catch (err) {
      if (err instanceof Error && err.message === 'EMAIL_MISMATCH') {
        throw new AuthError(403, 'Signed-in email does not match the invitation email.');
      }
      if (err && typeof err === 'object' && 'code' in err) {
        const code = (err as { code?: string }).code;
        if (code === '42501') {
          throw new AuthError(403, 'Signed-in email does not match the invitation email.');
        }
        if (code === 'P0002') {
          throw new AuthError(404, 'Invitation is invalid or has expired.');
        }
      }
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw new AuthError(
          mapped.statusCode === 400 ? 404 : mapped.statusCode,
          mapped.message,
        );
      }
      throw err;
    }

    if (input.sessionId) {
      await this.sessionStore.updateSessionTenant(input.sessionId, membership.tenant_id);
    }

    if (this.auditService) {
      await this.auditService.record({
        tenantId: membership.tenant_id,
        actorId: user.id,
        action: 'invitation.accepted',
        targetType: 'membership',
        targetId: membership.tenant_id,
        metadata: { after: { email: user.email, role: membership.role } },
        ipAddress: input.requestMeta?.ipAddress ?? null,
        userAgent: input.requestMeta?.userAgent ?? null,
      });
    }

    const accessToken = signAccessToken(
      {
        user_id: user.id,
        tenant_id: membership.tenant_id,
        role: membership.role,
        ...(input.sessionId ? { sid: input.sessionId } : {}),
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSeconds,
      Math.floor(this.nowMs() / 1000),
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

  async revokeInvitation(input: {
    actorUserId?: string;
    actorRole: MembershipRole;
    tenantId: string;
    invitationId: string;
    requestMeta?: RequestMetadata;
  }): Promise<SanitizedInvitation> {
    requirePermission(input.actorRole, 'members:invite');
    try {
      const revoked = await this.invitationRepo.revokeInvitation(input.tenantId, input.invitationId);
      if (!revoked) {
        throw new AuthError(404, 'Invitation not found.');
      }

      if (this.auditService) {
        await this.auditService.record({
          tenantId: input.tenantId,
          actorId: input.actorUserId ?? null,
          action: 'invitation.revoked',
          targetType: 'invitation',
          targetId: revoked.id,
          metadata: {
            before: { status: 'pending', email: revoked.email },
            after: { status: 'revoked' },
          },
          ipAddress: input.requestMeta?.ipAddress ?? null,
          userAgent: input.requestMeta?.userAgent ?? null,
        });
      }

      return sanitizeInvitation(revoked);
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }
  }

  async resendInvitation(input: {
    actorUserId?: string;
    actorRole: MembershipRole;
    tenantId: string;
    invitationId: string;
    requestMeta?: RequestMetadata;
  }): Promise<{ invitation: SanitizedInvitation; inviteUrl?: string }> {
    requirePermission(input.actorRole, 'members:invite');

    const rawToken = generateInviteToken();
    const newTokenHash = hashInviteToken(rawToken);
    const newExpiresAt = new Date(this.nowMs() + INVITE_TTL_MS);

    try {
      const updated = await this.invitationRepo.resendInvitation({
        tenantId: input.tenantId,
        invitationId: input.invitationId,
        newTokenHash,
        newExpiresAt,
      });
      if (!updated) {
        throw new AuthError(404, 'Invitation not found.');
      }

      const inviteUrl = this.buildInviteUrl(rawToken);
      await this.mailer.sendInvite({
        to: updated.invitation.email,
        orgName: updated.tenantName,
        role: updated.invitation.role,
        inviteUrl,
        expiresAt: updated.invitation.expires_at,
      });

      if (this.auditService) {
        await this.auditService.record({
          tenantId: input.tenantId,
          actorId: input.actorUserId ?? null,
          action: 'invitation.resent',
          targetType: 'invitation',
          targetId: updated.invitation.id,
          metadata: { after: { email: updated.invitation.email, role: updated.invitation.role } },
          ipAddress: input.requestMeta?.ipAddress ?? null,
          userAgent: input.requestMeta?.userAgent ?? null,
        });
      }

      return {
        invitation: sanitizeInvitation(updated.invitation),
        ...(this.config.includeInviteUrlInResponse ? { inviteUrl } : {}),
      };
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }
  }
}
