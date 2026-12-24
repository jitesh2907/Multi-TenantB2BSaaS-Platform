'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { LockBadge, UpgradeBanner } from '@/components/UpgradePrompt';
import { WorkspaceShell } from '@/components/WorkspaceShell';
import { isUpgradeRequiredError } from '@/lib/apiClient';
import {
  describeUpgradePrompt,
  upgradeContextFromApiError,
  type UpgradePromptContext,
} from '@/lib/billingHelpers';
import {
  canEditMemberRole,
  canRemoveMember,
  getAssignableRolesForTarget,
  hasRolePermission,
} from '@/lib/rbac';
import type { InvitationRole, MembershipRole } from '@/lib/types';
import { useAuth } from '@/providers/AppProviders';

function TeamSettingsContent() {
  const queryClient = useQueryClient();
  const { api, user, activeTenant, isSwitching } = useAuth();
  const [activeTab, setActiveTab] = useState<'members' | 'invitations'>('members');

  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<InvitationRole>('member');
  const [demoInviteUrl, setDemoInviteUrl] = useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [upgradePrompt, setUpgradePrompt] = useState<UpgradePromptContext | null>(null);

  const canManageInvites = activeTenant
    ? hasRolePermission(activeTenant.role, 'members:invite')
    : false;

  const billingStatusQuery = useQuery({
    queryKey: ['billing-status', activeTenant?.id],
    queryFn: () => api.getBillingStatus(),
    enabled: Boolean(activeTenant && !isSwitching),
  });

  const membersQuery = useQuery({
    queryKey: ['members', activeTenant?.id],
    queryFn: () => api.listMembers(),
    enabled: Boolean(activeTenant && !isSwitching),
  });

  const invitationsQuery = useQuery({
    queryKey: ['invitations', activeTenant?.id],
    queryFn: () => api.listInvitations(),
    enabled: Boolean(activeTenant && !isSwitching && canManageInvites && activeTab === 'invitations'),
  });

  const roleMutation = useMutation({
    mutationFn: ({ membershipId, role }: { membershipId: string; role: MembershipRole }) =>
      api.changeMemberRole(membershipId, role),
    onSuccess: async () => {
      setActionError(null);
      await queryClient.invalidateQueries({ queryKey: ['members', activeTenant?.id] });
    },
    onError: (err) => setActionError(err.message),
  });

  const removeMutation = useMutation({
    mutationFn: (membershipId: string) => api.removeMember(membershipId),
    onSuccess: async () => {
      setActionError(null);
      await queryClient.invalidateQueries({ queryKey: ['members', activeTenant?.id] });
    },
    onError: (err) => setActionError(err.message),
  });

  const createInviteMutation = useMutation({
    mutationFn: (input: { email: string; role: InvitationRole }) => api.createInvitation(input),
    onSuccess: async (res) => {
      setActionError(null);
      setUpgradePrompt(null);
      setInviteEmail('');
      setDemoInviteUrl(res.invite_url ?? null);
      setCopiedUrl(false);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['invitations', activeTenant?.id] }),
        queryClient.invalidateQueries({ queryKey: ['billing-status', activeTenant?.id] }),
      ]);
    },
    onError: (err) => {
      if (isUpgradeRequiredError(err)) {
        setActionError(null);
        setUpgradePrompt(upgradeContextFromApiError(err));
      } else {
        setActionError(err.message);
      }
    },
  });

  const revokeInviteMutation = useMutation({
    mutationFn: (invitationId: string) => api.revokeInvitation(invitationId),
    onSuccess: async () => {
      setActionError(null);
      await queryClient.invalidateQueries({ queryKey: ['invitations', activeTenant?.id] });
    },
    onError: (err) => setActionError(err.message),
  });

  const resendInviteMutation = useMutation({
    mutationFn: (invitationId: string) => api.resendInvitation(invitationId),
    onSuccess: async (res) => {
      setActionError(null);
      setDemoInviteUrl(res.invite_url ?? null);
      setCopiedUrl(false);
      await queryClient.invalidateQueries({ queryKey: ['invitations', activeTenant?.id] });
    },
    onError: (err) => setActionError(err.message),
  });

  if (!activeTenant || !user) {
    return null;
  }

  const members = membersQuery.data?.members ?? [];
  const ownerCount = members.filter((m) => m.role === 'owner').length;
  const assignableRoles = getAssignableRolesForTarget(activeTenant.role);
  const seatQuota = billingStatusQuery.data?.quota_usage.members;
  const seatsAtLimit = seatQuota ? seatQuota.used >= seatQuota.limit : false;
  const effectiveUpgradePrompt =
    upgradePrompt ??
    (seatsAtLimit && seatQuota
      ? describeUpgradePrompt({
          resource: 'members',
          current: seatQuota.used,
          limit: seatQuota.limit,
          planId: billingStatusQuery.data?.effective_plan.id,
        })
      : null);

  function handleSendInvite(e: FormEvent) {
    e.preventDefault();
    if (!inviteEmail.trim()) {
      return;
    }
    createInviteMutation.mutate({ email: inviteEmail.trim(), role: inviteRole });
  }

  async function handleCopyLink(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedUrl(true);
    } catch {
      setCopiedUrl(false);
    }
  }

  return (
    <>
      <header className="page-header">
        <div>
          <h1>Team Settings — {activeTenant.name}</h1>
          <p>
            Manage active members, role assignments, and pending invitations (Your role:{' '}
            <strong>{activeTenant.role}</strong>).
          </p>
        </div>
      </header>

      <div className="tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'members'}
          className={`tab-btn ${activeTab === 'members' ? 'is-active' : ''}`}
          onClick={() => setActiveTab('members')}
        >
          Active Members ({members.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'invitations'}
          className={`tab-btn ${activeTab === 'invitations' ? 'is-active' : ''}`}
          onClick={() => setActiveTab('invitations')}
        >
          Pending Invitations
        </button>
      </div>

      {actionError && <p className="form-error">{actionError}</p>}

      {activeTab === 'members' ? (
        <section className="panel">
          <h2>Active Members</h2>
          {membersQuery.isPending ? (
            <p className="muted">Loading members…</p>
          ) : membersQuery.error ? (
            <p className="form-error">{membersQuery.error.message}</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Joined</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {members.map((member) => {
                  const canChangeRole = canEditMemberRole(activeTenant.role, member.role);
                  const canRemove = canRemoveMember(
                    activeTenant.role,
                    user.id,
                    member.user_id,
                    member.role,
                    ownerCount,
                  );

                  return (
                    <tr key={member.id}>
                      <td>{member.full_name}</td>
                      <td>{member.email}</td>
                      <td>
                        {canChangeRole ? (
                          <select
                            aria-label={`Role for ${member.email}`}
                            value={member.role}
                            disabled={roleMutation.isPending}
                            onChange={(e) =>
                              roleMutation.mutate({
                                membershipId: member.id,
                                role: e.target.value as MembershipRole,
                              })
                            }
                          >
                            {assignableRoles.map((r) => (
                              <option key={r} value={r}>
                                {r}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <span className="role-pill">{member.role}</span>
                        )}
                      </td>
                      <td>{new Date(member.joined_at).toLocaleDateString()}</td>
                      <td>
                        {canRemove ? (
                          <button
                            type="button"
                            className="btn-danger"
                            disabled={removeMutation.isPending}
                            onClick={() => removeMutation.mutate(member.id)}
                          >
                            {member.user_id === user.id ? 'Leave' : 'Remove'}
                          </button>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </section>
      ) : !canManageInvites ? (
        <section className="panel">
          <p className="muted">
            Only organization Owners and Admins can view or manage team invitations.
          </p>
        </section>
      ) : (
        <>
          <section className="panel">
            <div className="quota-header" style={{ marginBottom: '0.75rem' }}>
              <h2>Invite Team Member</h2>
              {seatsAtLimit && <LockBadge label="Seat Limit Reached" />}
            </div>
            <form className="inline-form" onSubmit={handleSendInvite}>
              <input
                type="email"
                placeholder="teammate@company.com"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                required
              />
              <select
                aria-label="Invited role"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as InvitationRole)}
              >
                <option value="admin">admin</option>
                <option value="member">member</option>
                <option value="viewer">viewer</option>
              </select>
              <button
                type="submit"
                className={seatsAtLimit ? 'btn-secondary' : undefined}
                disabled={createInviteMutation.isPending}
              >
                {createInviteMutation.isPending ? 'Sending…' : 'Send Invite'}
              </button>
            </form>

            {effectiveUpgradePrompt && (
              <UpgradeBanner
                context={effectiveUpgradePrompt}
                onDismiss={upgradePrompt ? () => setUpgradePrompt(null) : undefined}
              />
            )}

            {demoInviteUrl && (
              <div className="invite-link-banner">
                <div>
                  <strong>One-time invite link (demo helper):</strong>
                  <code className="invite-url-text">{demoInviteUrl}</code>
                </div>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => handleCopyLink(demoInviteUrl)}
                >
                  {copiedUrl ? 'Copied!' : 'Copy link'}
                </button>
              </div>
            )}
          </section>

          <section className="panel">
            <h2>Invitations</h2>
            {invitationsQuery.isPending ? (
              <p className="muted">Loading invitations…</p>
            ) : invitationsQuery.error ? (
              <p className="form-error">{invitationsQuery.error.message}</p>
            ) : invitationsQuery.data.invitations.length === 0 ? (
              <p className="muted">No invitations sent yet.</p>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Expires</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {invitationsQuery.data.invitations.map((inv) => (
                    <tr key={inv.id}>
                      <td>{inv.email}</td>
                      <td>
                        <span className="role-pill">{inv.role}</span>
                      </td>
                      <td>
                        <span className={`status-badge status-${inv.status}`}>{inv.status}</span>
                      </td>
                      <td>{new Date(inv.expires_at).toLocaleString()}</td>
                      <td className="row-actions">
                        {inv.status === 'pending' ? (
                          <>
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={resendInviteMutation.isPending}
                              onClick={() => resendInviteMutation.mutate(inv.id)}
                            >
                              Resend
                            </button>
                            <button
                              type="button"
                              className="btn-danger"
                              disabled={revokeInviteMutation.isPending}
                              onClick={() => revokeInviteMutation.mutate(inv.id)}
                            >
                              Revoke
                            </button>
                          </>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </>
      )}
    </>
  );
}

export default function TeamSettingsPage() {
  return (
    <WorkspaceShell>
      <TeamSettingsContent />
    </WorkspaceShell>
  );
}
