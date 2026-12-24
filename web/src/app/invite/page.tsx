'use client';

import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useState } from 'react';
import type { InvitationPreviewPayload } from '@/lib/types';
import { useAuth } from '@/providers/AppProviders';

function InviteAcceptanceView() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const token = searchParams.get('token') ?? '';

  const { api, user, isHydrating, acceptInvite } = useAuth();
  const [preview, setPreview] = useState<InvitationPreviewPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [accepting, setAccepting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!token) {
      setError('Missing invitation token.');
      setLoading(false);
      return;
    }

    let cancelled = false;
    api
      .previewInvitation(token)
      .then((data) => {
        if (!cancelled) {
          setPreview(data);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Invitation is invalid or has expired.');
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [api, token]);

  async function handleAccept() {
    setError(null);
    setAccepting(true);
    try {
      await acceptInvite(token);
      router.replace('/');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to accept invitation.');
    } finally {
      setAccepting(false);
    }
  }

  if (loading || isHydrating) {
    return (
      <main className="auth-shell">
        <section className="auth-card">
          <p>Validating invitation…</p>
        </section>
      </main>
    );
  }

  if (error || !preview) {
    return (
      <main className="auth-shell">
        <section className="auth-card">
          <h1>Invitation Unavailable</h1>
          <p className="form-error">{error ?? 'Invitation is invalid or has expired.'}</p>
          <p className="auth-footer">
            <Link href="/login">Go to sign in</Link>
          </p>
        </section>
      </main>
    );
  }

  const invitePath = `/invite?token=${encodeURIComponent(token)}`;
  const signupUrl = `/signup?email=${encodeURIComponent(preview.invited_email)}&invite_token=${encodeURIComponent(token)}`;
  const loginUrl = `/login?email=${encodeURIComponent(preview.invited_email)}&redirect=${encodeURIComponent(invitePath)}`;

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <h1>Join {preview.tenant_name}</h1>
        <p className="auth-subtitle">
          You have been invited as <strong>{preview.role}</strong> ({preview.invited_email}).
        </p>

        {user ? (
          <div className="auth-form">
            <p className="muted">Signed in as {user.email}</p>
            <button type="button" disabled={accepting} onClick={handleAccept}>
              {accepting ? 'Joining workspace…' : `Accept invitation to ${preview.tenant_name}`}
            </button>
          </div>
        ) : (
          <div className="auth-form">
            <Link href={signupUrl}>
              <button type="button" style={{ width: '100%' }}>
                Create account &amp; accept
              </button>
            </Link>
            <Link href={loginUrl}>
              <button type="button" className="btn-secondary" style={{ width: '100%' }}>
                Already have an account? Sign in
              </button>
            </Link>
          </div>
        )}
      </section>
    </main>
  );
}

export default function InvitePage() {
  return (
    <Suspense fallback={<div className="loading-screen">Loading invitation…</div>}>
      <InviteAcceptanceView />
    </Suspense>
  );
}
