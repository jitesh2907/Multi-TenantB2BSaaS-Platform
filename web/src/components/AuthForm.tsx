'use client';

import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useEffect, useState, type FormEvent } from 'react';
import { useAuth } from '@/providers/AppProviders';

export function AuthForm({ mode }: { mode: 'login' | 'signup' }) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { login, register, acceptInvite } = useAuth();

  const prefilledEmail = searchParams.get('email') ?? '';
  const inviteToken = searchParams.get('invite_token') ?? '';
  const redirectTarget = searchParams.get('redirect') ?? '/';

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState(prefilledEmail);
  const [password, setPassword] = useState('');
  const [tenantName, setTenantName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (prefilledEmail) {
      setEmail(prefilledEmail);
    }
  }, [prefilledEmail]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      if (mode === 'login') {
        await login({ email, password });
        router.replace(redirectTarget.startsWith('/') ? redirectTarget : '/');
      } else {
        await register({
          email,
          password,
          fullName,
          tenantName: tenantName.trim() || undefined,
        });
        if (inviteToken) {
          await acceptInvite(inviteToken);
          router.replace('/');
        } else {
          router.replace(redirectTarget.startsWith('/') ? redirectTarget : '/');
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <h1>{mode === 'login' ? 'Sign in' : 'Create your account'}</h1>
        <p className="auth-subtitle">
          {mode === 'login'
            ? 'Access your multi-tenant workspace.'
            : inviteToken
              ? 'Complete registration to join your invited organization.'
              : 'Includes a personal organization so you can start right away.'}
        </p>

        <form className="auth-form" onSubmit={handleSubmit}>
          {mode === 'signup' && (
            <>
              <label>
                Full name
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alice Owner"
                  required
                />
              </label>

              {!inviteToken && (
                <label>
                  Organization name (optional)
                  <input
                    type="text"
                    value={tenantName}
                    onChange={(e) => setTenantName(e.target.value)}
                    placeholder="Acme Corp"
                  />
                </label>
              )}
            </>
          )}

          <label>
            Email
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="alice@acme.io"
              autoComplete="email"
              readOnly={Boolean(inviteToken && prefilledEmail)}
              required
            />
          </label>

          <label>
            Password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 8 characters"
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              minLength={8}
              required
            />
          </label>

          {error && <p className="form-error">{error}</p>}

          <button type="submit" disabled={submitting}>
            {submitting
              ? 'Please wait…'
              : mode === 'login'
                ? 'Sign in'
                : inviteToken
                  ? 'Sign up & join workspace'
                  : 'Create account'}
          </button>
        </form>

        <p className="auth-footer">
          {mode === 'login' ? (
            <>
              Don&apos;t have an account? <Link href="/signup">Sign up</Link>
            </>
          ) : (
            <>
              Already have an account? <Link href="/login">Sign in</Link>
            </>
          )}
        </p>
      </section>
    </main>
  );
}
