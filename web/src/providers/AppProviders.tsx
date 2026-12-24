'use client';

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { ApiClient } from '@/lib/apiClient';
import type { TenantSummary, UserSummary } from '@/lib/types';
import {
  acceptInvitationAndSwitch,
  createAndSwitchOrganization,
  logoutAndClearCache,
  switchOrganization,
} from '@/lib/workspaceController';

interface AuthContextValue {
  api: ApiClient;
  user: UserSummary | null;
  activeTenant: TenantSummary | null;
  isHydrating: boolean;
  isSwitching: boolean;
  login: (input: { email: string; password: string }) => Promise<void>;
  register: (input: {
    email: string;
    password: string;
    fullName: string;
    tenantName?: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  switchOrg: (targetTenantId: string) => Promise<void>;
  createOrg: (input: { name: string; slug?: string }) => Promise<void>;
  acceptInvite: (token: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AppProviders({ children }: { children: ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: false,
            staleTime: 30_000,
          },
        },
      }),
  );

  const [api] = useState(() => new ApiClient({ baseUrl: '/api' }));
  const [user, setUser] = useState<UserSummary | null>(null);
  const [activeTenant, setActiveTenant] = useState<TenantSummary | null>(null);
  const [isHydrating, setIsHydrating] = useState(true);
  const [isSwitching, setIsSwitching] = useState(false);

  useEffect(() => {
    api.setOnSessionExpired(() => {
      queryClient.clear();
      setUser(null);
      setActiveTenant(null);
    });
  }, [api, queryClient]);

  // Restore session silently on page load using the HttpOnly refresh cookie
  useEffect(() => {
    let cancelled = false;
    api
      .refresh()
      .then((res) => {
        if (!cancelled) {
          setUser(res.user);
          setActiveTenant(res.active_tenant);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setUser(null);
          setActiveTenant(null);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsHydrating(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [api]);

  const login = useCallback(
    async (input: { email: string; password: string }) => {
      const res = await api.login(input);
      queryClient.clear();
      setUser(res.user);
      setActiveTenant(res.active_tenant);
    },
    [api, queryClient],
  );

  const register = useCallback(
    async (input: {
      email: string;
      password: string;
      fullName: string;
      tenantName?: string;
    }) => {
      const res = await api.register(input);
      queryClient.clear();
      setUser(res.user);
      setActiveTenant(res.active_tenant);
    },
    [api, queryClient],
  );

  const logout = useCallback(async () => {
    await logoutAndClearCache({
      api,
      queryClient,
      onLoggedOut: () => {
        setUser(null);
        setActiveTenant(null);
      },
    });
  }, [api, queryClient]);

  const switchOrg = useCallback(
    async (targetTenantId: string) => {
      if (targetTenantId === activeTenant?.id) {
        return;
      }
      setIsSwitching(true);
      try {
        await switchOrganization({
          api,
          queryClient,
          targetTenantId,
          onTenantChanged: (nextTenant) => setActiveTenant(nextTenant),
        });
      } finally {
        setIsSwitching(false);
      }
    },
    [activeTenant?.id, api, queryClient],
  );

  const createOrg = useCallback(
    async (input: { name: string; slug?: string }) => {
      setIsSwitching(true);
      try {
        await createAndSwitchOrganization({
          api,
          queryClient,
          name: input.name,
          slug: input.slug,
          onTenantChanged: (nextTenant) => setActiveTenant(nextTenant),
        });
      } finally {
        setIsSwitching(false);
      }
    },
    [api, queryClient],
  );

  const acceptInvite = useCallback(
    async (token: string) => {
      setIsSwitching(true);
      try {
        await acceptInvitationAndSwitch({
          api,
          queryClient,
          token,
          onTenantChanged: (nextTenant) => setActiveTenant(nextTenant),
        });
      } finally {
        setIsSwitching(false);
      }
    },
    [api, queryClient],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      api,
      user,
      activeTenant,
      isHydrating,
      isSwitching,
      login,
      register,
      logout,
      switchOrg,
      createOrg,
      acceptInvite,
    }),
    [
      api,
      user,
      activeTenant,
      isHydrating,
      isSwitching,
      login,
      register,
      logout,
      switchOrg,
      createOrg,
      acceptInvite,
    ],
  );

  return (
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
    </QueryClientProvider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside <AppProviders>.');
  }
  return ctx;
}
