import { pathToFileURL } from 'node:url';
import { hashPassword } from '../src/auth/password.ts';
import { loadConfig, type AuthConfig } from '../src/config.ts';
import { createRuntimeStores, type RuntimeStores } from '../src/runtime/createRuntimeDeps.ts';
import { ApiKeyService } from '../src/services/apiKeyService.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { UsageService } from '../src/services/usageService.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import type { UsageUpsertEntry } from '../src/stores/types.ts';

export interface SeedResult {
  acmeTenantId: string;
  indieTenantId: string;
  acmeMembersCount: number;
  indieMembersCount: number;
  acmeProjectsCount: number;
  indieProjectsCount: number;
  acmeApiKeyPrefix: string | null;
  demoPassword: string;
}

const DEMO_PASSWORD = 'DemoPassword#2026';

export async function seedDemoData(
  stores: RuntimeStores,
  options?: {
    config?: AuthConfig;
    nowMs?: () => number;
    fastHashForTests?: boolean;
  },
): Promise<SeedResult> {
  const nowMs = options?.nowMs ?? (() => Date.now());
  const nowSeconds = () => Math.floor(nowMs() / 1000);
  const baseConfig = options?.config ?? loadConfig();
  const config: AuthConfig = {
    ...baseConfig,
    includeInviteUrlInResponse: true,
  };

  const sessionStore = new RedisSessionStore(stores.redis, config.refreshTokenTtlSeconds);
  const auditService = new AuditService(stores.auditRepo);
  const authService = new AuthService({
    authRepo: stores.authRepo,
    sessionStore,
    config,
    argon2Options: options?.fastHashForTests
      ? { memory: 4096, passes: 1, parallelism: 1 }
      : undefined,
    nowSeconds,
  });
  const invitationService = new InvitationService({
    invitationRepo: stores.invitationRepo,
    authRepo: stores.authRepo,
    sessionStore,
    auditService,
    mailer: { async sendInvite() {} },
    config,
    nowMs,
  });
  const apiKeyService = new ApiKeyService({
    apiKeyRepo: stores.apiKeyRepo,
    redis: stores.redis,
    auditService,
    nowMs,
  });
  const usageService = new UsageService({
    usageRepo: stores.usageRepo,
    authRepo: stores.authRepo,
    redis: stores.redis,
    nowMs,
  });

  const ensureOwnerAccount = async (input: {
    email: string;
    fullName: string;
    tenantName: string;
    tenantSlug: string;
  }) => {
    const existing = await stores.authRepo.findUserByEmail(input.email);
    if (existing) {
      const memberships = await stores.authRepo.listMemberships(existing.id);
      const target = memberships.find((m) => m.tenant_slug === input.tenantSlug);
      if (target) {
        return { userId: existing.id, tenantId: target.tenant_id, newlyCreated: false };
      }
      const createdTenant = await stores.authRepo.createTenantWithOwner({
        userId: existing.id,
        name: input.tenantName,
        slug: input.tenantSlug,
      });
      return { userId: existing.id, tenantId: createdTenant.tenant.id, newlyCreated: true };
    }

    const reg = await authService.register({
      email: input.email,
      password: DEMO_PASSWORD,
      fullName: input.fullName,
      tenantName: input.tenantName,
      tenantSlug: input.tenantSlug,
    });
    return { userId: reg.user.id, tenantId: reg.activeTenant.id, newlyCreated: true };
  };

  const ensureInvitedMember = async (input: {
    tenantId: string;
    ownerUserId: string;
    email: string;
    fullName: string;
    role: 'admin' | 'member' | 'viewer';
  }) => {
    let user = await stores.authRepo.findUserByEmail(input.email);
    if (!user) {
      const passwordHash = await hashPassword(
        DEMO_PASSWORD,
        options?.fastHashForTests ? { memory: 4096, passes: 1, parallelism: 1 } : undefined,
      );
      const slug = `personal-${input.email.split('@')[0].replace(/[^a-z0-9]/gi, '-')}`;
      const personal = await stores.authRepo.createAccountWithTenant({
        email: input.email,
        passwordHash,
        fullName: input.fullName,
        tenantName: `${input.fullName} Workspace`,
        tenantSlug: slug,
      });
      user = personal.user;
    }

    const existingMembership = await stores.authRepo.findMembership(user.id, input.tenantId);
    if (existingMembership) {
      return user.id;
    }

    const inv = await invitationService.createInvitation({
      actorUserId: input.ownerUserId,
      actorRole: 'owner',
      tenantId: input.tenantId,
      email: input.email,
      role: input.role,
    });
    const rawToken = new URL(inv.inviteUrl!).searchParams.get('token')!;
    await invitationService.acceptInvitation({
      rawToken,
      userId: user.id,
    });
    return user.id;
  };

  const ensureProject = async (input: {
    tenantId: string;
    createdBy: string;
    name: string;
    description: string;
  }) => {
    const existing = await stores.projectRepo.listProjects(input.tenantId);
    if (existing.some((p) => p.name === input.name)) {
      return;
    }
    const created = await stores.projectRepo.createProject(input);
    await auditService.record({
      tenantId: input.tenantId,
      actorId: input.createdBy,
      action: 'project.created',
      targetType: 'project',
      targetId: created.id,
      metadata: { after: { name: created.name, description: created.description } },
    });
  };

  // =========================================================================
  // 1. Organization A: Acme Corp (Pro Plan, 4 roles, projects, keys, audit & usage)
  // =========================================================================
  const acmeOwner = await ensureOwnerAccount({
    email: 'alice@acme.io',
    fullName: 'Alice Mercer',
    tenantName: 'Acme Corp',
    tenantSlug: 'acme-corp',
  });

  const acmeBilling = await stores.billingRepo.getTenantBilling(acmeOwner.tenantId);
  if (acmeBilling && acmeBilling.tenant.plan_id !== 'pro') {
    const periodEnd = new Date(nowMs() + 25 * 24 * 60 * 60 * 1000);
    await stores.billingRepo.updateTenantSubscription({
      tenantId: acmeOwner.tenantId,
      planId: 'pro',
      stripeCustomerId: 'cus_demo_acme',
      stripeSubscriptionId: 'sub_demo_acme',
      subscriptionStatus: 'active',
      currentPeriodEnd: periodEnd,
      cancelAtPeriodEnd: false,
      pastDueSince: null,
    });
    await auditService.record({
      tenantId: acmeOwner.tenantId,
      actorId: null,
      action: 'billing.plan_changed',
      targetType: 'tenant',
      targetId: acmeOwner.tenantId,
      metadata: {
        before: { plan_id: 'free', subscription_status: 'active' },
        after: { plan_id: 'pro', subscription_status: 'active' },
      },
    });
  }

  const bobId = await ensureInvitedMember({
    tenantId: acmeOwner.tenantId,
    ownerUserId: acmeOwner.userId,
    email: 'bob@acme.io',
    fullName: 'Bob Vance',
    role: 'admin',
  });
  const carolId = await ensureInvitedMember({
    tenantId: acmeOwner.tenantId,
    ownerUserId: acmeOwner.userId,
    email: 'carol@acme.io',
    fullName: 'Carol Lin',
    role: 'member',
  });
  await ensureInvitedMember({
    tenantId: acmeOwner.tenantId,
    ownerUserId: acmeOwner.userId,
    email: 'dave@acme.io',
    fullName: 'Dave Alvarez',
    role: 'viewer',
  });

  // Pending invitation so Pending Invitations tab is populated
  const existingInvites = await stores.invitationRepo.listInvitations(acmeOwner.tenantId);
  if (!existingInvites.some((i) => i.email === 'eve@acme.io' && i.status === 'pending')) {
    await invitationService.createInvitation({
      actorUserId: bobId,
      actorRole: 'admin',
      tenantId: acmeOwner.tenantId,
      email: 'eve@acme.io',
      role: 'member',
    });
  }

  await ensureProject({
    tenantId: acmeOwner.tenantId,
    createdBy: acmeOwner.userId,
    name: 'Core API Gateway',
    description: 'High-throughput edge router with per-tenant sliding window limits.',
  });
  await ensureProject({
    tenantId: acmeOwner.tenantId,
    createdBy: bobId,
    name: 'Enterprise SSO Rollout',
    description: 'SAML 2.0 & OIDC federation for Acme subsidiaries.',
  });
  await ensureProject({
    tenantId: acmeOwner.tenantId,
    createdBy: carolId,
    name: 'Billing Reconciliation Engine',
    description: 'Automated Stripe invoice & hourly usage aggregation pipeline.',
  });

  const existingKeys = await stores.apiKeyRepo.listApiKeys(acmeOwner.tenantId);
  let acmeApiKeyPrefix: string | null = existingKeys[0]?.key_prefix ?? null;
  if (existingKeys.length === 0) {
    const createdKey = await apiKeyService.createApiKey({
      actorUserId: acmeOwner.userId,
      actorRole: 'owner',
      tenantId: acmeOwner.tenantId,
      name: 'CI Pipeline Key',
      scopes: ['projects:read', 'projects:write', 'audit_logs:read'],
      environment: 'live',
    });
    acmeApiKeyPrefix = createdKey.apiKey.key_prefix;
  }

  // Realistic 12-hour usage series if no durable usage records exist yet
  const existingAcmeUsage = await stores.usageRepo.listUsage(acmeOwner.tenantId);
  if (existingAcmeUsage.length === 0) {
    const baseHour = new Date(nowMs());
    baseHour.setUTCMinutes(0, 0, 0);
    const entries: UsageUpsertEntry[] = [];
    for (let h = 11; h >= 0; h -= 1) {
      const periodStart = new Date(baseHour.getTime() - h * 60 * 60 * 1000);
      entries.push({
        tenantId: acmeOwner.tenantId,
        metric: 'api_requests',
        periodStart,
        count: 140 + ((11 - h) * 37) % 190,
      });
      if (h === 4 || h === 1) {
        entries.push({
          tenantId: acmeOwner.tenantId,
          metric: 'projects_created',
          periodStart,
          count: 1,
        });
      }
      if (h === 2) {
        entries.push({
          tenantId: acmeOwner.tenantId,
          metric: 'rate_limited_requests',
          periodStart,
          count: 6,
        });
      }
    }
    await stores.usageRepo.bulkUpsert(entries);
  }

  // =========================================================================
  // 2. Organization B: Indie Studio (Free Plan, owner + member, projects & usage)
  // =========================================================================
  const indieOwner = await ensureOwnerAccount({
    email: 'fiona@indie.studio',
    fullName: 'Fiona Chen',
    tenantName: 'Indie Studio',
    tenantSlug: 'indie-studio',
  });

  await ensureInvitedMember({
    tenantId: indieOwner.tenantId,
    ownerUserId: indieOwner.userId,
    email: 'gus@indie.studio',
    fullName: 'Gus Patel',
    role: 'member',
  });

  await ensureProject({
    tenantId: indieOwner.tenantId,
    createdBy: indieOwner.userId,
    name: 'MVP Landing Page',
    description: 'Marketing site & early-access signup funnel.',
  });
  await ensureProject({
    tenantId: indieOwner.tenantId,
    createdBy: indieOwner.userId,
    name: 'Beta Waitlist',
    description: 'Customer onboarding queue on Free tier.',
  });

  const existingIndieUsage = await stores.usageRepo.listUsage(indieOwner.tenantId);
  if (existingIndieUsage.length === 0) {
    const baseHour = new Date(nowMs());
    baseHour.setUTCMinutes(0, 0, 0);
    await stores.usageRepo.bulkUpsert([
      {
        tenantId: indieOwner.tenantId,
        metric: 'api_requests',
        periodStart: new Date(baseHour.getTime() - 2 * 60 * 60 * 1000),
        count: 42,
      },
      {
        tenantId: indieOwner.tenantId,
        metric: 'api_requests',
        periodStart: baseHour,
        count: 68,
      },
      {
        tenantId: indieOwner.tenantId,
        metric: 'rate_limited_requests',
        periodStart: baseHour,
        count: 4,
      },
    ]);
  }

  // Touch usageService cleanly so compiler keeps the wiring verified
  await usageService.getCurrentMonthRequests(acmeOwner.tenantId);

  const [acmeMembers, indieMembers, acmeProjects, indieProjects] = await Promise.all([
    stores.authRepo.listTenantMembers(acmeOwner.tenantId),
    stores.authRepo.listTenantMembers(indieOwner.tenantId),
    stores.projectRepo.listProjects(acmeOwner.tenantId),
    stores.projectRepo.listProjects(indieOwner.tenantId),
  ]);

  return {
    acmeTenantId: acmeOwner.tenantId,
    indieTenantId: indieOwner.tenantId,
    acmeMembersCount: acmeMembers.length,
    indieMembersCount: indieMembers.length,
    acmeProjectsCount: acmeProjects.length,
    indieProjectsCount: indieProjects.length,
    acmeApiKeyPrefix,
    demoPassword: DEMO_PASSWORD,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const stores = await createRuntimeStores();
  try {
    const summary = await seedDemoData(stores);
    console.log('Seed completed cleanly:', JSON.stringify(summary, null, 2));
  } finally {
    await stores.close();
  }
}
