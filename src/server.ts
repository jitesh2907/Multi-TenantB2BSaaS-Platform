import { createServer } from 'node:http';
import { HttpStripeGateway } from './billing/stripeClient.ts';
import { loadConfig } from './config.ts';
import { createRequestHandler } from './http/app.ts';
import { UsageFlushWorker, UsageMeter } from './metering/usageMeter.ts';
import { TenantRateLimiter } from './rateLimit/rateLimiter.ts';
import { createRuntimeStores } from './runtime/createRuntimeDeps.ts';
import { ApiKeyService } from './services/apiKeyService.ts';
import { AuditService } from './services/auditService.ts';
import { AuthService } from './services/authService.ts';
import { BillingService } from './services/billingService.ts';
import { EntitlementsService } from './services/entitlementsService.ts';
import { InvitationService } from './services/invitationService.ts';
import { MemberService } from './services/memberService.ts';
import { TenantService } from './services/tenantService.ts';
import { UsageService } from './services/usageService.ts';
import { BillingWebhookService } from './services/webhookService.ts';
import { RedisSessionStore } from './stores/sessionStore.ts';

const config = loadConfig();
const stores = await createRuntimeStores();
const {
  authRepo,
  projectRepo,
  invitationRepo,
  auditRepo,
  apiKeyRepo,
  usageRepo,
  billingRepo,
  redis,
} = stores;

const sessionStore = new RedisSessionStore(redis, config.refreshTokenTtlSeconds);
const auditService = new AuditService(auditRepo);
const authService = new AuthService({ authRepo, sessionStore, config });
const tenantService = new TenantService({ authRepo, sessionStore, config });
const memberService = new MemberService({ authRepo, sessionStore, auditService, config });
const invitationService = new InvitationService({
  invitationRepo,
  authRepo,
  sessionStore,
  auditService,
  config,
});
const apiKeyService = new ApiKeyService({ apiKeyRepo, redis, auditService });
const entitlementsService = new EntitlementsService({
  billingRepo,
  authRepo,
  projectRepo,
  invitationRepo,
  apiKeyRepo,
});
const usageMeter = new UsageMeter({
  redis,
  onError: (err) => console.error('[USAGE_METER_ALERT]', err),
});
const usageService = new UsageService({ usageRepo, authRepo, redis });
const stripe = new HttpStripeGateway(config.stripeSecretKey);
const billingService = new BillingService({
  billingRepo,
  authRepo,
  stripe,
  auditService,
  entitlementsService,
  usageService,
  config,
});
const rateLimiter = new TenantRateLimiter({
  redis,
  authRepo,
  entitlementsService,
  onRedisFailure: (err, ctx) => {
    console.error('[RATE_LIMIT_ALERT]', ctx, err);
  },
});
const webhookService = new BillingWebhookService({
  billingRepo,
  redis,
  rateLimiter,
  auditService,
  config,
});
const enableInProcessFlush = process.env.ENABLE_IN_PROCESS_USAGE_FLUSH !== 'false';
const usageFlushWorker = enableInProcessFlush
  ? new UsageFlushWorker({
      redis,
      usageRepo,
      onError: (err) => console.error('[USAGE_FLUSH_ALERT]', err),
    })
  : null;
usageFlushWorker?.start(config.usageFlushIntervalMs);

const server = createServer(
  createRequestHandler({
    authService,
    tenantService,
    memberService,
    invitationService,
    auditService,
    apiKeyService,
    rateLimiter,
    usageMeter,
    usageRepo,
    usageService,
    billingService,
    webhookService,
    entitlementsService,
    projectRepo,
    config,
  }),
);

server.listen(config.port, () => {
  console.log(`Auth & Tenant API listening on http://localhost:${config.port} (stores=${stores.mode})`);
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, async () => {
    if (usageFlushWorker) {
      await usageFlushWorker.flushOnce().catch(() => {});
      await usageFlushWorker.stop();
    }
    server.close();
    await stores.close();
  });
}
