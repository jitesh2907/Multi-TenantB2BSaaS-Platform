import { DRAIN_HASH_LUA_SCRIPT } from '../metering/usageMeter.ts';
import { SLIDING_WINDOW_LUA_SCRIPT } from '../rateLimit/rateLimiter.ts';
import {
  InMemoryApiKeyRepository,
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryBillingRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
  InMemoryUsageRepository,
} from '../stores/inMemoryStores.ts';
import {
  PostgresApiKeyRepository,
  PostgresAuditLogRepository,
  PostgresAuthRepository,
  PostgresBillingRepository,
  PostgresInvitationRepository,
  PostgresProjectRepository,
  PostgresUsageRepository,
} from '../stores/postgresRepositories.ts';
import type {
  ApiKeyRepository,
  AuditLogRepository,
  AuthRepository,
  BillingRepository,
  DbPool,
  InvitationRepository,
  ProjectRepository,
  RedisClient,
  UsageRepository,
} from '../stores/types.ts';

export interface RuntimeStores {
  mode: 'postgres+redis' | 'hybrid' | 'in-memory';
  authRepo: AuthRepository;
  projectRepo: ProjectRepository;
  invitationRepo: InvitationRepository;
  auditRepo: AuditLogRepository;
  apiKeyRepo: ApiKeyRepository;
  usageRepo: UsageRepository;
  billingRepo: BillingRepository;
  redis: RedisClient;
  close: () => Promise<void>;
}

interface NodeRedisLike {
  connect: () => Promise<void>;
  quit: () => Promise<void>;
  get: (key: string) => Promise<string | null>;
  set: (
    key: string,
    value: string,
    opts?: { EX?: number; NX?: boolean },
  ) => Promise<string | null>;
  eval: (
    script: string,
    opts: { keys: string[]; arguments: string[] },
  ) => Promise<unknown>;
  hIncrBy: (key: string, field: string, increment: number) => Promise<number>;
  del: (keys: string | string[]) => Promise<number>;
  sAdd: (key: string, members: string | string[]) => Promise<number>;
  sRem: (key: string, members: string | string[]) => Promise<number>;
  sMembers: (key: string) => Promise<string[]>;
}

function wrapNodeRedis(client: NodeRedisLike): RedisClient {
  return {
    get: (key) => client.get(key),
    set: async (key, value, ttlSeconds) => {
      await client.set(key, value, { EX: ttlSeconds });
    },
    setIfNotExists: async (key, value, ttlSeconds) => {
      const res = await client.set(key, value, { NX: true, EX: ttlSeconds });
      return res === 'OK';
    },
    evalSlidingWindowRateLimit: async (key, nowMs, windowMs, limit, member) => {
      const raw = (await client.eval(SLIDING_WINDOW_LUA_SCRIPT, {
        keys: [key],
        arguments: [String(nowMs), String(windowMs), String(limit), member],
      })) as [number | string, number | string, number | string, number | string];
      return [Number(raw[0]), Number(raw[1]), Number(raw[2]), Number(raw[3])];
    },
    hIncrBy: async (key, field, increment, pendingSetKey) => {
      const next = await client.hIncrBy(key, field, increment);
      if (pendingSetKey) {
        await client.sAdd(pendingSetKey, key);
      }
      return next;
    },
    drainHashAtomically: async (key, pendingSetKey) => {
      const raw = (await client.eval(DRAIN_HASH_LUA_SCRIPT, {
        keys: [key, pendingSetKey],
        arguments: [],
      })) as string[];
      const out: Record<string, number> = {};
      for (let i = 0; i + 1 < raw.length; i += 2) {
        const val = Number(raw[i + 1]);
        if (Number.isFinite(val)) {
          out[raw[i]] = val;
        }
      }
      return out;
    },
    del: (...keys) => (keys.length === 0 ? Promise.resolve(0) : client.del(keys)),
    sAdd: (key, member) => client.sAdd(key, member),
    sRem: (key, member) => client.sRem(key, member),
    sMembers: (key) => client.sMembers(key),
  };
}

export async function createRuntimeStores(
  env: NodeJS.ProcessEnv = process.env,
): Promise<RuntimeStores> {
  const closers: Array<() => Promise<void>> = [];
  let pgPool: DbPool | null = null;
  let redisClient: RedisClient | null = null;

  if (env.DATABASE_URL) {
    const pgModuleName = 'pg';
    const pgMod = (await import(pgModuleName)) as {
      default?: {
        Pool: new (opts: { connectionString: string; max?: number }) => DbPool & {
          end: () => Promise<void>;
        };
      };
      Pool?: new (opts: { connectionString: string; max?: number }) => DbPool & {
        end: () => Promise<void>;
      };
    };
    const PoolCtor = pgMod.Pool ?? pgMod.default?.Pool;
    if (!PoolCtor) {
      throw new Error("Could not resolve pg.Pool constructor from 'pg' package.");
    }
    const pool = new PoolCtor({
      connectionString: env.DATABASE_URL,
      max: Number(env.DB_POOL_MAX ?? 10),
    });

    // Guardrail: verify we are not connecting as a PostgreSQL SUPERUSER/BYPASSRLS role
    const roleCheck = await pool.query<{
      role_name: string;
      rolsuper: boolean;
      rolbypassrls: boolean;
    }>(
      `SELECT CURRENT_USER AS role_name, rolsuper, rolbypassrls
       FROM pg_roles
       WHERE rolname = CURRENT_USER`,
    );
    const current = roleCheck.rows[0];
    if (current && (current.rolsuper || current.rolbypassrls)) {
      await pool.end();
      throw new Error(
        `Refusing to start: DB role '${current.role_name}' has SUPERUSER/BYPASSRLS privileges and would bypass RLS.`,
      );
    }

    pgPool = pool;
    closers.push(() => pool.end());
  }

  if (env.REDIS_URL) {
    const redisModuleName = 'redis';
    const redisMod = (await import(redisModuleName)) as {
      createClient: (opts: { url: string }) => NodeRedisLike;
    };
    const rawRedis = redisMod.createClient({ url: env.REDIS_URL });
    await rawRedis.connect();
    redisClient = wrapNodeRedis(rawRedis);
    closers.push(() => rawRedis.quit());
  }

  const redis = redisClient ?? new InMemoryRedisClient();

  if (pgPool) {
    return {
      mode: redisClient ? 'postgres+redis' : 'hybrid',
      authRepo: new PostgresAuthRepository(pgPool),
      projectRepo: new PostgresProjectRepository(pgPool),
      invitationRepo: new PostgresInvitationRepository(pgPool),
      auditRepo: new PostgresAuditLogRepository(pgPool),
      apiKeyRepo: new PostgresApiKeyRepository(pgPool),
      usageRepo: new PostgresUsageRepository(pgPool),
      billingRepo: new PostgresBillingRepository(pgPool),
      redis,
      close: async () => {
        await Promise.allSettled(closers.map((fn) => fn()));
      },
    };
  }

  const authRepo = new InMemoryAuthRepository();
  return {
    mode: redisClient ? 'hybrid' : 'in-memory',
    authRepo,
    projectRepo: new InMemoryProjectRepository(),
    invitationRepo: new InMemoryInvitationRepository(authRepo),
    auditRepo: new InMemoryAuditLogRepository(),
    apiKeyRepo: new InMemoryApiKeyRepository(authRepo),
    usageRepo: new InMemoryUsageRepository(),
    billingRepo: new InMemoryBillingRepository(authRepo),
    redis,
    close: async () => {
      await Promise.allSettled(closers.map((fn) => fn()));
    },
  };
}
