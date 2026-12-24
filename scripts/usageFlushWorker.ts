import { loadConfig } from '../src/config.ts';
import { UsageFlushWorker } from '../src/metering/usageMeter.ts';
import { createRuntimeStores } from '../src/runtime/createRuntimeDeps.ts';

const config = loadConfig();
const stores = await createRuntimeStores();

const worker = new UsageFlushWorker({
  redis: stores.redis,
  usageRepo: stores.usageRepo,
  onError: (err) => console.error('[USAGE_FLUSH_WORKER_ERROR]', err),
});

worker.start(config.usageFlushIntervalMs);
console.log(
  `UsageFlushWorker running (mode=${stores.mode}, interval=${config.usageFlushIntervalMs}ms)`,
);

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, async () => {
    await worker.flushOnce().catch(() => {});
    await worker.stop();
    await stores.close();
    process.exit(0);
  });
}
