import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ROOTS = ['src', 'scripts', 'tests', 'web/src'];
const EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.sql']);

function collectFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (entry === 'node_modules' || entry === '.next') continue;
      collectFiles(full, acc);
    } else if (Array.from(EXTENSIONS).some((ext) => entry.endsWith(ext))) {
      acc.push(full);
    }
  }
  return acc;
}

const errors: string[] = [];
const files = ROOTS.flatMap((r) => collectFiles(r));
const liveSecretPattern = new RegExp(`(${['sk', 'live', ''].join('_')}|${['rk', 'live', ''].join('_')}|whsec_[A-Za-z0-9]{24,})`);

for (const file of files) {
  const normalized = file.replace(/\\/g, '/');
  const content = readFileSync(file, 'utf8');
  const lines = content.split(/\r?\n/);

  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    if (/^(<<<<<<<|=======|>>>>>>>)/.test(line)) {
      errors.push(`${normalized}:${lineNo}: Merge conflict marker detected.`);
    }
    if (/\t$/.test(line) || /[ ]+$/.test(line)) {
      errors.push(`${normalized}:${lineNo}: Trailing whitespace.`);
    }
    if (liveSecretPattern.test(line) && !normalized.includes('test') && normalized !== 'scripts/lint.ts') {
      errors.push(`${normalized}:${lineNo}: Suspicious Stripe secret literal found outside tests.`);
    }
  });
}

// Architectural RLS guard: PostgresProjectRepository must never filter by tenant_id manually
const pgRepo = readFileSync('src/stores/postgresRepositories.ts', 'utf8');
const projClassMatch = /class PostgresProjectRepository[\s\S]*?export class/.exec(pgRepo);
if (!projClassMatch) {
  errors.push('Could not locate PostgresProjectRepository in src/stores/postgresRepositories.ts.');
} else {
  const codeWithoutComments = projClassMatch[0].replace(/\/\/.*$/gm, '');
  if (/WHERE\s+.*tenant_id\s*=/i.test(codeWithoutComments)) {
    errors.push('PostgresProjectRepository must rely on RLS instead of manual WHERE tenant_id = ...');
  }
}

// Shell script LF line-ending check so Linux Docker entrypoint executes cleanly
const bootstrapSh = readFileSync('db/init/00_bootstrap.sh', 'utf8');
if (bootstrapSh.includes('\r')) {
  errors.push('db/init/00_bootstrap.sh must use LF line endings (not CRLF).');
}

if (errors.length > 0) {
  console.error('Lint check failed:\n' + errors.join('\n'));
  process.exit(1);
}

console.log(`Lint passed across ${files.length} source, test, script, and SQL files.`);
