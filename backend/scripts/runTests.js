'use strict';

// Postgres test files share one database, including its catalog and advisory locks.
// Run those files serially; options must precede the file list for Node to honor them.
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const root = path.join(__dirname, '..');
const files = fs.readdirSync(path.join(root, 'tests'))
  .filter((file) => file.endsWith('.js') && !file.startsWith('.'))
  .sort()
  .map((file) => 'tests/' + file);
const postgres = Boolean(process.env.CHARITY_PORTAL_TEST_DATABASE_URL || process.env.MIG027_TEST_DATABASE_URL);
const args = process.argv.slice(2);
const testEnv = { ...process.env };
if (testEnv.NODE_ENV === undefined) testEnv.NODE_ENV = 'test';
if (testEnv.ACCOUNT_SECURITY_ENFORCED === undefined) testEnv.ACCOUNT_SECURITY_ENFORCED = 'false';

const child = spawn(process.execPath, [
  '--test',
  ...args,
  ...(postgres ? ['--test-concurrency=1'] : []),
  ...files,
], { cwd: root, stdio: 'inherit', env: testEnv });
child.on('error', (error) => { throw error; });
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal));
child.on('close', (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  else process.exitCode = code ?? 1;
});
