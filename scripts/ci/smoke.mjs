import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout } from 'node:timers/promises';

// Exercise the compiled app in the very image that is saved for scanning.
const app = spawn(process.execPath, ['dist/index.js'], { stdio: 'inherit' });
const exited = once(app, 'exit');
try {
  let response;
  for (let attempt = 0; attempt < 30 && app.exitCode === null; attempt++) {
    try {
      response = await fetch('http://127.0.0.1:3000/health', { signal: AbortSignal.timeout(1000) });
      break;
    } catch {
      await setTimeout(100);
    }
  }
  assert.equal(response?.status, 200);
  assert.equal(await response.text(), 'ok');
  const home = await fetch('http://127.0.0.1:3000/', { signal: AbortSignal.timeout(1000) });
  assert.equal(home.status, 200);
  assert.equal(await home.text(), 'Hello, World!');
} finally {
  app.kill('SIGTERM');
  const [code] = await exited;
  assert.equal(code, 0);
}
