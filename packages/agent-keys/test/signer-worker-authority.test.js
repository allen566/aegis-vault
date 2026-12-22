/**
 * C6 — signer-worker.js authoritative enforcement (raw IPC tests).
 *
 * These tests talk to signer-worker.js directly over stdin/stdout JSON-lines,
 * bypassing the parent SignerHandle wrappers, so the worker's own fail-closed
 * checks are exercised as the actual security boundary against a compromised
 * parent process.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PQCWallet } from '../src/index.js';

const WORKER_PATH = fileURLToPath(new URL('../src/signer-worker.js', import.meta.url));

function spawnRawWorker() {
  const child = spawn(process.execPath, [WORKER_PATH], {
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true
  });
  let buf = '';
  const queue = [];
  const waiters = [];
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d.toString(); });
  child.stdout.on('data', (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      const waiter = waiters.shift();
      if (waiter) waiter.resolve(msg);
      else queue.push(msg);
    }
  });
  const next = (timeoutMs = 20_000) => {
    if (queue.length) return Promise.resolve(queue.shift());
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`worker response timeout; stderr=${stderr.slice(-300)}`)), timeoutMs);
      waiters.push({
        resolve: (msg) => { clearTimeout(timer); resolve(msg); },
        reject
      });
    });
  };
  return {
    child,
    send(msg) { child.stdin.write(`${JSON.stringify(msg)}\n`); },
    async request(msg) {
      this.send(msg);
      return next();
    },
    async close() {
      try { child.stdin.end(); } catch { /* ignore */ }
      child.kill();
      await new Promise((resolve) => {
        if (child.exitCode !== null) return resolve();
        child.once('exit', resolve);
        setTimeout(resolve, 1000);
      });
    }
  };
}

let envelope;
let password;

before(async () => {
  const wallet = await PQCWallet.generate();
  password = 'worker-authority-pass';
  envelope = wallet.exportEncrypted(password);
});

after(() => {
  // nothing global; workers are closed inside tests
});

test('C6: raw worker enforces default-deny legacy sign + protocol/policy boundaries', async () => {
  const worker = spawnRawWorker();
  try {
    const policy = { type: 'limit', maxPerTx: '10', maxDaily: '100' };
    let res = await worker.request({
      type: 'init',
      envelope,
      password,
      policy,
      allowLegacySign: false
    });
    assert.equal(res.type, 'init_ok');
    assert.equal(res.policySource, 'parent');

    // Default-deny legacy sign().
    res = await worker.request({
      type: 'sign',
      requestId: 's1',
      hash: '0xabcdef1234567890',
      amount: '1'
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /Legacy sign\(\) is disabled by default/i);

    // sign_intent: amount inside the signed payload is policy-checked.
    res = await worker.request({
      type: 'sign_intent',
      requestId: 'i1',
      payload: { type: 'agent_asset_intent', amount: '5', action: 'transfer' }
    });
    assert.equal(res.type, 'signature');
    assert.match(res.sig, /^0x[0-9a-f]+$/i);

    res = await worker.request({
      type: 'sign_intent',
      requestId: 'i2',
      payload: { type: 'agent_asset_intent', amount: '999', action: 'transfer' }
    });
    assert.equal(res.type, 'sign_fail');
    assert.ok(res.error);

    res = await worker.request({
      type: 'sign_intent',
      requestId: 'i3',
      payload: { type: 'agent_asset_intent', action: 'transfer' }
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /no amount/i);

    res = await worker.request({
      type: 'sign_intent',
      requestId: 'i4',
      payload: { type: 'agent_asset_intent', amount: '-5', action: 'transfer' }
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /Invalid amount/i);

    // Metadata channel refuses hash-shaped values and asset-intent payloads.
    res = await worker.request({
      type: 'sign_message',
      requestId: 'm1',
      message: `0x${'ab'.repeat(32)}`
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /hash-shaped/i);

    res = await worker.request({
      type: 'sign_message',
      requestId: 'm2',
      message: JSON.stringify({ type: 'agent_asset_intent', amount: '1', action: 'transfer' })
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /asset-intent/i);

    res = await worker.request({
      type: 'sign_message',
      requestId: 'm3',
      message: JSON.stringify({ action: 'task_claim', taskId: '123' })
    });
    assert.equal(res.type, 'signature');

    res = await worker.request({
      type: 'sign_message',
      requestId: 'm4',
      message: 'a'.repeat(65 * 1024)
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /exceeds/i);

    res = await worker.request({ type: 'unknown_op', requestId: 'u1' });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /Unknown message type/i);
  } finally {
    await worker.close();
  }
});

test('C6: raw worker rejects unauthenticated requests and bad init payloads', async () => {
  const worker = spawnRawWorker();
  try {
    let res = await worker.request({
      type: 'sign',
      requestId: 'x1',
      hash: '0xabcdef1234567890',
      amount: '1'
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /Not initialized/i);

    res = await worker.request({ type: 'init', envelope: { bad: true }, password });
    assert.equal(res.type, 'init_fail');

    res = await worker.request({ type: 'init', envelope, password: 'short' });
    assert.equal(res.type, 'init_fail');

    // Explicit opt-in for legacy hash signing; policy amount checks still apply.
    res = await worker.request({
      type: 'init',
      envelope,
      password,
      policy: { type: 'limit', maxPerTx: '10', maxDaily: '100' },
      allowLegacySign: true
    });
    assert.equal(res.type, 'init_ok');

    res = await worker.request({
      type: 'sign',
      requestId: 's2',
      hash: '0xabcdef1234567890',
      amount: '5'
    });
    assert.equal(res.type, 'signature');

    res = await worker.request({
      type: 'sign',
      requestId: 's3',
      hash: '0xabcdef1234567890'
    });
    assert.equal(res.type, 'sign_fail');
    assert.match(res.error, /no amount/i);
  } finally {
    await worker.close();
  }
});
