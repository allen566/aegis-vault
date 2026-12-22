import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  generateKeyPair,
  sign,
  verify,
  hash,
  randomBytes,
  getPQCInfo,
  PQC_SCHEME_ID,
  PQC_SCHEME_VERSION,
  encryptPrivateKey,
  decryptPrivateKey,
  verifyPassword,
  assessPasswordStrength,
  isValidEnvelope,
  KEY_MODELS,
  deriveOpKeySeed,
  deriveOpKeySeedV2,
  validateAgentId,
  OpKeyVersionRegistry,
  OP_KEY_REGISTRY_KEY_PREFIX,
  isKeyExpired,
  MonotonicClock,
  MONOTONIC_CLOCK_STORE_KEY,
  generateMasterKey,
  calculateKeyFingerprint,
  generateAddress,
  validateAddress,
  PQCWallet,
  Transaction,
  issueCustodyToken,
  verifyCustodyToken,
  createCustodyTokenRevocationList,
  publicKeyFingerprint,
  SPEND_MODES,
  checkSpendAllowed,
  takeoverGuard,
  takeoverWallet
} from '../src/index.js';

// ─── PQC ────────────────────────────────────────────────────────────────
test('generateKeyPair produces valid Dilithium2 key pair', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  assert.equal(privateKey.length, 2560);
  assert.equal(publicKey.length, 1312);
});

test('sign and verify round-trip', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const sig = Buffer.from(await sign('hello', privateKey));
  assert.equal(sig.length, 2420);
  assert.equal(await verify('hello', sig, publicKey), true);
  assert.equal(await verify('tampered', sig, publicKey), false);
});

test('hash and randomBytes are non-trivial', () => {
  assert.equal(hash('data').length, 64);
  assert.equal(randomBytes(16).length, 16);
});

test('getPQCInfo reports FIPS 204', () => {
  assert.equal(getPQCInfo().algorithm, 'Dilithium2');
  assert.equal(getPQCInfo().nistStandard, 'FIPS 204');
});

test('getPQCInfo carries the ml-dsa-44 scheme identity', () => {
  const info = getPQCInfo();
  assert.equal(info.schemeId, 'ml-dsa-44');
  assert.equal(info.schemeVersion, 1);
  assert.equal(PQC_SCHEME_ID, 'ml-dsa-44');
  assert.equal(PQC_SCHEME_VERSION, 1);
});

// ─── Encryption ─────────────────────────────────────────────────────────
test('encrypt/decrypt private key round-trip', () => {
  const { privateKey } = { privateKey: Buffer.from('a'.repeat(64), 'hex') };
  const envelope = encryptPrivateKey(privateKey, 'correct horse battery', { address: 'ng1xxx' });
  assert.equal(isValidEnvelope(envelope), true);
  const recovered = decryptPrivateKey(envelope, 'correct horse battery');
  assert.deepEqual(recovered, privateKey);
  assert.equal(verifyPassword(envelope, 'wrong password'), false);
});

test('AES-GCM rejects tampered ciphertext', () => {
  const privateKey = Buffer.from('b'.repeat(64), 'hex');
  const envelope = encryptPrivateKey(privateKey, 'password1234');
  envelope.ciphertext = envelope.ciphertext.slice(0, -2) + '00';
  assert.throws(() => decryptPrivateKey(envelope, 'password1234'));
});

// ─── Derivation ─────────────────────────────────────────────────────────
test('deriveOpKeySeed is deterministic per (agentId, version)', async () => {
  const master = generateMasterKey();
  const a1 = await deriveOpKeySeed(master, { agentId: 'agent-1', version: 1 });
  const a2 = await deriveOpKeySeed(master, { agentId: 'agent-1', version: 1 });
  const b = await deriveOpKeySeed(master, { agentId: 'agent-2', version: 1 });
  assert.deepEqual(a1, a2);
  assert.notDeepEqual(a1, b);
});

test('KEY_MODELS exposes all three modes', () => {
  assert.deepEqual(KEY_MODELS, {
    HYBRID: 'hybrid',
    SELF_SOVEREIGN: 'self-sovereign',
    SERVER_MANAGED: 'server-managed'
  });
});

// ─── Address ────────────────────────────────────────────────────────────
test('generateAddress produces valid ng1 address', async () => {
  const { publicKey } = await generateKeyPair();
  const address = generateAddress(publicKey);
  assert.ok(address.startsWith('ng1'));
  assert.equal(validateAddress(address).valid, true);
  assert.equal(validateAddress('ng1broken').valid, false);
});

// ─── Wallet ─────────────────────────────────────────────────────────────
test('PQCWallet generate + sign/verify', async () => {
  const wallet = await PQCWallet.generate();
  assert.ok(wallet.address.startsWith('ng1'));
  const sig = await wallet.sign('payload');
  assert.equal(await wallet.verify('payload', sig), true);
});

test('PQCWallet encrypted export/import', async () => {
  const wallet = await PQCWallet.generate();
  const envelope = wallet.exportEncrypted('passphrase');
  const restored = PQCWallet.importEncrypted(envelope, 'passphrase');
  assert.equal(restored.address, wallet.address);
  const wrong = PQCWallet.importEncrypted(envelope, 'wrong');
  assert.equal(wrong, null);
});

test('PQCWallet.importEncrypted strict mode surfaces failure reasons', async () => {
  const wallet = await PQCWallet.generate();
  const envelope = wallet.exportEncrypted('passphrase');
  assert.equal(PQCWallet.importEncrypted(null, 'passphrase'), null);
  assert.throws(
    () => PQCWallet.importEncrypted(null, 'passphrase', { throwOnError: true }),
    (err) => err.code === 'INVALID_ENVELOPE'
  );
  assert.throws(
    () => PQCWallet.importEncrypted(envelope, 'wrongpassword', { throwOnError: true }),
    (err) => err.code === 'AUTH_FAILED'
  );
  const restored = PQCWallet.importEncrypted(envelope, 'passphrase', { throwOnError: true });
  assert.equal(restored.address, wallet.address);
});

test('Transaction create + sign + verify', async () => {
  const from = await PQCWallet.generate(1000n);
  const to = await PQCWallet.generate();
  const tx = Transaction.create(from, to.address, 100n, 1n);
  await tx.sign(from);
  assert.equal(await tx.verify(from), true);
});

// ─── Custody ────────────────────────────────────────────────────────────
test('custody token issue/verify with secret', async () => {
  const { publicKey } = await generateKeyPair();
  const pubHex = publicKey.toString('hex');
  const { token } = issueCustodyToken({ agentId: 'a1', address: 'ng1xxx', publicKeyHex: pubHex, secret: 's'.repeat(32) });
  const ok = verifyCustodyToken(token, 's'.repeat(32), { agentId: 'a1' });
  assert.equal(ok.valid, true);
  const bad = verifyCustodyToken(token, 'other-secret-'.repeat(4));
  assert.equal(bad.valid, false);
});

test('custody token rejects weak signing secrets', async () => {
  const { publicKey } = await generateKeyPair();
  const pubHex = publicKey.toString('hex');
  assert.throws(
    () => issueCustodyToken({ agentId: 'a1', address: 'ng1x', publicKeyHex: pubHex, secret: 's'.repeat(31) }),
    /at least 32 bytes/i
  );
  assert.throws(
    () => verifyCustodyToken('a.b.c', 'short'),
    /at least 32 bytes/i
  );
  // 32 UTF-8 bytes is the minimum accepted (multibyte chars count by bytes).
  const secret = 's'.repeat(32);
  const { token } = issueCustodyToken({ agentId: 'a1', address: 'ng1x', publicKeyHex: pubHex, secret });
  assert.equal(verifyCustodyToken(token, secret).valid, true);
});

test('custody token embeds jti and supports immediate revocation', async () => {
  const { publicKey } = await generateKeyPair();
  const pubHex = publicKey.toString('hex');
  const secret = 's'.repeat(32);
  const { token, jti: returnedJti } = issueCustodyToken({
    agentId: 'a1',
    address: 'ng1x',
    publicKeyHex: pubHex,
    secret
  });
  assert.ok(returnedJti && typeof returnedJti === 'string');
  const parsed = verifyCustodyToken(token, secret, { agentId: 'a1' });
  assert.equal(parsed.valid, true);
  assert.equal(parsed.payload.jti, returnedJti);

  const list = createCustodyTokenRevocationList();
  assert.equal(list.verify(token, secret, { agentId: 'a1' }).valid, true);
  const revokedJti = list.revoke(token, secret);
  assert.equal(revokedJti, returnedJti);
  assert.equal(list.isRevoked(returnedJti), true);
  assert.equal(list.size, 1);
  const denied = list.verify(token, secret, { agentId: 'a1' });
  assert.equal(denied.valid, false);
  assert.equal(denied.reason, 'token revoked');

  // Direct verifyCustodyToken also honors isRevoked / revokedJtis.
  assert.equal(
    verifyCustodyToken(token, secret, { isRevoked: (id) => id === returnedJti }).reason,
    'token revoked'
  );
  assert.equal(
    verifyCustodyToken(token, secret, { revokedJtis: new Set([returnedJti]) }).reason,
    'token revoked'
  );

  // A separate token is unaffected; revoking with a wrong secret is rejected.
  const { token: otherToken } = issueCustodyToken({
    agentId: 'a2',
    address: 'ng1y',
    publicKeyHex: pubHex,
    secret
  });
  assert.equal(list.verify(otherToken, secret, { agentId: 'a2' }).valid, true);
  assert.throws(
    () => list.revoke(otherToken, 'x'.repeat(32)),
    /cannot revoke invalid token: invalid signature/
  );
});

test('publicKeyFingerprint is stable', async () => {
  const { publicKey } = await generateKeyPair();
  const hex = publicKey.toString('hex');
  assert.equal(publicKeyFingerprint(hex), publicKeyFingerprint(hex));
});

// ─── Takeover ───────────────────────────────────────────────────────────
test('checkSpendAllowed enforces limits', () => {
  assert.equal(checkSpendAllowed({ type: 'unlimited' }, { amount: 1e9 }).allowed, true);
  assert.equal(checkSpendAllowed({ type: 'limit', maxPerTx: 100 }, { amount: 200 }).allowed, false);
  assert.equal(checkSpendAllowed({ type: 'require-approval' }, { amount: 1 }).requiresApproval, true);
});

test('takeoverGuard detects control change', () => {
  assert.equal(takeoverGuard({ type: 'unlimited' }, { type: 'unlimited' }), true);
  assert.equal(takeoverGuard({ type: 'unlimited' }, { type: 'require-approval' }), false);
});

test('takeoverWallet rotates to require-approval', async () => {
  const master = generateMasterKey();
  const { config, version } = await takeoverWallet(master, 'agent-1', 1);
  assert.equal(config.type, SPEND_MODES.REQUIRE_APPROVAL);
  assert.equal(version, 2);
});

test('OpKeyVersionRegistry rotates, revokes old versions, and survives restart', async () => {
  const data = new Map();
  const store = {
    read: (key) => (data.has(key) ? JSON.parse(JSON.stringify(data.get(key))) : null),
    write: (key, value) => { data.set(key, JSON.parse(JSON.stringify(value))); }
  };
  const master = generateMasterKey();
  const agentId = 'agent-registry';
  const registry = new OpKeyVersionRegistry({ store });

  assert.equal(registry.getActiveVersion(agentId), null);
  assert.equal(registry.isVersionActive(agentId, 1), false);

  const first = await registry.rotate(master, agentId);
  assert.equal(first.version, 1);
  assert.equal(first.revokedVersion, null);
  assert.equal(first.opKeySeed.length, 32);
  assert.equal(registry.isVersionActive(agentId, 1), true);
  assert.equal(registry.assertVersionActive(agentId, 1), true);
  assert.ok(data.has(`${OP_KEY_REGISTRY_KEY_PREFIX}${agentId}`));

  const second = await registry.rotate(master, agentId);
  assert.equal(second.version, 2);
  assert.equal(second.revokedVersion, 1);
  assert.equal(registry.isVersionActive(agentId, 1), false);
  assert.equal(registry.isVersionActive(agentId, 2), true);
  assert.throws(() => registry.assertVersionActive(agentId, 1), /revoked or not active/i);

  // Simulated restart: a fresh registry backed by the same store keeps the state.
  const restarted = new OpKeyVersionRegistry({ store });
  assert.equal(restarted.getActiveVersion(agentId), 2);
  assert.equal(restarted.isVersionActive(agentId, 1), false);
  assert.equal(restarted.isVersionActive(agentId, 2), true);

  // Explicit revocation makes the active version unusable; next rotation still advances.
  restarted.revokeVersion(agentId, 2);
  assert.equal(restarted.getActiveVersion(agentId), null);
  assert.throws(() => restarted.assertVersionActive(agentId, 2), /revoked or not active/i);
  const third = await restarted.rotate(master, agentId);
  assert.equal(third.version, 3);
  assert.equal(third.revokedVersion, 2);
  assert.equal(restarted.isVersionActive(agentId, 3), true);

  // Bad arguments / bad store fail closed.
  assert.throws(() => new OpKeyVersionRegistry({ store: {} }), /store must implement/);
  assert.throws(() => restarted.revokeVersion(agentId, 0), /positive integer/);
  await assert.rejects(() => restarted.rotate(master, agentId, -1), /non-negative integer/);
});

test('derivation rejects unsafe agentId values (B1 delimiter/control/length)', async () => {
  const master = generateMasterKey();
  const badIds = ['', '   ', 'a/b', 'a\\b', 'a\u0000b', 'a\nb', ' agent-1', 'agent-1 ', 'x'.repeat(129), null, 123];
  for (const bad of badIds) {
    assert.throws(() => validateAgentId(bad), /agentId/i);
    await assert.rejects(() => deriveOpKeySeed(master, { agentId: bad }), /agentId/i);
    await assert.rejects(() => deriveOpKeySeedV2(master, { agentId: bad }), /agentId/i);
  }
  assert.equal(validateAgentId('agent_1:team@example'), 'agent_1:team@example');
  const seed = await deriveOpKeySeedV2(master, { agentId: 'agent_1:team@example', version: 1 });
  assert.equal(seed.length, 32);
  assert.throws(() => new OpKeyVersionRegistry().getState('a/b'), /Invalid agentId/i);
});

test('OpKeyVersionRegistry.rotate uses v2 domain-separated derivation by default', async () => {
  const master = generateMasterKey();
  const agentId = 'agent-v2-rotation';
  const registry = new OpKeyVersionRegistry();
  const rotated = await registry.rotate(master, agentId);
  assert.equal(rotated.version, 1);
  assert.equal(rotated.state.derivationVersion, 2);
  const expectedV2 = await deriveOpKeySeedV2(master, { agentId, version: 1 });
  const legacyV1 = await deriveOpKeySeed(master, { agentId, version: 1 });
  assert.deepEqual(rotated.opKeySeed, expectedV2);
  assert.notDeepEqual(rotated.opKeySeed, legacyV1);

  // Explicit v1 opt-in keeps legacy bytes.
  const legacyRegistry = new OpKeyVersionRegistry({ derivationVersion: 1 });
  const legacyRotated = await legacyRegistry.rotate(master, agentId);
  assert.deepEqual(legacyRotated.opKeySeed, legacyV1);
  assert.equal(legacyRotated.state.derivationVersion, 1);

  // Persisted derivationVersion cannot be silently changed across restarts.
  const data = new Map();
  const store = {
    read: (key) => (data.has(key) ? JSON.parse(JSON.stringify(data.get(key))) : null),
    write: (key, value) => { data.set(key, JSON.parse(JSON.stringify(value))); }
  };
  const v2StoreRegistry = new OpKeyVersionRegistry({ store });
  await v2StoreRegistry.rotate(master, agentId);
  const incompatible = new OpKeyVersionRegistry({ store, derivationVersion: 1 });
  await assert.rejects(() => incompatible.rotate(master, agentId), /derivationVersion mismatch/i);

  assert.throws(() => new OpKeyVersionRegistry({ derivationVersion: 3 }), /derivationVersion must be 1 or 2/);
});

test('assessPasswordStrength flags weak passwords and scores strong ones (A3)', () => {
  const missing = assessPasswordStrength('');
  assert.equal(missing.score, 0);
  assert.equal(missing.label, 'weak');
  assert.ok(missing.issues.length > 0);

  const weak = assessPasswordStrength('password');
  assert.ok(weak.score <= 1);
  assert.ok(weak.issues.some((x) => /common/i.test(x)));
  assert.ok(weak.issues.some((x) => /12 characters/i.test(x)));

  const good = assessPasswordStrength('Tr0ub4dor&3-xyz');
  assert.ok(good.score >= 3);
  assert.ok(['good', 'strong'].includes(good.label));
  assert.equal(good.issues.length, 0);

  const strong = assessPasswordStrength('Correct-Horse9-Battery-Staple!');
  assert.equal(strong.score, 4);
  assert.equal(strong.label, 'strong');
});

test('isKeyExpired and MonotonicClock resist clock rollback (B3)', () => {
  // Missing/invalid expiry fails closed.
  assert.equal(isKeyExpired(undefined), true);
  assert.equal(isKeyExpired(NaN), true);
  assert.equal(isKeyExpired(2000, { now: 1000 }), false);
  assert.equal(isKeyExpired(900, { now: 1000 }), true);
  // Rollback below lastSeenAt cannot revive an expired key.
  assert.equal(isKeyExpired(900, { now: 100, lastSeenAt: 1000 }), true);
  assert.equal(isKeyExpired(5000, { now: 100, lastSeenAt: 1000 }), false);

  const data = new Map();
  const store = {
    read: (key) => (data.has(key) ? data.get(key) : null),
    write: (key, value) => { data.set(key, value); }
  };
  let wall = 10_000;
  const clock = new MonotonicClock({ store, nowFn: () => wall });
  assert.equal(clock.now(), 10_000);
  assert.equal(clock.lastSeen, 10_000);
  assert.equal(data.get(MONOTONIC_CLOCK_STORE_KEY), 10_000);

  // Wall clock rolls back: effective time stays monotonic.
  wall = 1_000;
  assert.equal(clock.now(), 10_000);
  assert.equal(clock.isExpired(9_000), true);
  assert.equal(clock.isExpired(11_000), false);

  // Persisted watermark survives restart.
  const restarted = new MonotonicClock({ store, nowFn: () => 500 });
  assert.equal(restarted.now(), 10_000);
  assert.equal(restarted.isExpired(9_500), true);

  // Invalid wall-clock value / store / nowFn fail closed.
  assert.throws(() => new MonotonicClock({ nowFn: () => NaN }).now(), /invalid timestamp/i);
  assert.throws(() => new MonotonicClock({ store: {} }), /store must implement/);
  assert.throws(() => new MonotonicClock({ nowFn: 123 }), /nowFn must be a function/);
});

test('takeoverWallet with registry revokes the previous op-key version', async () => {
  const master = generateMasterKey();
  const agentId = 'agent-takeover';
  const registry = new OpKeyVersionRegistry();
  const first = await registry.rotate(master, agentId);
  assert.equal(first.version, 1);

  const { config, opKeySeed, version, revokedVersion } = await takeoverWallet(
    master,
    agentId,
    first.version,
    { registry }
  );
  assert.equal(config.type, SPEND_MODES.REQUIRE_APPROVAL);
  assert.equal(version, 2);
  assert.equal(revokedVersion, 1);
  assert.equal(opKeySeed.length, 32);
  assert.equal(registry.isVersionActive(agentId, 1), false);
  assert.equal(registry.isVersionActive(agentId, 2), true);
  assert.throws(() => registry.assertVersionActive(agentId, 1), /revoked or not active/i);

  await assert.rejects(
    () => takeoverWallet(master, agentId, 2, { registry: {} }),
    /must implement rotate/
  );
});