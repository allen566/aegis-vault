/**
 * aegis-vault —Three-tier key derivation & key models
 *
 * Key hierarchy:
 *   Level 0: Master Key (human-held, cold storage, never online)
 *   Level 1: Operation Key (agent-held, derived via HKDF, rotatable/revocable)
 *   Level 2: Custody Token (short-lived 24h authorization, bound to pubkey)
 *
 * Key models:
 *   hybrid          —human master key + agent operation key (recommended)
 *   self-sovereign  —agent fully self-manages (agent is its own "owner")
 *   server-managed  —server hosts keys (legacy, marked insecure)
 *
 * Extracted from NexusGenesis src/wallet/keyDerivation.js.
 */
import crypto from 'node:crypto';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { generateKeyPair } from './pqc.js';

const NETWORK_SALT = 'nexus-genesis-mainnet-beta';
const MASTER_KEY_LENGTH = 32;
const OP_KEY_SEED_LENGTH = 32;
const HKDF_HASH = 'sha256';
const MAX_AGENT_ID_LENGTH = 128;
// PHASE2 B1: '/' is the HKDF info segment delimiter; backslash and control
// chars are rejected as well so an agentId can never forge/misalign segments.
const UNSAFE_AGENT_ID_RE = /[\/\\\u0000-\u001f\u007f]/;

/**
 * Validate an agentId used in HKDF info strings / registry keys.
 * @param {string} agentId
 * @returns {string}
 */
export function validateAgentId(agentId) {
  if (!agentId || typeof agentId !== 'string' || agentId.trim() === '') {
    throw new TypeError('agentId is required for key derivation');
  }
  if (agentId.length > MAX_AGENT_ID_LENGTH) {
    throw new TypeError(`Invalid agentId: exceeds ${MAX_AGENT_ID_LENGTH} characters`);
  }
  if (UNSAFE_AGENT_ID_RE.test(agentId)) {
    throw new TypeError('Invalid agentId: must not contain "/", "\\" or control characters');
  }
  if (agentId !== agentId.trim()) {
    throw new TypeError('Invalid agentId: must not have leading or trailing whitespace');
  }
  return agentId;
}

/**
 * Derivation version marker.
 *
 * v1 (legacy): flat HKDF info strings ('agent-op-key/<agentId>/v<n>'); the PQC
 *   root key is used directly as the HKDF input for every purpose. Kept
 *   byte-for-byte compatible — all existing addresses and op keys MUST keep
 *   resolving identically (NETWORK_SALT is immutable for this reason).
 *
 * v2 (current): explicit two-level domain separation. The root key is first
 *   bound to a PURPOSE domain (op-key / chain-key / snapshot …) and only then
 *   to the per-purpose parameters. Every level of the hierarchy lives in its
 *   own HKDF info segment, so a seed derived for one purpose can never be
 *   replayed as another purpose's input even if the underlying info strings
 *   of two purposes were to collide in the future (PHASE2 audit: root→sub
 *   domain separation).
 */
export const DERIVATION_VERSION = 2;

/** Purpose domains for v2 derivation. Each yields an independent key subtree. */
export const DERIVATION_DOMAINS = {
  OP_KEY: 'op-key',
  CHAIN_KEY: 'chain-key',
  SNAPSHOT: 'snapshot-signing'
};

/**
 * v2 domain-separated seed derivation (two-level HKDF-SHA256).
 *
 * Level 1 binds the root key to the purpose domain; level 2 binds the domain
 * seed to the concrete parameters (chain / agentId / version). NETWORK_SALT is
 * used at both levels and stays immutable: v2 changes the INFO hierarchy only,
 * never the salt, so legacy v1 material remains derivable forever.
 *
 * @param {Buffer} rootKey 32-byte root (master or PQC-derived root secret)
 * @param {object} options
 * @param {string} options.domain one of DERIVATION_DOMAINS (or explicit string)
 * @param {string} [options.chain] chain id for chain-key domain ('eth'|'sol'|…)
 * @param {string} [options.agentId] agent id (required for op-key domain)
 * @param {number} [options.version=1] rotation version
 * @param {number} [options.length=32] output length in bytes
 * @returns {Promise<Buffer>} derived seed
 */
export async function deriveDomainSeed(rootKey, options) {
  const { domain, chain, agentId, version = 1, length = OP_KEY_SEED_LENGTH } = options || {};
  if (!domain || typeof domain !== 'string') {
    throw new Error('domain is required for v2 derivation');
  }
  if (!isValidMasterKey(rootKey)) throw new Error('Invalid root key: must be 32 bytes');
  if (agentId !== undefined && agentId !== null) {
    validateAgentId(agentId);
  }
  if (domain === DERIVATION_DOMAINS.OP_KEY && (agentId === undefined || agentId === null)) {
    throw new Error('agentId is required for op-key domain derivation');
  }

  const level1 = await hkdf(rootKey, NETWORK_SALT, `aegis/v2/${domain}`);
  const segments = [`aegis/v2/${domain}`];
  if (chain) segments.push(chain);
  if (agentId) segments.push(agentId);
  segments.push(`v${version}`);
  return hkdf(Buffer.from(level1), NETWORK_SALT, segments.join('/'));
}

function hkdf(ikm, salt, info, length = OP_KEY_SEED_LENGTH) {
  return new Promise((resolve, reject) => {
    crypto.hkdf(HKDF_HASH, ikm, Buffer.from(salt, 'utf8'), Buffer.from(info, 'utf8'), length, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(Buffer.from(derivedKey));
    });
  });
}

/**
 * v2 operation-key seed: domain-separated from every other key subtree.
 * Legacy v1 keys keep deriving via deriveOpKeySeed(); new deployments and
 * rotations should prefer this path.
 * @param {Buffer} masterKey
 * @param {object} options { agentId, version=1 }
 * @returns {Promise<Buffer>} 32-byte seed
 */
export async function deriveOpKeySeedV2(masterKey, options) {
  const { agentId, version = 1 } = options || {};
  return deriveDomainSeed(masterKey, { domain: DERIVATION_DOMAINS.OP_KEY, agentId, version });
}

export const KEY_MODELS = {
  HYBRID: 'hybrid',
  SELF_SOVEREIGN: 'self-sovereign',
  SERVER_MANAGED: 'server-managed'
};

/**
 * Validate a 32-byte master key.
 * @param {Buffer|string} key
 * @returns {boolean}
 */
export function isValidMasterKey(key) {
  try {
    const buffer = typeof key === 'string' ? Buffer.from(key, 'hex') : key;
    return buffer instanceof Buffer && buffer.length === MASTER_KEY_LENGTH;
  } catch {
    return false;
  }
}

/**
 * Derive an agent operation-key seed from the master key via HKDF-SHA256.
 * @param {Buffer} masterKey
 * @param {object} options { agentId, version=1, salt }
 * @returns {Promise<Buffer>} 32-byte seed
 */
export async function deriveOpKeySeed(masterKey, options) {
  const { agentId, version = 1, salt = NETWORK_SALT } = options;
  validateAgentId(agentId);
  if (!isValidMasterKey(masterKey)) throw new Error('Invalid master key: must be 32 bytes');

  const info = `agent-op-key/${agentId}/v${version}`;
  return new Promise((resolve, reject) => {
    crypto.hkdf(
      HKDF_HASH,
      masterKey,
      Buffer.from(salt, 'utf8'),
      Buffer.from(info, 'utf8'),
      OP_KEY_SEED_LENGTH,
      (err, derivedKey) => {
        if (err) reject(err);
        else resolve(Buffer.from(derivedKey));
      }
    );
  });
}

/**
 * Generate a Dilithium2 key pair from an operation-key seed.
 * NOTE: @noble/post-quantum keygen consumes system entropy; the seed is used
 * to derive into a deterministic DRBG for reproducibility.
 * @param {Buffer} seed 32-byte seed
 * @returns {Promise<{ publicKey: Buffer, privateKey: Buffer }>}
 */
export async function generateKeyPairFromSeed(seed) {
  if (!seed || seed.length !== OP_KEY_SEED_LENGTH) {
    throw new Error(`Invalid seed length: expected ${OP_KEY_SEED_LENGTH}, got ${seed?.length}`);
  }
  // Deterministic keygen: ml_dsa44.keygen(seed) expands the 32-byte seed via
  // SHAKE256 (FIPS 204). The same seed ALWAYS yields the same key pair, which
  // is what makes the three-tier hierarchy recoverable from a master key.
  // SECURITY FIX: previously the seed was ignored and system entropy used,
  // which broke deterministic recovery of operation keys.
  const keyPair = ml_dsa44.keygen(new Uint8Array(seed));
  return {
    publicKey: Buffer.from(keyPair.publicKey),
    privateKey: Buffer.from(keyPair.secretKey)
  };
}

/**
 * SHA256 fingerprint of a key (for rotation verification).
 * @param {Buffer} key
 * @returns {string} hex
 */
export function calculateKeyFingerprint(key) {
  return crypto.createHash('sha256').update(key).digest('hex');
}

/** Generate a random 32-byte master key. @returns {Buffer} */
export function generateMasterKey() {
  return crypto.randomBytes(MASTER_KEY_LENGTH);
}

/**
 * Verify an operation key fingerprint matches the recorded one.
 * @param {Buffer} privateKey
 * @param {string} expectedFingerprint
 * @returns {boolean}
 */
export function verifyOpKeyFingerprint(privateKey, expectedFingerprint) {
  return calculateKeyFingerprint(privateKey) === expectedFingerprint;
}

/**
 * Check whether a key/authorization has expired.
 *
 * PHASE2 B3: callers may supply a `lastSeenAt` watermark so a wall-clock
 * rollback cannot resurrect an already-expired key: expiry is evaluated at
 * max(now, lastSeenAt). Missing/invalid expiresAt fails closed (expired).
 * @param {number} expiresAt ms timestamp
 * @param {{ now?: number, lastSeenAt?: number }} [options]
 * @returns {boolean}
 */
export function isKeyExpired(expiresAt, options = {}) {
  if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) return true;
  const now = typeof options.now === 'number' && Number.isFinite(options.now) ? options.now : Date.now();
  const lastSeenAt = typeof options.lastSeenAt === 'number' && Number.isFinite(options.lastSeenAt)
    ? options.lastSeenAt
    : now;
  return Math.max(now, lastSeenAt) > expiresAt;
}

export const MONOTONIC_CLOCK_STORE_KEY = 'clock:monotonic:last_seen';

/**
 * Monotonic clock with optional persistence (PHASE2 B3).
 *
 * Wraps a wall clock (`nowFn`, default Date.now) and never returns less than
 * the highest timestamp previously observed/persisted. Use `isExpired()` or
 * pass `lastSeenAt` into isKeyExpired() so clock rollback cannot revive
 * expired keys.
 */
export class MonotonicClock {
  constructor({ store = null, nowFn = () => Date.now() } = {}) {
    if (store !== null && (typeof store !== 'object' || typeof store.read !== 'function' || typeof store.write !== 'function')) {
      throw new TypeError('store must implement read(key) and write(key, value)');
    }
    if (typeof nowFn !== 'function') {
      throw new TypeError('nowFn must be a function');
    }
    this._store = store;
    this._nowFn = nowFn;
    const persisted = store ? store.read(MONOTONIC_CLOCK_STORE_KEY) : null;
    this._lastSeen = typeof persisted === 'number' && Number.isFinite(persisted) ? persisted : 0;
  }

  /** @returns {number} effective monotonic timestamp in ms */
  now() {
    const raw = this._nowFn();
    if (typeof raw !== 'number' || !Number.isFinite(raw)) {
      throw new Error('clock source returned an invalid timestamp');
    }
    const effective = Math.max(raw, this._lastSeen);
    if (effective > this._lastSeen) {
      this._lastSeen = effective;
      if (this._store) this._store.write(MONOTONIC_CLOCK_STORE_KEY, effective);
    }
    return effective;
  }

  get lastSeen() {
    return this._lastSeen;
  }

  /** @param {number} expiresAt ms timestamp */
  isExpired(expiresAt) {
    const now = this.now();
    return isKeyExpired(expiresAt, { now, lastSeenAt: this._lastSeen });
  }
}

/**
 * Derive the next operation key version (key rotation).
 * @param {Buffer} masterKey
 * @param {string} agentId
 * @param {number} currentVersion
 * @returns {Promise<{ opKeySeed: Buffer, version: number }>}
 */
export async function rotateOpKey(masterKey, agentId, currentVersion) {
  const version = currentVersion + 1;
  const opKeySeed = await deriveOpKeySeed(masterKey, { agentId, version });
  return { opKeySeed, version };
}

/**
 * v2 rotation: next operation-key seed via purpose-domain-separated derivation
 * (root key → 'op-key' purpose domain → agentId/version). Preferred for all
 * new rotations; rotateOpKey() remains the byte-compatible legacy path.
 * @param {Buffer} masterKey
 * @param {string} agentId
 * @param {number} currentVersion
 * @returns {Promise<{ opKeySeed: Buffer, version: number, derivationVersion: number }>}
 */
export async function rotateOpKeyV2(masterKey, agentId, currentVersion) {
  const version = currentVersion + 1;
  const opKeySeed = await deriveOpKeySeedV2(masterKey, { agentId, version });
  return { opKeySeed, version, derivationVersion: DERIVATION_VERSION };
}

export const OP_KEY_REGISTRY_KEY_PREFIX = 'opkey:registry:';

/**
 * Persistent op-key version registry (PHASE2 audit fix: rotateOpKey alone
 * only derives a new version — old versions stayed usable forever).
 *
 * Tracks per-agent { activeVersion, revokedVersions } and provides:
 *   - rotate(masterKey, agentId, currentVersion?) → derives next version,
 *     marks previous/current version revoked, persists before returning
 *   - isVersionActive / assertVersionActive → fail-closed version checks for
 *     application/signing layers before using an op-key seed
 *   - revokeVersion(agentId, version) → explicit revocation (e.g. compromise)
 *
 * Persistence uses the same store interface as PolicyTimelock:
 *   { read(key) → value|null, write(key, value) → void }
 * Store failures propagate (fail-closed). Without a store the registry is
 * process-local (restart loses revocation state).
 */
export class OpKeyVersionRegistry {
  /**
   * @param {object} [options]
   * @param {{read:Function, write:Function}|null} [options.store]
   * @param {1|2} [options.derivationVersion=2] 2 = v2 purpose-domain-separated
   *   derivation (default). 1 is legacy byte-compatible opt-in.
   */
  constructor({ store = null, derivationVersion = DERIVATION_VERSION } = {}) {
    if (store !== null && (typeof store !== 'object' || typeof store.read !== 'function' || typeof store.write !== 'function')) {
      throw new TypeError('store must implement read(key) and write(key, value)');
    }
    if (derivationVersion !== 1 && derivationVersion !== 2) {
      throw new TypeError('derivationVersion must be 1 or 2');
    }
    this._store = store;
    this._memory = new Map();
    this._derivationVersion = derivationVersion;
  }

  _key(agentId) {
    validateAgentId(agentId);
    return `${OP_KEY_REGISTRY_KEY_PREFIX}${agentId}`;
  }

  _normalize(state) {
    if (!state || typeof state !== 'object') {
      throw new Error('Invalid op-key registry state');
    }
    const activeVersion = Number.isInteger(state.activeVersion) && state.activeVersion >= 0
      ? state.activeVersion
      : 0;
    const revokedVersions = Array.isArray(state.revokedVersions)
      ? [...new Set(state.revokedVersions.filter(v => Number.isInteger(v) && v > 0))].sort((a, b) => a - b)
      : [];
    const derivationVersion = state.derivationVersion === 1 ? 1 : 2;
    return {
      activeVersion,
      revokedVersions,
      derivationVersion,
      updatedAt: typeof state.updatedAt === 'number' ? state.updatedAt : 0
    };
  }

  _load(agentId) {
    const key = this._key(agentId);
    let raw;
    if (this._store) {
      raw = this._store.read(key);
    } else {
      raw = this._memory.get(key) ?? null;
    }
    return raw
      ? this._normalize(raw)
      : { activeVersion: 0, revokedVersions: [], derivationVersion: this._derivationVersion, updatedAt: 0 };
  }

  _save(agentId, state) {
    const key = this._key(agentId);
    const normalized = this._normalize({
      ...state,
      derivationVersion: this._derivationVersion
    });
    if (this._store) this._store.write(key, normalized);
    else this._memory.set(key, normalized);
    return { ...normalized, revokedVersions: [...normalized.revokedVersions] };
  }

  getState(agentId) {
    const state = this._load(agentId);
    return { ...state, revokedVersions: [...state.revokedVersions] };
  }

  getActiveVersion(agentId) {
    const state = this._load(agentId);
    if (state.activeVersion > 0 && !state.revokedVersions.includes(state.activeVersion)) {
      return state.activeVersion;
    }
    return null;
  }

  isVersionActive(agentId, version) {
    if (!Number.isInteger(version) || version <= 0) return false;
    return this.getActiveVersion(agentId) === version;
  }

  assertVersionActive(agentId, version) {
    if (!this.isVersionActive(agentId, version)) {
      const active = this.getActiveVersion(agentId);
      throw new Error(
        `Operation key version ${version} for agent ${agentId} is revoked or not active (activeVersion=${active ?? 'none'})`
      );
    }
    return true;
  }

  revokeVersion(agentId, version) {
    if (!Number.isInteger(version) || version <= 0) {
      throw new TypeError('version must be a positive integer');
    }
    const state = this._load(agentId);
    const revoked = new Set(state.revokedVersions);
    revoked.add(version);
    return this._save(agentId, {
      activeVersion: state.activeVersion,
      revokedVersions: [...revoked].sort((a, b) => a - b),
      updatedAt: Date.now()
    });
  }

  /**
   * Rotate to the next op-key version and revoke the previous active/current
   * version. Uses the same derivation path as rotateOpKey() for compatibility.
   * @returns {Promise<{ opKeySeed: Buffer, version: number, revokedVersion: number|null, state: object }>}
   */
  async rotate(masterKey, agentId, currentVersion = null) {
    if (currentVersion !== null && currentVersion !== undefined) {
      if (!Number.isInteger(currentVersion) || currentVersion < 0) {
        throw new TypeError('currentVersion must be a non-negative integer');
      }
    }
    const state = this._load(agentId);
    if (state.activeVersion > 0 && state.derivationVersion !== this._derivationVersion) {
      throw new Error(
        `op-key registry derivationVersion mismatch for agent ${agentId}: ` +
        `stored=${state.derivationVersion}, requested=${this._derivationVersion}`
      );
    }
    const maxRevoked = state.revokedVersions.length ? Math.max(...state.revokedVersions) : 0;
    const base = Math.max(
      state.activeVersion,
      maxRevoked,
      Number.isInteger(currentVersion) ? currentVersion : 0
    );
    const rotated = this._derivationVersion === 2
      ? await rotateOpKeyV2(masterKey, agentId, base)
      : await rotateOpKey(masterKey, agentId, base);
    const { opKeySeed, version } = rotated;

    const revoked = new Set(state.revokedVersions);
    if (state.activeVersion > 0) revoked.add(state.activeVersion);
    if (base > 0) revoked.add(base);

    const saved = this._save(agentId, {
      activeVersion: version,
      revokedVersions: [...revoked].sort((a, b) => a - b),
      updatedAt: Date.now()
    });
    return {
      opKeySeed,
      version,
      revokedVersion: base > 0 ? base : null,
      state: saved
    };
  }
}

export default {
  KEY_MODELS,
  DERIVATION_VERSION,
  DERIVATION_DOMAINS,
  OP_KEY_REGISTRY_KEY_PREFIX,
  OpKeyVersionRegistry,
  validateAgentId,
  isValidMasterKey,
  deriveOpKeySeed,
  deriveOpKeySeedV2,
  deriveDomainSeed,
  generateKeyPairFromSeed,
  calculateKeyFingerprint,
  generateMasterKey,
  verifyOpKeyFingerprint,
  isKeyExpired,
  MONOTONIC_CLOCK_STORE_KEY,
  MonotonicClock,
  rotateOpKey,
  rotateOpKeyV2
};