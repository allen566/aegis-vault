/**
 * aegis-vault — Session Keys (bounded-risk agent authorization)
 *
 * Session Keys sit between the Operation Key (Level 1, full agent authority)
 * and the Custody Token (Level 2, 24h authentication). A Session Key is a
 * short-lived, constrained authorization that a human grants to an agent for
 * a specific scope — e.g., "swap on Uniswap, max 100 USDC per tx, max 500
 * USDC per day, valid for 7 days".
 *
 * KEY HIERARCHY (extended from takeover.js)
 * ------------------------------------------
 *   Level 0: Master Key (cold, human-held, never online)
 *   Level 1: Operation Key (agent-held, full spend authority)
 *   Level 1.5: Session Key (derived, limited scope, short-lived) <- NEW
 *   Level 2: Custody Token (24h auth, bound to pubkey fingerprint)
 *
 * DESIGN
 * ------
 * A Session Key is issued by a human (via the master key or an existing op
 * key) and encodes a 5-dimension permission scope plus a TTL. The session
 * key itself is a signed JWT-like token that the agent presents alongside
 * each transaction. The signer process (or any verifier) checks:
 *   1. Is the session key still valid (not expired)?
 *   2. Is the requested operation within the session's scope?
 *   3. Is the cumulative spend within the session's daily limit?
 *
 * USAGE
 * -----
 *   import { createSessionKey, checkSessionAccess } from 'aegis-vault';
 *
 *   // Human issues a session key to an agent
 *   const session = createSessionKey(masterKey, {
 *     agentId: 'my-agent-01',
 *     allowedContracts: ['0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984'],
 *     allowedMethods: ['swap'],
 *     allowedChains: ['ethereum'],
 *     maxPerTx: '100',
 *     maxDaily: '500',
 *     ttl: 7 * 24 * 60 * 60 * 1000  // 7 days
 *   });
 *
 *   // Verifier checks before each operation
 *   const result = checkSessionAccess(session, {
 *     contract: '0x1f9840...',
 *     method: 'swap',
 *     chain: 'ethereum',
 *     amount: '50'
 *   });
 *   // ^^ if (result.allowed) { then proceed }
 *   // NOTE: checkSessionAccess does NOT verify the session's signature.
 *   // Always run verifySessionSignature(session, issuerPublicKey) first —
 *   // an unsigned/forged session object would otherwise pass the scope
 *   // checks below.
 *
 * SECURITY NOTES
 * --------------
 *   - The session key token is signed with the issuer's master key, so it
 *     cannot be forged without the master key.
 *   - The session key does NOT contain the issuer's private key -- it only
 *     contains the scope + TTL + signature.
 *   - The agent presents the session key alongside each signed transaction.
 *   - The verifier (signer process or smart contract) checks the signature
 *     and scope before accepting the transaction.
 *   - Cumulative daily spend tracking is the verifier's responsibility
 *     (not implemented in this module; the signer process tracks it).
 */

import { signSync, verify } from './pqc.js';

// --- Constants ---------------------------------------------------------------
// v2: canonical JSON (sorted keys) signature preimage.
// v1: legacy JSON.stringify insertion-order preimage — still verifiable, never issued.
const SESSION_KEY_VERSION = 2;
const LEGACY_SESSION_KEY_VERSION = 1;
const MIN_TTL_MS = 60 * 1000;          // 1 minute
const MAX_TTL_MS = 365 * 24 * 60 * 60 * 1000; // 365 days

/**
 * Deterministic JSON serialization with recursively sorted object keys.
 * PHASE2 audit fix: v2 session signatures must not depend on JS object key
 * insertion order.
 */
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value)
    .filter((key) => value[key] !== undefined)
    .sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
}

/** Reconstruct the signed scope fields in one fixed order for both versions. */
function sessionScopePayload(session) {
  return {
    version: session.version,
    agentId: session.agentId,
    issuedAt: session.issuedAt,
    expiresAt: session.expiresAt,
    allowedContracts: session.allowedContracts,
    allowedMethods: session.allowedMethods,
    allowedChains: session.allowedChains,
    maxPerTx: session.maxPerTx,
    maxDaily: session.maxDaily
  };
}

// --- Session Key Creation ----------------------------------------------------

/**
 * Create a session key.
 *
 * A session key is a signed authorization token that grants a limited-scope,
 * time-bound signing authority to an agent. The issuer signs the scope with
 * their master key or operation key.
 *
 * @param {Buffer} issuerKey - The issuer's private key (master key or op key)
 * @param {object} params
 * @param {string} params.agentId - The agent that will use this session key
 * @param {string[]} [params.allowedContracts] - Contract address whitelist
 * @param {string[]} [params.allowedMethods] - Method whitelist (e.g., ['swap', 'transfer'])
 * @param {string[]} [params.allowedChains] - Chain whitelist (e.g., ['ethereum', 'polygon'])
 * @param {string} [params.maxPerTx] - Maximum per transaction (string, for BigInt precision)
 * @param {string} [params.maxDaily] - Maximum daily total (string, for BigInt precision)
 * @param {number} params.ttl - Time-to-live in milliseconds (from issuance)
 * @returns {object} session key token
 */
export function createSessionKey(issuerKey, {
  agentId,
  allowedContracts,
  allowedMethods,
  allowedChains,
  maxPerTx,
  maxDaily,
  ttl,
  issuedAt,
  expiresAt,
} = {}) {
  // -- Validation -----------------------------------------------------------
  if (!issuerKey || !Buffer.isBuffer(issuerKey) && typeof issuerKey !== 'string') {
    throw new TypeError('issuerKey must be a Buffer or hex string');
  }
  if (!agentId || typeof agentId !== 'string') {
    throw new TypeError('agentId is required');
  }
  if (!ttl || typeof ttl !== 'number' || ttl < MIN_TTL_MS || ttl > MAX_TTL_MS) {
    throw new RangeError(`ttl must be between ${MIN_TTL_MS}ms and ${MAX_TTL_MS}ms`);
  }

  const issuerKeyBuf = Buffer.isBuffer(issuerKey) ? issuerKey : Buffer.from(issuerKey, 'hex');

  // -- Build scope payload --------------------------------------------------
  const issuedAtMs = issuedAt === undefined ? Date.now() : Number(issuedAt);
  const expiresAtMs = expiresAt === undefined ? (issuedAtMs + ttl) : Number(expiresAt);
  if (!Number.isFinite(issuedAtMs) || issuedAtMs <= 0) {
    throw new RangeError('issuedAt must be a positive timestamp');
  }
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
    throw new RangeError('expiresAt must be greater than issuedAt');
  }
  if (expiresAtMs - issuedAtMs !== ttl) {
    throw new RangeError('expiresAt must equal issuedAt + ttl');
  }

  const scope = {
    version: SESSION_KEY_VERSION,
    agentId,
    issuedAt: issuedAtMs,
    expiresAt: expiresAtMs,
    allowedContracts: allowedContracts || [],
    allowedMethods: allowedMethods || [],
    allowedChains: allowedChains || [],
    maxPerTx: maxPerTx || '0',
    maxDaily: maxDaily || '0'
  };

  // -- Sign the scope (v2 canonical JSON) ----------------------------------
  const payload = canonicalJson(scope);
  const signature = signSync(payload, issuerKeyBuf);

  return {
    type: 'session_key',
    ...scope,
    signature: signature.toString('hex')
  };
}

// --- Monotonic Narrowing (权限只降不升) --------------------------------------
//
// Rigid rule: once a session key is issued, any session derived from it may
// only NARROW privileges — never widen them. A derived session that asks for
// a contract/method/chain outside the parent scope, a higher maxPerTx /
// maxDaily, or a later expiry is rejected outright. This prevents a
// compromised agent from "re-issuing itself" broader permissions.

/**
 * Check whether `child` array is a subset of `parent` array.
 * Empty parent array means "unrestricted" (everything allowed).
 */
function isSubsetOrUnrestricted(child, parent) {
  if (!parent || parent.length === 0) return true;   // parent unrestricted
  if (!child || child.length === 0) return false;    // child unrestricted = widening
  const parentSet = new Set(parent);
  return child.every(item => parentSet.has(item));
}

/**
 * Check whether a child numeric limit narrows (or equals) the parent's.
 * '0' means "no limit" — a child limit of '0' under a limited parent is
 * an escalation and must be rejected.
 */
function isNarrowerOrEqual(childVal, parentVal) {
  let c, p;
  try {
    c = BigInt(childVal ?? '0');
    p = BigInt(parentVal ?? '0');
  } catch {
    return false;
  }
  if (p === 0n) return true;      // parent unlimited → any child limit ok
  if (c === 0n) return false;     // child unlimited under limited parent = widening
  return c <= p;
}

/**
 * Derive a NARROWED session key from an existing one.
 *
 * Enforces monotonic privilege reduction:
 *   - agentId must match the parent
 *   - parent must not be expired
 *   - contract/method/chain whitelists must be subsets of the parent's
 *   - maxPerTx / maxDaily must be ≤ the parent's (never '0' under a limit)
 *   - expiry clamped to the parent's expiry (never later)
 *
 * @param {object} parentSession - The parent session key token
 * @param {object} narrower - Requested scope (same shape as createSessionKey)
 * @param {Buffer|string} issuerKey - Master key that re-signs the narrowed session
 * @returns {object} new (narrower) session key token
 * @throws {Error} if the requested scope widens any dimension
 */
export function narrowSession(parentSession, narrower, issuerKey) {
  if (!parentSession || parentSession.type !== 'session_key') {
    throw new TypeError('parentSession must be a session key token');
  }
  if (Date.now() >= parentSession.expiresAt) {
    throw new Error('parent session is expired — cannot derive');
  }
  if (narrower.agentId !== parentSession.agentId) {
    throw new Error('agentId mismatch — derived session must keep the parent agentId');
  }

  // Dimension resolution: an OMITTED dimension inherits the parent's value
  // (equal scope — not a widening). An EXPLICIT empty array / '0' means
  // "unrestricted", which under a limited parent IS a widening and throws.
  const resolve = (key) =>
    Object.prototype.hasOwnProperty.call(narrower, key) ? narrower[key] : parentSession[key];

  // Whitelist subsets
  for (const dim of ['allowedContracts', 'allowedMethods', 'allowedChains']) {
    const child = resolve(dim) || [];
    const parent = parentSession[dim] || [];
    if (!isSubsetOrUnrestricted(child, parent)) {
      throw new Error(`${dim} widening rejected: session keys may only narrow privileges`);
    }
  }

  // Numeric ceilings
  for (const field of ['maxPerTx', 'maxDaily']) {
    if (!isNarrowerOrEqual(resolve(field) ?? '0', parentSession[field] || '0')) {
      throw new Error(`${field} widening rejected: session keys may only narrow privileges`);
    }
  }

  // Expiry: clamp to parent expiry — never later
  const now = Date.now();
  const parentRemainingMs = parentSession.expiresAt - now;
  const requestedTtl = typeof narrower.ttl === 'number' ? narrower.ttl : parentRemainingMs;
  const ttl = Math.min(requestedTtl, parentRemainingMs);
  const expiresAt = Math.min(parentSession.expiresAt, now + ttl);

  return createSessionKey(issuerKey, {
    agentId: parentSession.agentId,
    allowedContracts: resolve('allowedContracts'),
    allowedMethods: resolve('allowedMethods'),
    allowedChains: resolve('allowedChains'),
    maxPerTx: resolve('maxPerTx'),
    maxDaily: resolve('maxDaily'),
    ttl,
    issuedAt: now,
    expiresAt,
  });
}

// --- Access Control ----------------------------------------------------------

/**
 * Check whether a proposed operation is allowed under a session key.
 *
 * @param {object} session - The session key token (from createSessionKey)
 * @param {object} context
 * @param {string} [context.contract] - Target contract; required when session.allowedContracts is non-empty
 * @param {string} [context.method] - Method; required when session.allowedMethods is non-empty
 * @param {string} [context.chain] - Chain; required when session.allowedChains is non-empty
 * @param {string} [context.amount] - Transaction amount (string, for BigInt)
 * @param {string} [context.spentToday] - Amount already spent today (string)
 * @returns {{ allowed: boolean, reason?: string }}
 */
export function checkSessionAccess(session, context = {}) {
  // -- Structural validation -------------------------------------------------
  if (!session || session.type !== 'session_key') {
    return { allowed: false, reason: 'Not a session key' };
  }

  // -- Expiry check (fail-closed: a missing/invalid expiry is not perpetual) --
  if (typeof session.expiresAt !== 'number' || !Number.isFinite(session.expiresAt)) {
    return { allowed: false, reason: 'Session key has no valid expiry' };
  }
  if (Date.now() > session.expiresAt) {
    return { allowed: false, reason: 'Session key expired' };
  }

  // -- Agent binding (checked whenever the caller supplies context.agentId) --
  if (
    context.agentId !== undefined &&
    context.agentId !== null &&
    context.agentId !== '' &&
    session.agentId !== context.agentId
  ) {
    return { allowed: false, reason: `Agent ID ${context.agentId} does not match session agentId` };
  }

  // -- Whitelists (fail-closed) ---------------------------------------------
  // PHASE2 audit fix: previously a missing/empty context field silently skipped
  // a non-empty whitelist dimension (e.g. omitting `contract` bypassed
  // allowedContracts). Each configured whitelist now requires the matching
  // context field; missing context or malformed whitelist is denied.
  const whitelistChecks = [
    ['allowedContracts', 'contract', 'Contract'],
    ['allowedMethods', 'method', 'Method'],
    ['allowedChains', 'chain', 'Chain'],
  ];
  for (const [sessionKey, contextKey, label] of whitelistChecks) {
    const whitelist = session[sessionKey];
    if (whitelist === undefined || whitelist === null) continue;
    if (!Array.isArray(whitelist)) {
      return { allowed: false, reason: `Malformed session whitelist ${sessionKey}` };
    }
    if (whitelist.length === 0) continue;
    const value = context[contextKey];
    if (typeof value !== 'string' || value.trim() === '') {
      return {
        allowed: false,
        reason: `${label} is required by session key whitelist (fail-closed)`
      };
    }
    const match = whitelist.some(
      allowed => String(allowed).toLowerCase() === value.toLowerCase()
    );
    if (!match) {
      return { allowed: false, reason: `${label} ${value} not in session key whitelist` };
    }
  }

  // -- Amount limits --------------------------------------------------------
  if (context.amount !== undefined && context.amount !== null) {
    // SECURITY FIX: malformed amounts ('abc', '1.5', NaN, objects) previously
    // threw an uncaught SyntaxError out of this function, crashing callers.
    // They are now rejected as a normal denial. Empty/whitespace strings are
    // also rejected: V8's BigInt('') silently returns 0n, which would let a
    // malformed "0" sneak past limit checks as a legitimate zero-value call.
    const amountRaw = typeof context.amount === 'string' ? context.amount.trim() : context.amount;
    if (amountRaw === '' ) {
      return { allowed: false, reason: 'invalid amount: empty string' };
    }
    const spentRaw = typeof context.spentToday === 'string' ? context.spentToday.trim() : context.spentToday;
    if (spentRaw === '') {
      return { allowed: false, reason: 'invalid spentToday: empty string' };
    }
    let amount, spentToday = 0n;
    try {
      amount = BigInt(amountRaw);
      if (spentRaw !== undefined && spentRaw !== null) {
        spentToday = BigInt(spentRaw);
      }
    } catch {
      return { allowed: false, reason: 'invalid amount or spentToday: not an integer' };
    }
    if (amount < 0n) {
      return { allowed: false, reason: 'Amount must not be negative' };
    }
    if (spentToday < 0n) {
      return { allowed: false, reason: 'spentToday must not be negative' };
    }

    const maxPerTx = BigInt(session.maxPerTx || '0');
    if (maxPerTx > 0n && amount > maxPerTx) {
      return { allowed: false, reason: `Exceeds maxPerTx ${session.maxPerTx}` };
    }

    if (session.maxDaily) {
      const maxDaily = BigInt(session.maxDaily || '0');
      if (maxDaily > 0n && spentToday + amount > maxDaily) {
        return { allowed: false, reason: `Exceeds daily limit ${session.maxDaily}` };
      }
    }
  }

  return { allowed: true };
}

// --- Combined fail-closed authorization helper ------------------------------

/**
 * Authorize session access with signature verification, expiry, agent binding
 * and scope/limit checks in one fail-closed call.
 *
 * PHASE2 audit fix: `checkSessionAccess` alone does not verify the session
 * signature (documented primitive). Callers that chain the primitives manually
 * can forget verification and accept a forged session object. New call sites
 * should prefer this helper.
 *
 * @param {object} session - session key token (v1 or v2)
 * @param {object} context - must include `agentId`; optional whitelist/amount fields
 * @param {{ issuerPublicKey: Buffer }} options - issuer Dilithium2 public key (required)
 * @returns {Promise<{ allowed: boolean, reason?: string }>}
 */
export async function authorizeSessionAccess(session, context = {}, options = {}) {
  const issuerPublicKey = options?.issuerPublicKey;
  if (!issuerPublicKey) {
    return { allowed: false, reason: 'issuerPublicKey is required to authorize session access (fail-closed)' };
  }
  if (!session || session.type !== 'session_key') {
    return { allowed: false, reason: 'Not a session key' };
  }
  if (typeof session.expiresAt !== 'number' || !Number.isFinite(session.expiresAt)) {
    return { allowed: false, reason: 'Session key has no valid expiry' };
  }
  if (typeof context.agentId !== 'string' || context.agentId.trim() === '') {
    return { allowed: false, reason: 'agentId is required to authorize session access (fail-closed)' };
  }
  if (session.agentId !== context.agentId) {
    return { allowed: false, reason: `Agent ID ${context.agentId} does not match session agentId` };
  }
  const signatureValid = await verifySessionSignature(session, issuerPublicKey);
  if (!signatureValid) {
    return { allowed: false, reason: 'Invalid session signature' };
  }
  return checkSessionAccess(session, context);
}

// --- Signature Verification --------------------------------------------------

/**
 * Verify the session key's signature against the issuer's public key.
 * This validates that the session key was genuinely issued by the claimed
 * issuer and has not been tampered with.
 *
 * @param {object} session - The session key token
 * @param {Buffer} issuerPublicKey - The issuer's Dilithium2 public key
 * @returns {Promise<boolean>}
 */
export async function verifySessionSignature(session, issuerPublicKey) {
  if (!session || session.type !== 'session_key' || !session.signature) {
    return false;
  }

  const scope = sessionScopePayload(session);
  const signature = Buffer.from(session.signature, 'hex');
  if (signature.length === 0) return false;

  // Versioned preimage: each token version has exactly ONE accepted signing
  // input, preventing cross-version / dual-preimage ambiguity.
  //   v2 → canonical JSON (sorted keys)
  //   v1 → legacy JSON.stringify insertion order (migration only)
  // Any unknown version fails closed.
  if (session.version === SESSION_KEY_VERSION) {
    return verify(canonicalJson(scope), signature, issuerPublicKey);
  }
  if (session.version === LEGACY_SESSION_KEY_VERSION) {
    return verify(JSON.stringify(scope), signature, issuerPublicKey);
  }
  return false;
}

// --- Utility -----------------------------------------------------------------

/**
 * Get the remaining time-to-live for a session key (in milliseconds).
 * Returns 0 if already expired.
 * @param {object} session
 * @returns {number}
 */
export function getSessionTTL(session) {
  if (!session || !session.expiresAt) return 0;
  const remaining = session.expiresAt - Date.now();
  return remaining > 0 ? remaining : 0;
}

/**
 * Check whether a session key is expired.
 * @param {object} session
 * @returns {boolean}
 */
export function isSessionExpired(session) {
  return getSessionTTL(session) <= 0;
}

export default {
  createSessionKey,
  checkSessionAccess,
  verifySessionSignature,
  getSessionTTL,
  isSessionExpired
};
