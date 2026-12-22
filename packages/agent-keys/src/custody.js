/**
 * aegis-vault —Custody Token (short-lived authorization)
 *
 * A server-issued, HMAC-SHA256 signed, short-lived (default 24h) token that
 * binds an agent identity to a specific wallet public key. Used as a
 * "quasi-signature" channel so an external agent can act without holding the
 * private key on the server.
 *
 * Security model:
 *   - Private key never leaves the agent/browser (custody is not broken)
 *   - Token is server-issued, cannot be forged by the agent (HMAC check)
 *   - Short TTL, expires and must be re-issued
 *   - Carries a public-key fingerprint bound to a specific wallet
 *
 * Extracted from NexusGenesis src/http/custodyToken.js.
 */
import crypto from 'node:crypto';

const DEFAULT_TOKEN_TTL_SECONDS = 24 * 60 * 60; // 24h
const MIN_SIGNING_SECRET_BYTES = 32;

function base64url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(typeof input === 'string' ? input : JSON.stringify(input));
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlDecode(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

/** SHA256 fingerprint (first 16 bytes hex) of a public key. */
export function publicKeyFingerprint(publicKeyHex) {
  return crypto.createHash('sha256').update(Buffer.from(publicKeyHex, 'hex')).digest('hex').slice(0, 32);
}

/**
 * Resolve the signing secret (env in app context; here caller supplies).
 * PHASE2 audit fix: enforce the documented >= 32-byte minimum instead of only
 * checking truthiness.
 */
function getSigningSecret(secret) {
  if (!secret) {
    throw new Error(`[CustodyToken] signing secret is required (>= ${MIN_SIGNING_SECRET_BYTES} bytes)`);
  }
  const isBuffer = Buffer.isBuffer(secret);
  if (typeof secret !== 'string' && !isBuffer) {
    throw new Error('[CustodyToken] signing secret must be a string or Buffer');
  }
  const byteLength = isBuffer ? secret.length : Buffer.byteLength(secret, 'utf8');
  if (byteLength < MIN_SIGNING_SECRET_BYTES) {
    throw new Error(
      `[CustodyToken] signing secret must be at least ${MIN_SIGNING_SECRET_BYTES} bytes (got ${byteLength})`
    );
  }
  return secret;
}

function decodeCustodyPayload(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(base64urlDecode(parts[1]).toString('utf8'));
  } catch {
    return null;
  }
}

/**
 * Issue a custody token.
 * @param {object} params { agentId, address, publicKeyHex, secret, ttlSeconds? }
 * @returns {{ token: string, expiresAt: number, issuedAt: number }}
 */
export function issueCustodyToken({ agentId, address, publicKeyHex, secret, ttlSeconds }) {
  if (!agentId || !address || !publicKeyHex) {
    throw new Error('issueCustodyToken: agentId, address, publicKeyHex are required');
  }
  const ttl = typeof ttlSeconds === 'number' ? ttlSeconds : DEFAULT_TOKEN_TTL_SECONDS;
  const now = Math.floor(Date.now() / 1000);
  const exp = now + ttl;

  const header = { alg: 'HS256', typ: 'CUSTODY' };
  // PHASE2 audit fix: every token carries a random jti so it can be revoked
  // before its TTL expires.
  const jti = crypto.randomUUID();
  const payload = { sub: agentId, addr: address, fp: publicKeyFingerprint(publicKeyHex), jti, iat: now, exp };

  const headerB64 = base64url(header);
  const payloadB64 = base64url(payload);
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = crypto.createHmac('sha256', getSigningSecret(secret)).update(signingInput).digest();
  const sigB64 = base64url(signature);

  return { token: `${signingInput}.${sigB64}`, expiresAt: exp, issuedAt: now, jti };
}

/**
 * Verify a custody token.
 * @param {string} token
 * @param {string} secret
 * @param {object} context { agentId?, address?, publicKeyHex? }
 * @returns {{ valid: boolean, payload?: object, reason?: string }}
 */
export function verifyCustodyToken(token, secret, context = {}) {
  if (!token || typeof token !== 'string') return { valid: false, reason: 'token missing' };
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'malformed token' };
  const [headerB64, payloadB64, sigB64] = parts;

  const expectedSig = crypto.createHmac('sha256', getSigningSecret(secret)).update(`${headerB64}.${payloadB64}`).digest();
  const providedSig = base64urlDecode(sigB64);
  if (expectedSig.length !== providedSig.length || !crypto.timingSafeEqual(expectedSig, providedSig)) {
    return { valid: false, reason: 'invalid signature' };
  }

  let payload;
  try {
    payload = JSON.parse(base64urlDecode(payloadB64).toString('utf8'));
  } catch {
    return { valid: false, reason: 'malformed payload' };
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || now >= payload.exp) {
    return { valid: false, reason: 'token expired' };
  }

  // PHASE2 audit fix: validate jti and honor revocation checks. Legacy tokens
  // without jti remain acceptable only when requireJti is not set.
  if (payload.jti !== undefined) {
    if (typeof payload.jti !== 'string' || payload.jti.length === 0 || payload.jti.length > 128) {
      return { valid: false, reason: 'malformed jti' };
    }
  } else if (context.requireJti) {
    return { valid: false, reason: 'token missing jti' };
  }
  if (payload.jti) {
    if (typeof context.isRevoked === 'function' && context.isRevoked(payload.jti)) {
      return { valid: false, reason: 'token revoked' };
    }
    if (context.revokedJtis && typeof context.revokedJtis.has === 'function' && context.revokedJtis.has(payload.jti)) {
      return { valid: false, reason: 'token revoked' };
    }
  }

  if (context.agentId && payload.sub !== context.agentId) return { valid: false, reason: 'agentId mismatch' };
  if (context.address && payload.addr !== context.address) return { valid: false, reason: 'address mismatch' };
  if (context.publicKeyHex && payload.fp !== publicKeyFingerprint(context.publicKeyHex)) {
    return { valid: false, reason: 'publicKey fingerprint mismatch' };
  }

  return { valid: true, payload };
}

/**
 * Create an in-memory custody-token revocation list.
 *
 * Usage:
 *   const list = createCustodyTokenRevocationList();
 *   const { token } = issueCustodyToken({ ... });
 *   list.verify(token, secret, { agentId }); // normal verification
 *   list.revoke(token, secret);              // immediately revoke before exp
 *   list.verify(token, secret, { agentId }); // { valid: false, reason: 'token revoked' }
 *
 * Entries expire together with the token's own `exp`, so the list does not
 * grow without bound. For multi-instance deployments, back it with shared
 * storage or call `list.prune()` periodically.
 */
export function createCustodyTokenRevocationList({ maxEntries = 100_000 } = {}) {
  if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
    throw new Error('[CustodyToken] maxEntries must be a positive integer');
  }
  const revoked = new Map(); // jti -> exp (unix seconds)

  const prune = (now = Math.floor(Date.now() / 1000)) => {
    for (const [jti, exp] of revoked) {
      if (typeof exp === 'number' && exp <= now) revoked.delete(jti);
    }
  };

  const isRevoked = (jti, now = Math.floor(Date.now() / 1000)) => {
    prune(now);
    return typeof jti === 'string' && revoked.has(jti);
  };

  return {
    /**
     * Revoke a signed token. The token's HMAC and expiry are verified first so
     * an unauthenticated caller cannot pollute the list with arbitrary jtis.
     */
    revoke(token, secret) {
      const verdict = verifyCustodyToken(token, secret, {});
      if (!verdict.valid) {
        throw new Error(`[CustodyToken] cannot revoke invalid token: ${verdict.reason}`);
      }
      const { jti, exp } = verdict.payload;
      if (!jti) throw new Error('[CustodyToken] token has no jti');
      if (revoked.size >= maxEntries) {
        prune();
        if (revoked.size >= maxEntries) {
          throw new Error('[CustodyToken] revocation list capacity exceeded');
        }
      }
      revoked.set(jti, exp);
      return jti;
    },
    isRevoked,
    prune,
    verify(token, secret, context = {}) {
      const callerIsRevoked = context.isRevoked;
      return verifyCustodyToken(token, secret, {
        ...context,
        requireJti: context.requireJti ?? true,
        isRevoked: jti =>
          isRevoked(jti) || (typeof callerIsRevoked === 'function' && Boolean(callerIsRevoked(jti)))
      });
    },
    get size() {
      prune();
      return revoked.size;
    }
  };
}

export default {
  issueCustodyToken,
  verifyCustodyToken,
  createCustodyTokenRevocationList,
  publicKeyFingerprint
};