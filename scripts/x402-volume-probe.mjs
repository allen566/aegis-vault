#!/usr/bin/env node
/**
 * x402 settlement volume probe (on-chain, permissionless).
 *
 * Counts EIP-3009 `AuthorizationUsed` events on the Base USDC contract over a
 * recent block window and extrapolates to a per-day rate. `AuthorizationUsed`
 * is the mechanism x402 uses for `transferWithAuthorization`, so this is an
 * upper bound on on-chain x402 settlement throughput (other protocols also
 * emit it).
 *
 * Also counts all USDC `Transfer` events in the same window as a denominator,
 * which makes the gap between published x402 "transaction" claims and actual
 * on-chain money movement visible.
 *
 * Usage:
 *   node scripts/x402-volume-probe.mjs                 # 300-block window
 *   node scripts/x402-volume-probe.mjs --window=600
 *   node scripts/x402-volume-probe.mjs --json
 */
import { keccak_256 } from '@noble/hashes/sha3.js';

const RPC_CANDIDATES = [
  'https://base-rpc.publicnode.com',
  'https://base.llamarpc.com',
  'https://1rpc.io/base',
  'https://mainnet.base.org',
];
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const BLOCKS_PER_DAY = 43200; // Base ~2s blocks
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

const args = process.argv.slice(2);
const jsonOut = args.includes('--json');
const windowArg = args.find((a) => a.startsWith('--window='));
const window = windowArg ? Number(windowArg.split('=')[1]) : 300;

const topicOf = (sig) => '0x' + Buffer.from(keccak_256(new TextEncoder().encode(sig))).toString('hex');
const AUTH_USED_TOPIC = topicOf('AuthorizationUsed(address,bytes32)');
const hex = (n) => '0x' + n.toString(16);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function rpc(url, method, params) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(25000),
  });
  const payload = await res.json();
  if (payload.error) throw new Error(JSON.stringify(payload.error));
  return payload.result;
}

async function pickRpc() {
  for (const url of RPC_CANDIDATES) {
    try {
      const block = parseInt(await rpc(url, 'eth_blockNumber', []), 16);
      return { url, block };
    } catch {
      continue;
    }
  }
  throw new Error('no reachable Base RPC');
}

const { url: rpcUrl, block: latest } = await pickRpc();
const from = hex(latest - window);
const to = hex(latest);

const authLogs = await rpc(rpcUrl, 'eth_getLogs', [
  { address: USDC, fromBlock: from, toBlock: to, topics: [AUTH_USED_TOPIC] },
]);
await sleep(1200);
const transferLogs = await rpc(rpcUrl, 'eth_getLogs', [
  { address: USDC, fromBlock: from, toBlock: to, topics: [TRANSFER_TOPIC] },
]);

const result = {
  measuredAt: new Date().toISOString(),
  rpc: rpcUrl,
  latestBlock: latest,
  windowBlocks: window,
  windowMinutes: Math.round((window * 2) / 60),
  authUsed: authLogs.length,
  usdcTransfers: transferLogs.length,
  authPerDay: Math.round((authLogs.length / window) * BLOCKS_PER_DAY),
  transfersPerDay: Math.round((transferLogs.length / window) * BLOCKS_PER_DAY),
  authSharePct: Number(((authLogs.length / Math.max(1, transferLogs.length)) * 100).toFixed(2)),
};

if (jsonOut) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(`[probe] rpc=${result.rpc} latest_block=${latest} window=${window} blocks (~${result.windowMinutes} min)`);
  console.log(`[probe] AuthorizationUsed=${result.authUsed}  USDC Transfer=${result.usdcTransfers}`);
  console.log(`[probe] => auth/day≈${result.authPerDay}  transfers/day≈${result.transfersPerDay}  auth_share=${result.authSharePct}%`);
}
