/**
 * Langston × aegis-vault — x402 guardrail example (Solana, soft guardrail).
 *
 * Langston advertises a single paid search endpoint on Solana mainnet
 * (solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) at https://langston.click/.well-known/x402.
 *
 * Solana has no on-chain hard-limit program in this repo, so this example is explicit
 * about what it does and does not give you: a signed snapshot + audit chain (soft
 * guardrail), not an on-chain revert.
 *
 * Run from the repo root:  node examples/langston-guardrail/index.mjs
 */
import { createX402Guardrail, withGuardrail } from 'aegis-guardrail-x402';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';

const { privateKey } = generateKeyPairSync('ed25519');
const sign = (preimage) => edSign(null, Buffer.from(preimage), privateKey);

const guardrail = createX402Guardrail({
  agentId: 'langston-demo-agent',
  // Amounts are integer base units (USDC has 6 decimals): 10000 = $0.01.
  policy: {
    type: 'limit',
    maxPerTx: '50000',
    maxDaily: '100000',
    // 20000 ($0.02, the real 402 challenge) stays in the auto-approve tier.
    tierThresholds: { smallThreshold: '30000', largeThreshold: '1000000' },
  },
  spentToday: () => '0',
  sign,
});

const pay = withGuardrail(guardrail, async (payment) => ({ ok: true, settlement: 'stubbed', payment }));

const payments = [
  {
    amount: '20000',
    payTo: 'LDaZqdnU6vVRxERqsQp7zKL1bTWfbUWxyjA57SxVviV',
    asset: 'USDC',
    chain: 'solana',
    purpose: 'GET /api/search?q=test (real 402 challenge: 0.02 USDC)',
  },
  {
    amount: '200000',
    payTo: '11111111111111111111111111111111',
    asset: 'USDC',
    chain: 'solana',
    purpose: 'over-limit probe (must be denied)',
  },
];

for (const payment of payments) {
  const { allowed, evaluation } = await pay(payment);
  console.log(
    JSON.stringify({ purpose: payment.purpose, amount: payment.amount, allowed, evaluation }, null, 2)
  );
}
