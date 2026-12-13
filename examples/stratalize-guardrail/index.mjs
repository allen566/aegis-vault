/**
 * Stratalize × aegis-vault — x402 guardrail example.
 *
 * Stratalize advertises 202 pay-per-call endpoints at ~$0.02 (20000 atomic USDC units)
 * on Base (eip155:8453), per https://www.stratalize.com/.well-known/x402. This wraps
 * the payment with a per-call authorization snapshot and a hard daily ceiling.
 *
 * Run from the repo root:  node examples/stratalize-guardrail/index.mjs
 */
import { createX402Guardrail, withGuardrail } from 'aegis-guardrail-x402';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';

const { privateKey } = generateKeyPairSync('ed25519');
const sign = (preimage) => edSign(null, Buffer.from(preimage), privateKey);

const guardrail = createX402Guardrail({
  agentId: 'stratalize-demo-agent',
  // Amounts are integer base units (USDC has 6 decimals): 20000 = $0.02.
  policy: {
    type: 'limit',
    maxPerTx: '50000',
    maxDaily: '500000',
    // 20000 ($0.02) stays in the auto-approve tier.
    tierThresholds: { smallThreshold: '30000', largeThreshold: '1000000' },
  },
  spentToday: () => '0',
  sign,
});

const pay = withGuardrail(guardrail, async (payment) => ({ ok: true, settlement: 'stubbed', payment }));

const payments = [
  {
    amount: '20000',
    payTo: '0x00000000000000000000000000000000000000b0',
    asset: 'USDC',
    chain: 'base',
    purpose: 'POST /api/x402/fx-rate-benchmark',
  },
  {
    amount: '600000',
    payTo: '0x00000000000000000000000000000000000000b0',
    asset: 'USDC',
    chain: 'base',
    purpose: 'over-limit probe (must be denied)',
  },
];

for (const payment of payments) {
  const { allowed, evaluation } = await pay(payment);
  console.log(
    JSON.stringify({ purpose: payment.purpose, amount: payment.amount, allowed, evaluation }, null, 2)
  );
}
