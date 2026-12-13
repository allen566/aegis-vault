/**
 * Octodamus × aegis-vault — x402 guardrail example.
 *
 * Octodamus exposes 14 `/v2/*` research endpoints (signals, sentiment, Polymarket,
 * Grok adversary briefs) and publishes a `micro_pricing` block in its manifest.
 * This example uses $0.01 as a stand-in amount; replace it with the value quoted by
 * the 402 challenge.
 *
 * Run from the repo root:  node examples/octodamus-guardrail/index.mjs
 */
import { createX402Guardrail, withGuardrail } from 'aegis-guardrail-x402';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';

const { privateKey } = generateKeyPairSync('ed25519');
const sign = (preimage) => edSign(null, Buffer.from(preimage), privateKey);

const guardrail = createX402Guardrail({
  agentId: 'octodamus-demo-agent',
  // USDC atomic units (6 decimals): 10000 = $0.01.
  policy: {
    type: 'limit',
    maxPerTx: '50000',
    maxDaily: '500000',
    tierThresholds: { smallThreshold: '20000', largeThreshold: '1000000' },
  },
  spentToday: () => '0',
  sign,
});

const pay = withGuardrail(guardrail, async (payment) => ({ ok: true, settlement: 'stubbed', payment }));

const payments = [
  {
    amount: '10000',
    payTo: '0x00000000000000000000000000000000000000b0',
    asset: 'USDC',
    chain: 'base',
    purpose: 'GET /v2/agent-signal',
  },
  {
    amount: '200000',
    payTo: '0x00000000000000000000000000000000000000b0',
    asset: 'USDC',
    chain: 'base',
    purpose: 'over-limit probe (must be denied)',
  },
];

for (const payment of payments) {
  const { allowed, evaluation } = await pay(payment);
  console.log(JSON.stringify({ purpose: payment.purpose, amount: payment.amount, allowed, evaluation }, null, 2));
}
