/**
 * JarvisClaw × aegis-vault — x402 guardrail example.
 *
 * JarvisClaw exposes 4,429 resources, including an OpenAI-compatible
 * `POST /v1/chat/completions` with `pricing.minAmount = 0.001` USDC (per token).
 * One wiring point covers the whole gateway, which makes it the highest-leverage
 * integration on the target list.
 *
 * Run from the repo root:  node examples/jarvisclaw-guardrail/index.mjs
 */
import { createX402Guardrail, withGuardrail } from 'aegis-guardrail-x402';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';

const { privateKey } = generateKeyPairSync('ed25519');
const sign = (preimage) => edSign(null, Buffer.from(preimage), privateKey);

const guardrail = createX402Guardrail({
  agentId: 'jarvisclaw-demo-agent',
  // USDC atomic units (6 decimals): 1000 = $0.001 (the gateway minimum).
  policy: {
    type: 'limit',
    maxPerTx: '5000',
    maxDaily: '50000',
    tierThresholds: { smallThreshold: '5000', largeThreshold: '1000000' },
  },
  spentToday: () => '0',
  sign,
});

const pay = withGuardrail(guardrail, async (payment) => ({ ok: true, settlement: 'stubbed', payment }));

const payments = [
  {
    amount: '1000',
    payTo: '0x00000000000000000000000000000000000000b0',
    asset: 'USDC',
    chain: 'base',
    purpose: 'POST /v1/chat/completions (min quote)',
  },
  {
    amount: '100000',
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
