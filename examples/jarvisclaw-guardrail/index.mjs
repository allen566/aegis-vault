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
    maxPerTx: '10000',
    maxDaily: '50000',
    // 3000 ($0.003) is the real 402 quote for this call; stays auto-approved.
    tierThresholds: { smallThreshold: '10000', largeThreshold: '1000000' },
  },
  spentToday: () => '0',
  sign,
});

const pay = withGuardrail(guardrail, async (payment) => ({ ok: true, settlement: 'stubbed', payment }));

const payments = [
  {
    amount: '3000',
    payTo: '0xDC59fa7b64988B846e76eC9849bb68f889071506',
    asset: 'USDC',
    chain: 'base',
    purpose: 'POST /v1/chat/completions (real 402 challenge: 3000 USDC units)',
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
