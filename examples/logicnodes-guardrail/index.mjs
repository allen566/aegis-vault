/**
 * LogicNodes × aegis-vault — x402 guardrail example.
 *
 * LogicNodes advertises 64 paid tools (prices $0.001–$0.01) from
 * https://logicnodes.io/.well-known/x402. This example wraps the payment step with
 * aegis-guardrail-x402 so every call carries a signed authorization snapshot, and
 * an over-limit call fails closed before any money moves.
 *
 * Run from the repo root:  node examples/logicnodes-guardrail/index.mjs
 * No network and no real payment: the "x402 client" below is a stub.
 */
import { createX402Guardrail, withGuardrail } from 'aegis-guardrail-x402';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';

// Signer-agnostic: any async (preimage) => signature works. Here: ephemeral ed25519.
const { privateKey } = generateKeyPairSync('ed25519');
const sign = (preimage) => edSign(null, Buffer.from(preimage), privateKey);

const guardrail = createX402Guardrail({
  agentId: 'logicnodes-demo-agent',
  // Amounts are integer base units (USDC has 6 decimals): 50000 = $0.05.
  policy: {
    type: 'limit',
    maxPerTx: '50000',
    maxDaily: '1000000',
    // Tier thresholds are in the same base units. Below 10000 ($0.01) auto-approve;
    // 1000000 ($1.00) and above needs a human.
    tierThresholds: { smallThreshold: '10000', largeThreshold: '1000000' },
  },
  spentToday: () => '0',
  sign,
});

// Stub for a real x402 client: replace with your pay() from the x402 SDK.
const pay = withGuardrail(guardrail, async (payment) => ({ ok: true, settlement: 'stubbed', payment }));

const payments = [
  {
    amount: '5000',
    payTo: '0x00000000000000000000000000000000000000b0',
    asset: 'USDC',
    chain: 'base',
    purpose: 'GET /premium/snapshot',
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
  console.log(
    JSON.stringify({ purpose: payment.purpose, amount: payment.amount, allowed, evaluation }, null, 2)
  );
}
