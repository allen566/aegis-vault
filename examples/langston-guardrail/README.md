# Langston × aegis-vault guardrail (Solana, soft guardrail)

Guardrail for [Langston Search](https://langston.click), a Solana-mainnet x402 search
endpoint. The manifest lists one resource: `GET /api/search?q=<query>` on
`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`.

## Honest framing

On Solana this repository has **no on-chain limit program**. What you get is:

- a signed authorization snapshot per call (canonical JSON, nonce, TTL),
- an audit hash chain you can anchor anywhere,
- off-chain fail-closed evaluation before the payment is built.

It is a **soft guardrail**: it produces evidence and blocks the agent's own client, but
it cannot stop a compromised client the way the EVM `SmartAccount` can.

## Run

```bash
node examples/langston-guardrail/index.mjs
```

Expected: the $0.02 call (real 402 challenge quote) is `allowed`; the $0.20 probe is denied by `maxPerTx` ($0.05).

## Why this target anyway

- It is the only Solana producer on the target list, so it validates the soft-guardrail
  narrative against a real endpoint instead of a mock.
- Micro-payments are where cumulative drift hurts most; a daily ceiling is the fix.

## Gap report

- One endpoint, no published spend policy, no authorization artifact.
- Solana settlement means the evidence layer is the only enforceable control.
