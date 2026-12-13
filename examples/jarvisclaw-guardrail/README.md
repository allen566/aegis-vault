# JarvisClaw × aegis-vault guardrail

Guardrail for [JarvisClaw](https://jarvisclaw.ai), an LLM gateway that advertises
**4,429 x402 resources** (`/v1/chat/completions`, image, video, TTS, Anthropic-native
Messages). `pricing.minAmount` is `0.001` USDC, billed per token.

## Why this target first

- One integration point covers the largest endpoint surface on the target list.
- Per-token billing means the amount in the 402 challenge is an **estimate**; the
  manifest itself says it is computed before the request and not reconciled after.
  That is exactly the gap an authorization snapshot closes: the evidence must record
  what was authorized, not only what was settled.
- The gateway already supports MCP and OpenAI-compatible clients, so the wiring is small.

## Run

```bash
node examples/jarvisclaw-guardrail/index.mjs
```

Expected: the $0.003 call (real 402 challenge quote, `payTo=0xDC59...1506`) is `allowed`
with a signed snapshot; the $0.10 probe is denied by `maxPerTx` ($0.01).

## Integration checklist

1. Wrap the payment step, not the HTTP call: the 402 quote arrives before settlement.
2. Set `maxPerTx` / `maxDaily` from the buyer's mandate; per-token estimates drift.
3. Keep the snapshot next to the gateway's usage record so the buyer can reconcile
   "authorized" against "settled".

## Gap report

- Pricing is per token and estimated pre-flight; no per-call authorization artifact.
- No client-side ceiling: a single agent can consume the whole credit line.
- MCP exposure lists tools but not a spend policy layer.
