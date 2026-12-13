# AI Rook × aegis-vault guardrail

Guardrail for [AI Rook](https://agents.ai-rook.com), which lists 75 paid endpoints as
plain URLs (first: `/api/market-pulse`) and settles through an on-chain escrow
(EscrowV2).

## Why this target

- Escrow protects the **settlement**; nothing protects the **authorization**. The two
  layers are complementary, which makes this an easy technical conversation.
- Amounts are not published per resource, so the guardrail's per-call snapshot is also
  the only per-call record of what was approved.
- Base settlement means the on-chain `SmartAccount` hard limits apply.

## Run

```bash
node examples/airook-guardrail/index.mjs
```

Expected: the $0.01 call is `allowed`; the $0.20 probe is denied by `maxPerTx` ($0.05).

## Integration checklist

1. Replace the stub `pay` with the escrow deposit call.
2. Put the snapshot hash into the escrow memo/receipt if the contract allows it.
3. Never derive `maxPerTx` from the endpoint price — derive it from the buyer's mandate.

## Gap report

- Manifest lists URLs only: no price, no method metadata, no authorization artifact.
- Escrow gives settlement finality but not "who allowed this spend".
