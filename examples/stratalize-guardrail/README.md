# Stratalize × aegis-vault guardrail

Guardrail for [Stratalize](https://www.stratalize.com) pay-per-call data endpoints.
Its manifest (`/.well-known/x402`) lists 202 resources at 20000 atomic USDC units
(~$0.02) on Base (`eip155:8453`) and exposes an `mcp_endpoint`.

## Why this target

- Highest endpoint count on the EVM/Base side of the target list.
- Its buyers are finance/legal/healthcare teams — the audience that actually asks for
  authorization evidence before letting an agent spend.
- Base means the on-chain `SmartAccount` hard limits apply, not just off-chain snapshots.

## Run

```bash
node examples/stratalize-guardrail/index.mjs
```

Expected: the $0.02 call is `allowed`; the $0.60 probe is denied by `maxPerTx` ($0.05).

## Integration checklist

1. Point `pay` at the Stratalize endpoint (`POST /api/x402/<tool>`).
2. Map the buyer's mandate into `policy` — never let the agent choose its own limits.
3. Store the snapshot next to the settlement receipt; it is the artifact the buyer's
   compliance team will ask for.

## Gap report

- The manifest publishes prices, but no per-call authorization artifact.
- No client-side ceiling: an agent can call all 202 endpoints without a spend bound.
- `mcp_endpoint` exposes tools but not a spend policy layer.
