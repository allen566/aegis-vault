# LogicNodes × aegis-vault guardrail

Dropdown-in guardrail for [LogicNodes](https://logicnodes.io) paid tools. LogicNodes
already publishes a machine-readable manifest at
`https://logicnodes.io/.well-known/x402` (64 resources, $0.001–$0.01 per call), so the
only missing piece is **verifiable authorization evidence** per call.

## What this adds

| Without guardrail | With guardrail |
|---|---|
| Agent pays, no record of who authorized what | Signed authorization snapshot per call |
| Over-limit spend discovered after the fact | Fail-closed `deny` before the payment is built |
| No audit trail for the buyer's finance team | Canonical JSON snapshot with nonce + TTL |

## Run

```bash
node examples/logicnodes-guardrail/index.mjs
```

Expected: the $0.005 call is `allowed` with a snapshot; the $0.20 probe is denied
(`maxPerTx` is $0.05).

## Integration checklist (3 steps)

1. Replace the stub `pay` with your x402 client's payment function.
2. Set `policy.maxPerTx` / `maxDaily` from the buyer's mandate, not from the agent.
3. Persist `evaluation.snapshot` alongside the settlement receipt.

## Gap report

- LogicNodes' manifest advertises prices but no per-call authorization artifact.
- No buyer-side spend policy is enforced by the server; the client can spend freely.
- Offers `attestation` for tool output, but not for *who allowed the spend*.
