# Octodamus × aegis-vault guardrail

Guardrail for [Octodamus](https://www.octodamus.com), a signal/adversary research desk
with 14 `/v2/*` endpoints and a `micro_pricing` block in its manifest.

## Why this target

- Its buyers consume research that later feeds financial decisions: the authorization
  record matters downstream, not just at payment time.
- Micro-pricing means cumulative drift is the main risk, so a daily ceiling is the
  useful control.
- It is small and self-serve, which makes it the fastest possible first deployment.

## Run

```bash
node examples/octodamus-guardrail/index.mjs
```

Expected: the $0.01 call is `allowed`; the $0.20 probe is denied by `maxPerTx` ($0.05).

## Integration checklist

1. Read the amount from the 402 challenge (`micro_pricing`), then pass it unchanged
   into the guardrail.
2. Set the daily ceiling from the buyer's budget, not from the endpoint price.
3. Archive the snapshot with the research output so the buyer can audit the spend later.

## Gap report

- Publishes prices but no per-call authorization artifact.
- No spend ceiling enforced outside the client.
