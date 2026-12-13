# x402 endpoint inventory — 2026-12-13

> Source: live `/.well-known/x402` manifests, fetched 2026-12-13. Counts are what each
> server advertises, not what it actually bills. Reproduce with
> `node scripts/x402-volume-probe.mjs` for volume and plain `curl` for manifests.

## Summary

| Server | Resources | Price signal | Network | Manifest notes |
|---|---|---|---|---|
| jarvisclaw.ai | 4,429 | billing block (not per-resource) | multi | LLM gateway: chat, image, video, TTS, Anthropic-native |
| stratalize.com | 202 | `20000` atomic units (~$0.02) | `eip155:8453` (Base) | finance/legal/healthcare pay-per-call; has `mcp_endpoint` |
| agents.ai-rook.com | 75 | not published per resource | — | `resources[]` are plain URLs (e.g. `/api/market-pulse`); escrow settlement |
| logicnodes.io | 64 | `$0.001`–`$0.01` | multi-chain | has `attestation`, `mcp`, `openapi` keys |
| octodamus.com | 14 | `micro_pricing` block | — | signal/adversary research desk, `/v2/*` |
| langston.click | 1 | not in resource object | `solana:5eykt...` (mainnet) | single `/api/search` GET |
| x402agentic.ai | 0 | — | — | manifest 404 at `/.well-known/x402`, `/.well-known/x402.json`, `/x402.json`, `/api/.well-known/x402`; `/llms.txt` also 404 — treat as marketing-only until re-probed |
| Deesmo/Arch-AI-Tools | n/a | n/a | — | repo-only, no `.well-known` host |

## Sample endpoints

### logicnodes.io (64, Base + multi-chain, $0.001–$0.01)

| Method | Path | Price |
|---|---|---|
| GET | `/premium/snapshot` | $0.005 |
| GET | `/premium/curve` | $0.002 |
| GET | `/premium/forecast` | $0.01 |
| POST | `/paid/v1/tools/gas_estimate` | $0.001 |
| POST | `/paid/v1/tools/tx_status` | $0.001 |
| POST | `/paid/v1/tools/aptos_name_resolve` | $0.001 |

### stratalize.com (202, Base, ~$0.02)

| Method | Path | Price (atomic) |
|---|---|---|
| POST | `/api/x402/fx-rate-benchmark` | 20000 |
| POST | `/api/x402/commodity-benchmark` | 20000 |
| POST | `/api/x402/public-company-financials` | 20000 |
| POST | `/api/x402/yield-curve-benchmark` | 20000 |
| POST | `/api/x402/fomc-rate-probability` | 20000 |

### langston.click (1, Solana, price in `accepts`)

| Method | Path | Network |
|---|---|---|
| GET | `/api/search?q=<query>` | `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` |

### octodamus.com (14, `/v2/*`)

| Method | Path |
|---|---|
| GET | `/v2/agent-signal` |
| GET | `/v2/sentiment` |
| GET | `/v2/polymarket` |
| GET | `/v2/brief` |
| GET | `/v2/grok/brief` |

### jarvisclaw.ai (4,429)

LLM gateway covering chat completions, image/video generation, TTS, and an
Anthropic-native Messages API. Per-resource pricing is not in `resources[]`; the manifest
carries `billing` and `paymentInfo` blocks instead.

## Integration implications

1. **LogicNodes and Stratalize are EVM/Base** — the on-chain `SmartAccount` hard limits
   apply directly. These are the right first two PR targets.
2. **Langston is Solana-only** — guardrail would be snapshot + audit chain (soft
   guardrail), which is exactly the honest positioning already documented.
3. **JarvisClaw's 4,429 resources** make it the highest-leverage integration (one wiring
   point covers the most endpoints) but also the highest support burden.
4. **Octodamus** is a good showcase for "evidence for the counterparty": its endpoints
   produce research output that downstream buyers may need to audit.
5. **x402agentic.ai** must be re-probed before outreach; the site is alive but the
   manifest path 404s, so its x402 claim is unverified.
