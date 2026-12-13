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

## Live 402 challenge probe (2026-12-13)

Direct request to one endpoint per server to confirm the price a real caller actually
sees. `402` = payment required; body/headers carry the quote.

| Server | Request | Status | Real amount | payTo / destination | Notes |
|---|---|---|---|---|---|
| langston.click | `GET /api/search?q=test` | 402 | 0.02 USDC | `LDaZqdnU6vVRxERqsQp7zKL1bTWfbUWxyjA57SxVviV` | `payment_type: solana-usdc-x402` |
| jarvisclaw.ai | `POST /v1/chat/completions` `{}` | 402 | 3000 units ($0.003) | `0xDC59fa7b64988B846e76eC9849bb68f889071506` | Base (`eip155:8453`), scheme `exact` + `upto` |
| stratalize.com | `POST /api/x402/fx-rate-benchmark` `{}` | 402 | 20000 units ($0.02) | — | x402 v2 challenge body; price from manifest |
| logicnodes.io | `GET /premium/snapshot` | 402 | (empty body) | — | price is in manifest ($0.005), not in the 402 body |
| agents.ai-rook.com | `GET /api/market-pulse` | 200 | — | — | market-pulse/trade-idea/order-flow/liquidation-heatmap all return 200 free; kronos-score & backtest 404 (need params/POST). Manifest declares x402 but GET endpoints are currently free-tier. |
| octodamus.com | `GET /v2/agent-signal` | 404 | — | — | Vercel 404 on direct GET; path is documented in the manifest with `micro_per_call` $0.01 pricing — likely host routing/WAF, not a manifest error. Example uses the documented $0.01 amount. |

## Outreach route mapping (2026-12-13)

Whether a target accepts a PR depends on having a public repo. `gh search repos` results:

| Server | Public repo found? | Route | First action |
|---|---|---|---|
| Octodamus | yes — `Octodamus/octodamus-core`, `Octodamus/octodamus-x402` | PR | open PR against `octodamus-x402` (smallest, most relevant) |
| JarvisClaw | yes — `api-jarvisclaw/agent-intent-protocol`（MIT、PyPI、含 `spec/` + `CONTRIBUTING.md` + `examples/`） | issue first | `CONTRIBUTING.md` 要求 wire-format 变更先与 spec 对齐，故先提 issue 而非 PR；`x402-sentinel` 是 `Montanalabs/sentinel` 的 fork（Apache-2.0，未改动），不是其产品 |
| LogicNodes | no official repo in search | issue / contact | post the example as an issue + code snippet, ask where it belongs |
| AI Rook | no official repo in search | issue / contact | same as LogicNodes |
| Stratalize | no official repo (only an `api-evangelist` mirror) | issue / contact | same |
| Langston | no repo in search | issue / contact | same |

## Contact channels for the four targets without an official repo (2026-12-13)

Scanned each site (root, `/docs`, `/.well-known/security.txt`) for `github.com`, `x.com`,
`discord`, `mailto`, `t.me` links.

| Server | Channel found | Who can execute | Signal about maturity |
|---|---|---|---|
| AI Rook | GitHub **user** `Ai-Rook`, 13 repos — `agentic-escrow`（Base USDC 托管、0.5% 手续费、x402-compatible）、`rook-commerce-agent`（发现并支付 x402 端点） | agent 可直接开 issue/PR | 最高：有独立产品与多个 hackathon 项目，escrow 与授权层天然互补 |
| Stratalize | `security@stratalize.com` + X `@stratalize` | 需人工发邮件 / DM | 较高：自有域名邮箱，且 security 邮箱正是该提案的对口 |
| LogicNodes | `mailto:denneyconner5@gmail.com` | 需人工发邮件 | 低：个人 Gmail，单人项目 |
| Langston | 仅 X `@walterj57301130` | 需人工 DM | 低：仅社交账号，单人项目 |

结论：四家里只有 AI Rook 能由 agent 独立完成触达；其余三家需要人工发送，宜准备
可直接粘贴的邮件/DM 文案，把人工动作压到 1–2 分钟。


Rule: ≤2 PRs/week per repo, ≤5/week total, each PR materially different (per
`docs/outreach/PR-PLAYBOOK.md`). Issue-form outreach follows the same body template minus
the "Files" section.

