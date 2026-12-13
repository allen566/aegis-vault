# x402 landscape check — 2026-12-13

> Independent, permissionless measurement of on-chain x402 settlement volume plus a
> liveness sweep of the design-partner target list. Every number below is reproducible
> from this repository: `node scripts/x402-volume-probe.mjs --window=300`.

## 1. On-chain measurement

Method: count USDC `AuthorizationUsed(address,bytes32)` logs on Base
(`0x8335...2913`) — the EIP-3009 event emitted by `transferWithAuthorization`, which is
the settlement mechanism x402 uses. All USDC `Transfer` logs in the same window are
counted as a denominator. Base produces ~43,200 blocks/day (~2s blocks).

| Window | AuthorizationUsed | USDC Transfer | auth/day | transfers/day | auth share |
|---|---|---|---|---|---|
| 20 blocks (~40s) | 8 | 135 | 17,280 | 291,600 | 5.93% |
| 300 blocks (~10min) | 97 | 2,479 | 13,968 | 356,976 | 3.91% |
| 300 blocks (~10min) | 115 | 2,428 | 16,560 | 349,632 | 4.74% |

Range across samples: **14k–17k EIP-3009 authorizations/day on Base**, i.e. roughly
**0.42–0.52M/month**. This is an *upper bound* on x402 settlement throughput: other
protocols also emit `AuthorizationUsed`, and x402 volume on other chains is not counted.

## 2. Published claims vs on-chain evidence

| Source | Claim | Implied monthly txns |
|---|---|---|
| PitchBook, Q3 2026 | 205M cumulative txns; last 30 days 75.4M txns / $24.2M | 75.4M |
| Chainalysis | 100M+ cumulative on Base through Q1 2026 | — |
| Visa, 2026 | 178.3M txns / $135.7M since May 2025 | — |
| Spark, Apr 2026 | 165M txns / ~$50M, avg ~$0.30 | — |
| **This probe** | Base USDC EIP-3009 authorizations | **0.42–0.52M** |

The published transaction counts are ~150x the on-chain settlement evidence, and Base's
*entire* USDC transfer volume (~350k/day) is itself ~7x smaller than the claimed
2.5M x402 txns/day. The published figures therefore count something other than on-chain
USDC settlement (HTTP-level requests, test/dev traffic, or cross-chain aggregation).
The three published volume figures also disagree with each other by 2.6x
($50M / $53M / $135.7M).

**Working conclusion:** real, payable agent-to-API traffic exists but is roughly two
orders of magnitude smaller than the headline numbers. GTM material must use the
measured number, not the headline.

## 3. Target liveness sweep (2026-12-13)

Method: `gh api repos/<owner>/<repo>` for `pushed_at` / `archived`; `curl -sL` for site
status; `/.well-known/x402` and `/openapi.json` to confirm a live x402 resource server.

### Live x402 resource servers (8)

| Target | Evidence |
|---|---|
| Deesmo/Arch-AI-Tools | repo pushed 2026-12-08, 55 open issues |
| octodamus.com | 200, 25 x402 references on homepage |
| jarvisclaw.ai | 200, 14 references |
| agents.ai-rook.com | 200, 13 references |
| x402agentic.ai | 200, 64 references |
| logicnodes.io | `/.well-known/x402` → `x402Version: 2`, `kind: resource-server`; OpenAPI 3.1 |
| stratalize.com | `/.well-known/x402` → pay-per-call service manifest; OpenAPI 3.1 |
| langston.click | `/.well-known/x402` → `x402Version: 2` resource list (e.g. `/api/search`) |

### Downgraded (4)

| Target | Signal |
|---|---|
| vncent786/bounty-api | pushed 2026-09-15 |
| AfaAgent/x402-api-suite | pushed 2026-07-27 |
| AetherCore-Dev/ag402 | pushed 2026-07-20 |
| srotzin/hive-rosetta | pushed 2026-05-02 |

### Gone (3)

| Target | Signal |
|---|---|
| vladic-corp/kaisha-api | GitHub 404 |
| chetparker/x402-marketplace | GitHub 404 |
| superhighway.walls.sh | HTTP 410 |

## 4. Implications

1. First-wave outreach shrinks from 10 to 8 confirmed targets; three entries are dead.
2. Pricing anchored to "millions of agent payments" is unsupportable. Anchor to
   ~15k settlements/day and to per-endpoint integration value instead.
3. Service revenue (integration, security review) must lead; subscription ARR alone
   cannot be built on 0.5M settlements/month.
4. Re-run this probe monthly and publish the delta; an independent, reproducible
   measurement is itself a distribution asset.
