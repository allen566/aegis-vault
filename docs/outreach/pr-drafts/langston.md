# PR 草稿 — Langston

**状态**：待提交（未对外发送）
**依据**：`https://langston.click/.well-known/x402`（2026-12-13，1 个资源
`GET /api/search`，Solana 主网 `solana:5eykt...`）

## 标题

```
examples: signed authorization snapshot for x402 search (soft guardrail on Solana)
```

## 正文

```markdown
## What
Adds a runnable example that records a signed authorization snapshot before paying the
x402 search endpoint. No changes to Langston code.

## Why
The endpoint is Solana-mainnet, so there is no on-chain spend-limit program to rely on.
The example is explicit about that: it provides a snapshot + audit chain (soft guardrail)
and blocks the caller's own client when a per-call or daily ceiling is exceeded. It does
not claim to stop a compromised client.

## Evidence
- Endpoint: `GET /api/search?q=<query>` (Solana mainnet)
- Runs offline with a stub payment client: `node examples/langston-guardrail/index.mjs`
- Output: allowed call -> `decision: allow` + snapshot; over-limit probe -> `allow: false`
- Scope statement: soft guardrail only; EVM hard limits are not available on Solana.

## Files
- `examples/langston-guardrail/index.mjs`
- `examples/langston-guardrail/README.md`

Happy to relocate or reduce it to a docs snippet.
```

## 提交前检查

- [ ] 确认公开仓库；若为闭源产品或纯托管服务，改为 issue 形式
- [ ] 文案中不得暗示链上拦截能力
- [ ] 分支名：`docs/x402-soft-guardrail-example`
