# PR 草稿 — AI Rook

**状态**：待提交（未对外发送）
**依据**：`https://agents.ai-rook.com/.well-known/x402`（2026-12-13，75 个纯 URL 资源，
首个 `/api/market-pulse`），结算走 EscrowV2

## 标题

```
examples: pair x402 escrow settlement with an authorization snapshot
```

## 正文

```markdown
## What
Adds a runnable example that records a signed authorization snapshot for a paid call before
the escrow deposit is made. No changes to AI Rook code or contracts.

## Why
Escrow protects settlement: funds are released on delivery. It does not record *who
allowed the spend* or under which mandate. Those are different questions, and buyers
increasingly ask the second one. The example persists a canonical JSON snapshot
(nonce + TTL + signature) per call and fails closed above the caller's ceiling.

## Evidence
- Endpoint used: `GET /api/market-pulse` (75 resources listed as plain URLs)
- Runs offline with a stub payment client: `node examples/airook-guardrail/index.mjs`
- Output: allowed call -> `decision: allow` + snapshot; over-limit probe -> `allow: false`
- Suggestion: the snapshot hash can be carried in the escrow memo/receipt if the
  contract exposes a field for it. Left out of this PR on purpose.

## Files
- `examples/airook-guardrail/index.mjs`
- `examples/airook-guardrail/README.md`

Happy to relocate or reduce it to a docs snippet.
```

## 提交前检查

- [ ] 确认公开仓库；若合约闭源，改为 issue 并只附示例片段
- [ ] 不提交任何合约改动建议的 patch，只在正文里一句话提及
- [ ] 分支名：`docs/x402-authorization-snapshot`
