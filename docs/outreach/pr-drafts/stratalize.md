# PR 草稿 — Stratalize

**状态**：待提交（未对外发送）
**依据**：`https://www.stratalize.com/.well-known/x402`（2026-12-13，202 个资源，
20000 原子单位 ≈ $0.02，Base `eip155:8453`）

## 标题

```
examples: authorization snapshot for paid data endpoints
```

## 正文

```markdown
## What
Adds a runnable example that records a signed authorization snapshot before paying one of
Stratalize's x402 data endpoints. No changes to Stratalize code.

## Why
The manifest lists 202 pay-per-call resources at ~0.02 USDC on Base. Buyers in finance,
legal and healthcare need to show *who authorized* a paid data pull, not just that it was
settled. The example persists a canonical JSON snapshot (nonce + TTL + signature) per call
and fails closed when the amount exceeds the buyer's mandate.

## Evidence
- Endpoint used: `POST /api/x402/fx-rate-benchmark` (20000 atomic USDC units)
- Runs offline with a stub payment client: `node examples/stratalize-guardrail/index.mjs`
- Output: allowed call -> `decision: allow` + snapshot; over-limit probe -> `allow: false`
- Base settlement means the same snapshot can be anchored on-chain.

## Files
- `examples/stratalize-guardrail/index.mjs`
- `examples/stratalize-guardrail/README.md`

Happy to relocate or reduce it to a docs snippet.
```

## 提交前检查

- [ ] 确认公开仓库与贡献指南；闭源则改为 issue
- [ ] 不触碰其 `mcp_endpoint` 相关代码
- [ ] 分支名：`docs/x402-guardrail-example`
- [ ] 只提交示例两个文件
