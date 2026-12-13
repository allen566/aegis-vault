# PR 草稿 — Octodamus

**状态**：待提交（未对外发送）
**依据**：`https://www.octodamus.com/.well-known/x402`（2026-12-13，14 个 `/v2/*` 端点，
`micro_pricing` 块）

## 标题

```
examples: keep an authorization record next to paid research output
```

## 正文

```markdown
## What
Adds a runnable example that records a signed authorization snapshot for a paid research
call (`GET /v2/agent-signal`). No changes to Octodamus code.

## Why
Research output from these endpoints can feed downstream financial decisions. When a buyer
later asks why a specific pull happened, price and output alone do not answer it — the
missing piece is the authorization record. The example stores a canonical JSON snapshot
(nonce + TTL + signature) alongside the result, and fails closed above the caller's ceiling.

## Evidence
- Endpoint used: `GET /v2/agent-signal` (amount read from the 402 challenge / `micro_pricing`)
- Runs offline with a stub payment client: `node examples/octodamus-guardrail/index.mjs`
- Output: allowed call -> `decision: allow` + snapshot; over-limit probe -> `allow: false`

## Files
- `examples/octodamus-guardrail/index.mjs`
- `examples/octodamus-guardrail/README.md`

Happy to relocate or reduce it to a docs snippet.
```

## 提交前检查

- [ ] 确认公开仓库；纯托管服务则改为文档/issue 建议
- [ ] 示例金额来自 402 challenge，不要在代码里写死价格
- [ ] 分支名：`docs/x402-authorization-record`
