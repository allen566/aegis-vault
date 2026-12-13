# PR 草稿 — JarvisClaw

**状态**：待提交（未对外发送）
**目标仓库**：`jarvisclaw.ai`（先确认公开仓库；若闭源则走 issue）
**依据**：`https://jarvisclaw.ai/.well-known/x402`（2026-12-13 抓取，4,429 个资源，
`pricing.minAmount = 0.001` USDC，按 token 计价）

## 标题

```
examples: record an authorization snapshot for per-token x402 quotes
```

## 正文

```markdown
## What
Adds an example that wraps the x402 payment step for the gateway's
`POST /v1/chat/completions` with an authorization guardrail. No changes to JarvisClaw code.

## Why
`pricing.minAmount` is 0.001 USDC and is computed per token **before** the request; the
manifest notes it is not reconciled afterwards. That means the caller has an estimate,
not a record of what was authorized. The example persists a signed snapshot per call so
"authorized" and "settled" can be reconciled later, and it fails closed when the estimate
exceeds the caller's mandate.

## Evidence
- Endpoint: `POST /v1/chat/completions` (min quote 0.001 USDC)
- Runs offline with a stub payment client: `node examples/jarvisclaw-guardrail/index.mjs`
- Output: allowed call -> `decision: allow` + snapshot; over-limit probe -> `allow: false`
- One wiring point covers the gateway's 4,429 advertised resources.

## Files
- `examples/jarvisclaw-guardrail/index.mjs`
- `examples/jarvisclaw-guardrail/README.md`

Happy to move it under a different directory or trim it to a docs snippet — whatever
fits the repo's conventions.
```

## 提交前检查

- [ ] 确认 JarvisClaw 有公开仓库与贡献指南
- [ ] 示例不得引用其内部计价实现，只引用公开 manifest 字段
- [ ] 分支名：`docs/x402-guardrail-example`
- [ ] 若对方只接受 MCP 侧改动，改为 `mcp` 目录下的工具扩展建议
