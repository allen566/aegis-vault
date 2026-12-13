# PR 草稿 — LogicNodes

**状态**：待提交（未对外发送）
**目标仓库**：`logicnodes.io`（先确认其公开 GitHub 仓库地址，若为闭源则改为 issue 形式）
**依据**：`https://logicnodes.io/.well-known/x402`（2026-12-13 抓取，64 个资源，$0.001–$0.01）

## 标题

```
examples: x402 spend guardrail with signed authorization snapshot
```

## 正文

```markdown
## What
Adds a runnable example that wraps the x402 payment step in LogicNodes' paid tools with
an authorization guardrail. No changes to LogicNodes code.

## Why
The manifest at https://logicnodes.io/.well-known/x402 advertises 64 resources
($0.001–$0.01), but a caller has no artifact proving who authorized a given spend.
The example records a signed snapshot (canonical JSON + nonce + TTL) before the payment
is built, and fails closed when the amount exceeds the caller's mandate.

## Evidence
- Endpoints used: `GET /premium/snapshot` ($0.005), `POST /paid/v1/tools/gas_estimate` ($0.001)
- Runs offline with a stub payment client: `node examples/logicnodes-guardrail/index.mjs`
- Output: allowed call -> `decision: allow` + snapshot; over-limit probe -> `allow: false`
- Measured context: Base carries ~15k EIP-3009 settlements/day (independent probe), so
  per-call evidence is cheap to store and cheap to verify.

## Files
- `examples/logicnodes-guardrail/index.mjs`
- `examples/logicnodes-guardrail/README.md`

Happy to move it under a different directory or trim it to a docs snippet — whatever
fits the repo's conventions.
```

## 提交前检查

- [ ] 确认 LogicNodes 有公开仓库与 `CONTRIBUTING.md`
- [ ] 在其 dev 分支跑通现有测试
- [ ] 分支名：`docs/x402-guardrail-example`
- [ ] 只提交 `examples/` 下两个文件，不改 lockfile
- [ ] 若对方仓库不接受示例目录，改为 issue + 代码片段
