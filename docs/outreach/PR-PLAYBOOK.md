# 目标仓库 PR 作业手册

> 目的：把 `examples/<target>-guardrail/` 变成对方仓库里**可合并的贡献**，而不是推销。
> 单条 PR 的目标是换来一次技术对话，不是当场成交。PR 内不出现报价。

## 节奏与红线

| 项 | 规则 |
|---|---|
| 单仓库频率 | ≤ 2 条/周，且必须是不同主题（示例、文档、测试） |
| 全局频率 | ≤ 5 条/周，避免触发 GitHub 反垃圾判定 |
| 前置 | 先读对方 `CONTRIBUTING.md`、跑通其测试、确认目标目录 |
| 禁止 | 同一模板群发、首条 PR 带营销链接、改动上游核心逻辑而无测试 |
| 署名 | 用 `nexus-genesis` 组织身份，PR 描述里说明来意一句话即可 |

## PR 结构

**标题**

```
examples: x402 spend guardrail with signed authorization snapshot
```

**正文模板**

```markdown
## What
Adds a runnable example wiring the existing x402 payment step through an
authorization guardrail. No changes to <target>'s code.

## Why
<target>'s manifest advertises <N> paid resources at <price>, but a caller has no
artifact proving who authorized a given spend. The example records a signed
snapshot (canonical JSON + nonce + TTL) before the payment is built, and fails
closed when the amount exceeds the caller's mandate.

## Evidence
- Endpoint used: `<method> <path>` (quoted from `/.well-known/x402`, fetched 2026-12-13)
- Example runs offline with a stub payment client: `node examples/<name>/index.mjs`
- Output: allowed call -> `decision: allow` + snapshot; over-limit probe -> `allow: false`

## Files
- `examples/<name>/index.mjs`
- `examples/<name>/README.md`

Happy to move it under a different directory or trim it to a docs snippet —
whatever fits the repo's conventions.
```

**收尾原则**：给对方三个低成本选择（改目录 / 只留文档片段 / 关掉），降低拒绝摩擦。

## 分目标切入角度

| 目标 | PR 主题 | 不要做的事 |
|---|---|---|
| LogicNodes | 用 `/premium/snapshot` 与 `/paid/v1/tools/gas_estimate` 做双例，展示 $0.001–$0.01 区间的限额 | 不要引用其 `attestation` 字段做对比，容易被理解为贬低 |
| Stratalize | 用 `/api/x402/fx-rate-benchmark` 做金融场景示例，强调买方合规团队需要的证据 | 不要碰它的 `mcp_endpoint`，先聚焦支付路径 |
| Langston | 明确标注 Solana 只能做「软护栏」（快照+审计链），不承诺链上拦截 | 不要暗示 Solana 有链上强制能力 |
| JarvisClaw | 用 `POST /v1/chat/completions` 的最小报价（$0.001）做示例，指出按 token 计价的预估偏差 | 不要在 PR 里评价其计价模型 |
| AI Rook | 把快照哈希写进 escrow 备注的增强建议 | 不要改其托管合约 |
| Octodamus | 用 `/v2/agent-signal` 做最小示例，强调研究结果与授权记录一起归档 | 不要扩到全部 14 个端点 |

## 跟踪指标

1. 回复率（目标 ≥ 30%）
2. 进入技术讨论的比例（目标 ≥ 10%）
3. 合并或明确接受文档片段的数量（目标：首季度 1 条）

连续两周回复率为 0：停止外呼，先改 PR 质量或换目标，不要加速群发。
