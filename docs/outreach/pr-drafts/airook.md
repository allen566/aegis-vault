# PR / Issue 草稿 — AI Rook

**状态**：待提交（未对外发送，等人工确认）
**目标仓库**：`Ai-Rook/agentic-escrow`（MIT，Solidity，Base 8453）
**备选仓库**：`Ai-Rook/rook-commerce-agent`（x402 支付客户端，若有更合适的落点）
**依据**（2026-12-13 抓取）：
- `agentic-escrow` 合约 `createEscrow(address seller, uint256 amount, uint256 timeoutSeconds, string calldata offchainRef)`，`msg.sender` 直接作为 buyer
- `rook-commerce-agent.js` 用 `wrapFetchWithPayment(fetch, x402Client)` 直接付 402 challenge，无上限
- `https://agents.ai-rook.com/.well-known/x402` 声明 x402，但当前 `/api/market-pulse` 等 GET 端点返回 200（免费）

## 标题

```
escrow: bind createEscrow to a caller-side mandate (offchainRef is the hook)
```

## 正文

```markdown
## What

A short proposal plus a runnable example: keep escrow exactly as it is, but make the
deposit provably authorized by the buyer's principal. No contract change is required for
the example to run — this is a design question first, a patch second.

## What you already have

Escrow already solves the harder problem: the buyer's USDC is locked, a 0.5% fee is taken
only on release, and `Pending -> Delivered -> Released | Refunded` is enforced on-chain with
ReentrancyGuard / SafeERC20 / Pausable / UUPS. That is settlement finality, and it is not
what this issue is about.

## The remaining gap

`createEscrow` trusts `msg.sender` to be the buyer. Anything holding that key can lock any
`amount` up to the wallet balance. So the chain of custody is:

    agent wallet key  ->  lock N USDC

and the question an operator cannot answer afterwards is: **which principal authorized this
agent to lock N USDC, under what ceiling, and can a third party verify that offline?**

Two concrete observations from the current code:

1. `createEscrow` has no per-tx ceiling and no signature from a principal — authorization is
   whatever the signing key happens to be holding.
2. `rook-commerce-agent.js` settles the 402 challenge through `wrapFetchWithPayment`, which
   pays the quoted amount unconditionally. `printAuditTrail()` is `console.log`: it is a
   useful dev log, but it is not a record a buyer or auditor can verify without trusting
   the process that produced it.

Note that this matters *before* the endpoints go paid: the manifest advertises x402 while
`/api/market-pulse` and friends currently answer 200. Once they 402, the same missing layer
applies to every call.

## What I would add

- A signed snapshot produced **before** `createEscrow` (agentId, amount, seller, nonce, ttl,
  mandate hash), so "authorized" and "locked" can be reconciled.
- Fail closed when `amount` exceeds the caller's per-tx or daily ceiling, derived from the
  mandate rather than from the endpoint price.
- `offchainRef` is already a free-form `string` on the struct and in `EscrowCreated` — a
  mandate hash fits there without touching storage layout. If you would rather have it
  typed, that is a separate, breaking discussion.

On EVM the ceiling can additionally be enforced by a smart account, so a compromised client
key cannot exceed it; that path is covered by CI assertions on typed contract reverts
(`AmountExceedsPerTx`), not just client-side checks.

## Evidence

- Runnable, offline, no keys: `node examples/airook-guardrail/index.mjs`
- `$0.01` call (`/api/market-pulse`) -> `allowed: true` + snapshot
- `$0.20` probe -> denied by `maxPerTx` ($0.05), before any signing
- Example: https://github.com/nexus-genesis/aegis-vault/tree/main/examples/airook-guardrail

## Options

1. Wire the example into `rook-commerce-agent.js` and I send a patch.
2. Take it as a design note for the next escrow iteration.
3. Out of scope — say so and I will not follow up.
```

## 提交前检查

- [ ] 只引用公开代码与 manifest 字段，不引用任何内部实现猜测
- [ ] 明确说明「不需要改合约也能跑」，降低对方防御性
- [ ] 不出现报价、不出现商业合作措辞
- [ ] 若对方要求走 `rook-commerce-agent` 而非 `agentic-escrow`，把落点换掉，正文的
      「What you already have」段落需相应改写为客户端视角
- [ ] 发完把日期与结果写进 [OUTREACH-LOG.md](../OUTREACH-LOG.md)
