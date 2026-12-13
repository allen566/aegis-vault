# Issue 草稿 — agent-intent-protocol（JarvisClaw，修订版）

**状态**：待发送（已根据勘察结果重写，旧版作废）
**目标**：`api-jarvisclaw/agent-intent-protocol`（MIT、PyPI、`spec/` + `CONTRIBUTING.md`）
**修订原因**：勘察 `jarvisclaw-web` 与 `jarvisclaw-mcp` 后发现对方**已有客户端额度门控**，旧版「你们缺额度控制」的说法不成立。

## 对方已有的（必须在提案里承认）

| 位置 | 机制 | 原文依据 |
|---|---|---|
| `jarvisclaw-web` `src/lib/spend.ts` | 单笔 > $0.05 询问用户；会话累计到 $1.00 直接停止运行 | README: "Above the per-call limit ($0.05) the user is *asked*. At the session limit ($1.00) the run *stops*" |
| `jarvisclaw-mcp` | `aip_execute_with_budget` 工具，按设定的花费上限跑完任务 | README 工具表 |
| AIR/1 | 结算回执，离线可验证 | `spec/draft-air-agent-intent-receipt-00.md` |

## 剩下真正的缺口（三点，均可证伪）

1. **不可移植**：门控在他们的 web 客户端里，换个客户端或直接调网关就没有了
2. **不可举证**：回执证明「钱付了」，但不证明「这笔支出在谁授予的额度内」——买方审计时仍需信任运营方
3. **可被绕过**：客户端进程被攻破即可越过 $1.00 上限；而 EVM 上合约级限额做不到被绕过

## 标题

```
spec: optional delegated-mandate block so AIR/1 separates settlement from authorization
```

## 正文

```markdown
## What you already have (so this proposal is scoped correctly)

I read `jarvisclaw-web` before writing this: `src/lib/spend.ts` implements two gates -
above $0.05 the user is asked, at the $1.00 session limit the run stops. `jarvisclaw-mcp`
exposes `aip_execute_with_budget`, and AIR/1 receipts already make settlement
offline-verifiable. This is not a "you are missing spend control" issue.

## The remaining gap

Those gates are *client-local*. Three consequences:

1. **Not portable.** Another client, or a direct call to the gateway, has no ceiling.
2. **Not attestable.** AIR/1 proves a settlement happened. It does not prove the spend was
   inside a mandate *you issued* - so a buyer auditing a month of agent activity still has
   to trust the operator.
3. **Bypassable.** A compromised process can ignore a $1.00 check. On EVM, a contract-level
   limit cannot be talked past.

## Proposal (optional, vendor-neutral)

Add an optional `mandate` object to the receipt, opaque to verifiers that don't implement it:

```json
{
  "mandate": {
    "id": "urn:uuid:...",
    "issuer": "did:pkh:eip155:8453:0x...",
    "subject": "did:pkh:eip155:8453:0x...",
    "constraints": { "maxPerTx": "50000", "maxDaily": "500000",
                     "assets": ["USDC"], "purpose": "market-data" },
    "issuedAt": "...", "expiresAt": "...", "revocationRef": "https://...",
    "proof": { "alg": "secp256k1|ed25519|ML-DSA-44", "sig": "0x..." }
  }
}
```

Compatibility: verifiers that don't understand `mandate` MUST still verify the core receipt;
implementations that do MUST fail closed when the mandate is present but its proof fails.

## Evidence that the enforcement tier is real

Not a white-paper claim - this is an assertion that runs in CI on every push (EVM path,
in-process EVM, `AmountExceedsPerTx` is a typed contract revert, not a client check):

```
[OK] INV-005 自升级链上拒绝（errorName=SelfEscalationRejected）
[OK] INV-007 超 maxPerTx 链上拒绝（errorName=AmountExceedsPerTx）
```

Run: https://github.com/nexus-genesis/aegis-vault/actions/runs/49120755451 (job `test (20.x)`,
step "Run Smart Account E2E sample"). Reference example against your gateway:
https://github.com/nexus-genesis/aegis-vault/tree/main/examples/jarvisclaw-guardrail

## Offer

Happy to write the spec paragraph plus test vectors as a PR - after the direction is agreed,
per your CONTRIBUTING note that wire-format changes should be raised first. If the receipt is
intentionally scoped to settlement only, that's a fine answer; I'll close this and reference
the decision.
```

## 发送前检查

- [ ] 先发 issue，不直接提 PR（对方 CONTRIBUTING 要求 spec 变更先讨论）
- [ ] 不出现任何报价与商业诉求
- [ ] 若对方明确「回执只覆盖结算」，记录决定并关闭
