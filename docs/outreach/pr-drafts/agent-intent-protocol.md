# Issue 草稿 — agent-intent-protocol（JarvisClaw）

**状态**：待提交（未对外发送）
**目标**：`api-jarvisclaw/agent-intent-protocol`（MIT，PyPI，65 文件，含 `spec/`、`CONTRIBUTING.md`、`examples/`）
**前置结论**：`CONTRIBUTING.md` 明确「wire format 变更须先与 spec 对齐，spec 需要改就先提出来」——所以第一步是 issue，不是 PR。

## 标题

```
spec: optional delegated-mandate block so AIR/1 can separate settlement from authorization
```

## 正文

```markdown
## What I read

I've been mapping x402 producers, and this project is the cleanest implementation of the
receipt side I've found. Two observations from `spec/draft-air-agent-intent-receipt-00.md`:

- "authorization" in the spec refers to the payer's **payment** authorization
  (EIP-3009 `transferWithAuthorization`).
- The receipt attests that a settlement happened and is offline-verifiable.

What the format does not carry is the **delegated right** that made the spend legal:
who granted the agent permission to spend, under what ceiling, for what purpose, until when.

## Why it matters

For an autonomous agent holding a wallet, "settled" and "authorized" are different claims.
An operator auditing a month of agent spend needs to answer "was this within the mandate I
issued?" - and today that answer lives outside the receipt, so it is not offline-verifiable.

This is also the question that blocks enterprise adoption: finance teams accept a settlement
record, but they ask for the authorization record.

## Proposal (vendor-neutral, optional)

Add an optional `mandate` object to the receipt, opaque to verifiers that don't understand it:

```json
{
  "mandate": {
    "id": "urn:uuid:...",
    "issuer": "did:pkh:eip155:8453:0x...",
    "subject": "did:pkh:eip155:8453:0x...",
    "constraints": {
      "maxPerTx": "50000",
      "maxDaily": "500000",
      "assets": ["USDC"],
      "counterparties": ["0x..."],
      "purpose": "market-data"
    },
    "issuedAt": "2026-12-13T00:00:00Z",
    "expiresAt": "2027-01-13T00:00:00Z",
    "revocationRef": "https://.../revocations/...",
    "proof": { "alg": "secp256k1|ed25519|ML-DSA-44", "sig": "0x..." }
  }
}
```

Compatibility rule I'd suggest: verifiers that don't implement `mandate` MUST still verify the
core receipt (extension is additive), while implementations that do implement it MUST fail
closed when the mandate is present but its proof does not verify.

## Reference implementation

I maintain aegis-vault, which implements a mandate codec + offline verifier (no service, pure
function) and an on-chain spend-limit account on EVM (Base). There's a runnable example against
your gateway's `POST /v1/chat/completions`:

https://github.com/nexus-genesis/aegis-vault/tree/main/examples/jarvisclaw-guardrail

Happy to write the spec paragraph + test vectors as a PR if this direction is welcome - or to
drop it if the receipt is intentionally scoped to settlement only. Either answer is useful.
```

## 提交前检查

- [ ] 先确认 spec 未在别处讨论过 mandate（当前仓库仅 1 个已关闭 issue）
- [ ] 不承诺任何商业关系，只提规格与参考实现
- [ ] 若对方回复「scope 只到 settlement」，记录并关闭，不再追问
