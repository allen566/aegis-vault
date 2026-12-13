# Stratalize — 邮件草稿（待人工发送）

**收件人**：security@stratalize.com
**主题**：Per-call authorization evidence for `POST /api/x402/fx-rate-benchmark`

```
Hi,

I run aegis-vault (open source, MIT), an authorization layer for x402 payments that sits
between "the agent decided to pay" and "the payment is signed".

I tested your endpoint directly:

    POST https://www.stratalize.com/api/x402/fx-rate-benchmark
    -> 402, 20000 USDC units ($0.02), x402 v2 challenge

The quote is clear and the challenge is well-formed. What is not recoverable afterwards is
*who authorized* that $0.02 call and under which ceiling - which is the first thing an
enterprise buyer asks when they see agent spend on a statement.

Concretely: I would wrap the payment step so a signed snapshot (agentId, amount, payTo,
nonce, ttl, mandate hash) is produced before the 402 is satisfied, and the call fails closed
if it exceeds the caller's per-tx or daily ceiling. On EVM the ceiling can additionally be
enforced by a smart account, so a compromised client cannot exceed it - that path is covered
by CI assertions on typed contract reverts (`AmountExceedsPerTx`), not just client checks.

There is a runnable example for your endpoint here:
https://github.com/nexus-genesis/aegis-vault/tree/main/examples/stratalize-guardrail

If this is useful I can adapt it to your exact challenge format and send a patch; if it is
out of scope, no problem - just say so and I will not follow up.

Best regards,
<发件人署名>
```

**发送要点**
- 不要附报价、不要提商业合作
- 如果两周无回复，不再追问（playbook 止损线）
- 发完把日期与结果写进 [OUTREACH-LOG.md](../OUTREACH-LOG.md)
