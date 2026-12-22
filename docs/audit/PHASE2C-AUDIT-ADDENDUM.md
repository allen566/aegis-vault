# Phase 2c — 审计增量范围（Phase 2/3/4/5 变更 + 审计前加固）

> 文档定位：本文件是 [`PHASE2-AUDIT-SCOPE-SPEC.md`](./PHASE2-AUDIT-SCOPE-SPEC.md)（域 A–F）与
> [`PHASE2B-AUDIT-ADDENDUM.md`](./PHASE2B-AUDIT-ADDENDUM.md)（域 G–I）的**增量附件**，不替代原范围。
> 目的：把 2026-12 之后进入代码库的 Phase 2–5 变更以及审计前加固项纳入同一冻结基线，避免审计方按旧代码审。

## 1. 为什么需要增量

原 Phase 2 范围写于 Phase 2–5 之前。此后发生了两类变化：

1. **新增能力**：PQC 方案元数据、会话签名方案强制、签名方案注册表、可插拔验签器接口、v2 链派生。
2. **原疑点已修复**：`PHASE2-AUDIT-SCOPE-SPEC.md` 与 `PHASE2B-AUDIT-ADDENDUM.md` 中列出的部分"已发现疑点"已在
   2026-12 审计前加固中修复。审计方应**验证修复与回归覆盖**，而不是把已修复项当作仍存在的发现重复报告。

## 2. 变更清单（冻结前并入）

| # | 变更 | 位置 | 对应域 | 审计关注点 |
|---|---|---|---|---|
| 1 | 信封 v2 AAD 绑定 + KDF 迭代下限 | `packages/agent-keys/src/encryption.js`（`envelopeAAD`、`KDF_ITERATIONS_FLOOR`） | A | 原疑点"metadata 未进 AAD""iterations 可降级"已修复；检查 AAD 字段拼接、v1 兼容分支、`metadata` 省略时的行为 |
| 2 | PQC 方案元数据 | `packages/agent-keys/src/pqc.js`（`PQC_SCHEME_ID`、`PQC_SCHEME_VERSION`、`KNOWN_PQC_SCHEMES`）+ `encryption.js`（`assertKnownScheme`） | A / J | `schemeId`/`schemeVersion` 进入信封 metadata 并被 AAD 覆盖；未知方案必须 fail-closed；旧信封无 scheme 字段时的兼容路径 |
| 3 | v2 链派生（32B root + 域分离） | `packages/chain-adapters/src/registry.js` | F | 根→链域分离、`sha256` 归一化、v1 地址逐字节不变（golden）、v2 `WithNexus` 的 nexus 保持原生 `ng1` |
| 4 | 签名方案注册表 | `packages/chain-adapters/src/signature-schemes.js` | J（新增） | 方案分发、未知方案 fail-closed、凭据与方案不匹配拒绝、单凭据推断 vs 双凭据必须显式指定 |
| 5 | 会话签名方案强制化 | `packages/chain-eth/src/smart-account.js` | J | 双凭据必须显式 `signatureScheme`；单凭据推断是否可混淆；未知方案拒绝注册与执行 |
| 6 | 验签器接口与 ECDSA 实现 | `contracts/solidity/src/IIntentVerifier.sol`、`EcdsaIntentVerifier.sol` | K（新增） | 接口语义、`ecrecover` 可延展性、与 `SmartAccount._recover` 等价性、**未接入 SmartAccount**（无新部署） |
| 7 | 结算腿 | `contracts/solidity/src/SmartAccount.sol` | G | 已在 Phase 2b 覆盖，保持 |
| 8 | 链上 ML-DSA-44 评估 | `docs/ONCHAIN-MLDSA44-VERIFIER-EVALUATION.md` | — | 仅文档，不含代码，不纳入代码审计 |
| 9 | 审计前加固（Session v2 / Signer / Custody / 生命周期 / F1） | 见 §3 | A–F | 逐项验证修复与 fail-closed 回归 |

### 2.1 旧文档需要同步修正的事实

- `PHASE2-AUDIT-SCOPE-SPEC.md` 中列为疑点的"无迭代下限""metadata 未进 AAD""`checkSessionAccess` 缺字段放行"
  "custody 无 jti/撤销""signer 全量继承环境变量""legacy `sign()` 默认开放""时钟回拨"等，**均已在 §3 修复**。
- 域 F 的原描述只覆盖 v1 直接派生；v2 已加入域分离与 32B root 归一化，**v1/v2 需分别审计**。
- `AUDIT-SOW-EXTERNAL.md` 的测试与行数按冻结基线重算（见该文档 §1、§5）。

## 3. 审计前加固明细（Phase 2 Critical / High）

### 3.1 域 D — 会话与托管令牌

| 加固项 | 位置 | 语义 | 回归测试 |
|---|---|---|---|
| Session v2 canonical 签名 | `packages/agent-keys/src/session.js`（`SESSION_KEY_VERSION = 2`、`canonicalJson`、`sessionScopePayload`） | 新签发 token 为 v2，仅接受 canonical JSON（递归排序 key）作为唯一签名原文；v1 仅接受 legacy `JSON.stringify` 固定字段序原文；未知版本验签返回 false | `packages/agent-keys/test/session.test.js` |
| 组合鉴权守卫 | `session.js`（`authorizeSessionAccess(session, context, { issuerPublicKey })`） | 强制 issuer 公钥、session 类型、有限 `expiresAt`、必填且匹配的 `context.agentId`、验签，再执行 `checkSessionAccess`；通过 `aegis-vault` 与 `aegis-agent-sdk` 导出 | `session.test.js` |
| `checkSessionAccess` fail-closed | `session.js` | 白名单非空时缺失 context 字段拒绝；缺失/非法 `expiresAt` 拒绝；提供 `context.agentId` 时须与 `session.agentId` 一致 | `session.test.js`、`session-narrowing.test.js` |
| Custody secret 强度 | `packages/agent-keys/src/custody.js` | 签名 secret 必须为 string/Buffer 且 UTF-8 字节数 ≥ 32 | `packages/agent-keys/test/agent-keys.test.js` |
| Custody `jti` + 撤销 | `custody.js` | 签发内嵌随机 `jti`；验证支持 `requireJti`、`isRevoked`、`revokedJtis`；`createCustodyTokenRevocationList({ maxEntries })` 先验签/过期再撤销，支持 `prune`/`verify` | `agent-keys.test.js` |

### 3.2 域 C — 接管、限额与签名进程

| 加固项 | 位置 | 语义 | 回归测试 |
|---|---|---|---|
| 未知 tier fail-closed | `packages/agent-keys/src/takeover.js`（`checkSpendAllowedTiered`） | `default` 分支不再放行，未知 tier 返回拒绝 | `agent-keys.test.js` |
| `0`/缺失语义说明 | `takeover.js`（`checkSpendAllowed` JSDoc） | 明确单字段 `0` 与缺失语义；双 `0` 保持 fail-closed（不得被解释为无上限） | `agent-keys.test.js` |
| 接管联动 op-key 吊销 | `takeover.js`（`takeoverWallet(..., { registry })`） | 可选传入 `OpKeyVersionRegistry`，接管时吊销旧版本并返回 `{ config, opKeySeed, version, revokedVersion }`；不传保持旧行为 | `agent-keys.test.js` |
| Signer 环境变量白名单 | `packages/agent-keys/src/signer.js`（`buildSignerEnv`） | 子进程仅继承运行时必需变量 + `NODE_ENV`（默认 production）+ `NGX_SIGNER_DOWNGRADE`，不再透传父进程全量环境 | `packages/agent-keys/test/signer.test.js` |
| legacy `sign()` 默认禁用 | `signer.js`（`spawnSigner({ allowLegacySign = false })`）+ `packages/agent-keys/src/signer-worker.js` | 默认拒绝 legacy `sign()`，需显式 `allowLegacySign: true` 开启；envelope-bound policy 始终拒绝 legacy | `signer.test.js` |
| Worker 侧权威拒绝 | `signer-worker.js` | raw stdin/stdout JSON-line 直连测试：默认禁用 legacy、`sign_intent` 策略/金额校验、`sign_message` 拒绝 hash-shaped 与 asset-intent、尺寸上限、未初始化/非法 init | `packages/agent-keys/test/signer-worker-authority.test.js` |

### 3.3 域 B — 派生、轮换与时间源

| 加固项 | 位置 | 语义 | 回归测试 |
|---|---|---|---|
| agentId 校验 | `packages/agent-keys/src/derivation.js`（`validateAgentId`） | 拒绝空/非字符串/纯空白、含 `/` 或 `\`、控制字符、首尾空白、>128 字符；v1/v2 派生与 `OpKeyVersionRegistry` 统一校验 | `agent-keys.test.js` |
| op-key 版本吊销注册表 | `derivation.js`（`OpKeyVersionRegistry`） | 持久化每 agent `{ activeVersion, revokedVersions, derivationVersion, updatedAt }`；`rotate()` 默认 v2 派生并吊销旧/当前版本；`isVersionActive`/`assertVersionActive`/`revokeVersion`/`getState`/`getActiveVersion`；store 故障、非法参数、跨重启 `derivationVersion` 不一致均 fail-closed | `agent-keys.test.js` |
| v2 域分离轮换 | `derivation.js`（`deriveOpKeySeedV2`、`rotateOpKeyV2`） | purpose domain = `op-key`；旧 `deriveOpKeySeed`/`rotateOpKey` 保留 byte-compatible 兼容 | `agent-keys.test.js` |
| 时钟回拨防护 | `derivation.js`（`isKeyExpired(expiresAt, { now, lastSeenAt })`、`MonotonicClock`） | 非法 `expiresAt` 返回已过期；按 `max(now, lastSeenAt)` 判定；`MonotonicClock` 维护持久化 watermark（`clock:monotonic:last_seen`） | `agent-keys.test.js` |

### 3.4 域 A / E — 信封、钱包与口令

| 加固项 | 位置 | 语义 | 回归测试 |
|---|---|---|---|
| 口令强度指引 | `packages/agent-keys/src/encryption.js`（`assessPasswordStrength`） | 返回 `{ score, label, issues }`；保留 8 位硬下限兼容，新钱包流程建议 `score >= 3` | `agent-keys.test.js` |
| 解密错误可观测 | `packages/agent-keys/src/wallet.js`（`importEncrypted(..., { throwOnError: true })`） | 显式抛出 `WalletEncryptionError`（`INVALID_ENVELOPE` / `AUTH_FAILED` / `WEAK_PASSWORD` 等）；默认返回 `null` 保留兼容 | `agent-keys.test.js`、`memory-hygiene.test.js` |
| 私钥瞬时访问 API | `wallet.js`（`usePrivateKey(fn)`） | 同步回调期间重组明文，`finally` 中 `secureZero`；拒绝非函数/Promise 返回值/已销毁实例；原 `privateKey`/`secretKey` getter 标记 deprecated | `memory-hygiene.test.js` |
| 分片措辞收敛 | `wallet.js` 文件头（E1） | 明确同进程堆内分片仅提高提取成本、不是密码学保证 | 文档项 |

### 3.5 域 F — 多链派生（F1）

| 加固项 | 位置 | 语义 | 回归测试 |
|---|---|---|---|
| v2 多链入口 | `packages/chain-adapters/src/registry.js`（`deriveChainAddressesV2WithNexus(pqcPublicKey, pqcPrivateKey, options)`） | nexus 保持原生 `ng1` 地址；eth/sol 使用 v2 域分离派生；`version` 可轮换 | `packages/chain-adapters/test/registry.test.js` |
| 威胁模型说明 | `packages/chain-adapters/README.md` | 明确 **PQC 根泄漏 = 全链暴露**；v2 域分离不产生独立根；高价值资产应按链独立托管/HSM | 文档项 |

## 4. 新增审计域（J / K）

### 域 J — 签名方案与分派

1. `signature-schemes.js` 的注册表是否覆盖全部可达凭据形态；未知 `signatureScheme` 是否在注册、验签、执行三处都 fail-closed。
2. `defaultSignatureSchemeForCredential` 在单凭据时推断、双凭据时返回 `null`（强制调用方显式指定）的语义是否可被绕过。
3. `ml-dsa-44` 验签路径使用真实 `@noble/post-quantum` 实现；`JSON.stringify(payload)` 作为消息原文是否与签名侧完全一致。
4. `SmartAccount.registerSession` 的 `signatureScheme` 记录是否被后续 `executeFromAgent` 一致使用，是否存在跨方案替换。

### 域 K — 可插拔验签器（Solidity）

1. `IIntentVerifier.verify(bytes32 digest, bytes signature) view returns (bool)` 的失败语义：畸形长度、非法 `v`、high-S、零地址构造必须返回 `false` 而非 revert。
2. `EcdsaIntentVerifier` 与 `SmartAccount._recover` 的逐字节等价性（同一 golden 向量）。
3. **未接入 SmartAccount**：当前没有代理/setter 切换验签器；审计结论不得假设链上已做 PQC 验签。

## 5. 测试资产

| 范围 | 命令 | 规模 |
|---|---|---|
| agent-keys（含新增 worker 权威测试） | `npm test --workspace packages/agent-keys` | 见 `AUDIT-SOW-EXTERNAL.md` §5（冻结时以基线实跑为准） |
| 正式发布包全集 | `npm run test:release-packages` | 同上 |
| 结算腿 + 验签器 | `forge test --use 0.8.24`（`contracts/solidity`） | 94（含 `IntentVerifier.t.sol`、`Settlement.t.sol`、`V2Expectations.t.sol`、`V21Expectations.t.sol`） |
| x402 / AP2 联调脚本 | `npm run e2e:x402 --workspace aegis-examples` 等 | 需本地/测试网环境，不进 CI 主门禁 |

## 6. 明确排除（Out of scope）

- 已在 Phase 2 / 2b 覆盖且本次未变更的代码（域 A–F 中除 §2/§3 列出的变更外）。
- Solana 链上强制（不存在）。
- AP2 / SD-JWT 的 JOSE 信封（集成方负责）。
- MCP/HTTP 传输层（另行审计）。
- 前端、示例脚本（`examples/*.mjs`）的 x402/AP2 联调代码不进入 Lot A/B 代码审计范围。
- 仅文档项：`docs/ONCHAIN-MLDSA44-VERIFIER-EVALUATION.md`、`packages/chain-adapters/README.md` 威胁模型说明。

## 7. 交付物与验收

沿用 `PHASE2-AUDIT-SCOPE-SPEC.md` §6/§7 与 `PHASE2B-AUDIT-ADDENDUM.md` §6：

- 对 §3 每一项加固验证"修复有效 + 无回归"，对已修复的原疑点给出确认/否证。
- 对域 J/K 逐项给出结论；域 K 需明确声明"未接入 SmartAccount、无新部署"。
- 冻结基线 `AUDIT_BASELINE_SHA` 由 `AUDIT-SOW-EXTERNAL.md` 指定；本文件所列路径与测试以该 SHA 为准。

## 8. 变更记录

- 2026-12-22：初版，覆盖 Phase 2/3/4/5 变更与 Phase 2 审计前加固（来自 M0 范围增量待办）。
