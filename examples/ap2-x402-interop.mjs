/**
 * AP2 × x402 联调演示（离线，零网络/零资金）
 *
 * 把 Aegis 的三层授权串成一条完整可验证链路，并围绕真实 HTTP 402 挑战完成互操作：
 *
 *   1. Spend Mandate（owner 签发）：账户/会话/Agent 公钥/资产/单笔限额/日限额/有效期
 *   2. Payment Authorization（agent 签发）：绑定 EIP-712 domain { chainId, SmartAccount } 的意图
 *   3. Aegis Guardrail 决策（guardrail 签发）：ALLOW + 快照（x402 护栏）
 *   4. AP2 Payment Mandate（guardrail 联签）：绑定快照哈希 + Spend Mandate 摘要
 *   5. x402 EIP-3009 TransferWithAuthorization（agent 签发）：付款给商户
 *   6. 商户按顺序验证全部证据后才返回 200，并拒绝篡改/超额/重放/未绑定授权的 AP2 证据
 *
 * 运行：
 *   npm run e2e:ap2-x402 --workspace aegis-examples
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { ethers } from 'ethers';
import {
  createX402Guardrail,
  createInMemoryNonceRegistry,
  verifySnapshot,
  DECISIONS,
} from 'aegis-guardrail-x402';
import {
  canonicalizeMandate,
  mandateDigest,
  verifyMandate,
  verifyAuthorization,
} from 'aegis-guardrail-mandate';
import { createAp2MandateBuilder } from 'aegis-guardrail-ap2';
import { hashIntentDigest, signIntentDigest } from 'aegis-chain-eth';

const CHAIN_ID = 84532; // Base Sepolia
const NETWORK = 'eip155:84532';
// Base Sepolia USDC（mandate/intent 要求小写；EIP-712 验证时转 checksum）
const USDC = '0x036cbd53842c5426634e7929541ec2318f3dcf7e';
const USDC_CHECKSUM = ethers.getAddress(USDC);
const USDC_DOMAIN = { name: 'USDC', version: '2' };

// 演示用 SmartAccount 占位地址（mandate.account / EIP-712 verifyingContract）
const SMART_ACCOUNT = '0x' + '22'.repeat(20);
const SESSION_ID = '0x' + '5e'.repeat(32);
const AGENT_ID = 'agent-x402-ap2-001';

const PRICE_ATOMIC = '10000'; // 0.01 USDC
const MANDATE_MAX_PER_TX = '100000'; // 0.10 USDC
const MANDATE_MAX_DAILY = '100000'; // 0.10 USDC

const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' },
  ],
};

const b64Text = (s) => Buffer.from(String(s), 'utf8').toString('base64');
const b64Json = (v) => b64Text(JSON.stringify(v));
const unb64Text = (s) =>
  Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
const unb64Json = (s) => JSON.parse(unb64Text(s));

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERT FAILED: ${msg}`);
  console.log(`  [OK] ${msg}`);
}

function printObj(label, value) {
  console.log(`  ${label}: ${JSON.stringify(value)}`);
}

// ─────────────────────────────────────────────────────────────────────────────
// 商户侧：x402 402 挑战 + AP2 / Mandate / Guardrail 全链路校验
// ─────────────────────────────────────────────────────────────────────────────
async function startMerchantServer({
  merchantAddress,
  ownerAddress,
  guardrailAddress,
  verifyGuardrailMessage,
}) {
  const state = {
    nonceHighWater: 0,
    dailySpent: 0n,
    usedPaymentNonces: new Set(),
    evidenceNonces: createInMemoryNonceRegistry({ ttlMs: 10 * 60_000 }),
    verificationAttempts: 0,
    rejectedAttempts: 0,
  };

  const marketDataRequirement = () => ({
    scheme: 'exact',
    network: NETWORK,
    asset: USDC_CHECKSUM,
    amount: PRICE_ATOMIC,
    payTo: merchantAddress,
    maxTimeoutSeconds: 60,
    extra: { name: 'USDC', version: '2' },
  });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname !== '/api/paid-data') {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
      return;
    }

    const requirement = marketDataRequirement();
    const paymentRequired = (error) => ({
      x402Version: 2,
      error,
      resource: {
        url: `http://${req.headers.host}/api/paid-data`,
        description: 'AP2 + x402 interoperability demo resource',
        mimeType: 'application/json',
      },
      accepts: [requirement],
      extensions: {},
    });

    const reject402 = (code, message) => {
      state.rejectedAttempts += 1;
      const body = { error: message, code };
      res.writeHead(402, {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        'PAYMENT-REQUIRED': b64Json(paymentRequired(message)),
      });
      res.end(JSON.stringify(body));
    };

    const paymentHeader = req.headers['payment-signature'];
    if (!paymentHeader) {
      const body = paymentRequired('PAYMENT-SIGNATURE required');
      res.writeHead(402, {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        'PAYMENT-REQUIRED': b64Json(body),
      });
      res.end(JSON.stringify(body));
      return;
    }

    state.verificationAttempts += 1;

    // ── 0. 解码 x402 PaymentPayload 与 Aegis/AP2 证据 ─────────────────────
    let paymentPayload;
    let mandateRaw;
    let intent;
    let paymentMandate;
    let snapshot;
    try {
      paymentPayload = unb64Json(paymentHeader);
      mandateRaw = unb64Text(req.headers['x-aegis-mandate']);
      intent = unb64Json(req.headers['x-aegis-intent']);
      paymentMandate = unb64Json(req.headers['x-aegis-ap2-mandate']);
      snapshot = unb64Json(req.headers['x-aegis-snapshot']);
    } catch {
      reject402('EVIDENCE_MALFORMED', 'malformed payment or Aegis/AP2 evidence headers');
      return;
    }
    const mandateSignature = req.headers['x-aegis-mandate-sig'];
    const intentSignature = req.headers['x-aegis-intent-sig'];
    if (!mandateSignature || !intentSignature) {
      reject402('EVIDENCE_MISSING', 'missing mandate or intent signature headers');
      return;
    }

    // ── 1. 验证 Spend Mandate（owner 签发）────────────────────────────────
    const authority = verifyMandate(mandateRaw, {
      signature: mandateSignature,
      owner: ownerAddress,
      now: Date.now(),
      chainId: CHAIN_ID,
      acceptedAssets: [requirement.asset],
    });
    if (!authority.ok) {
      reject402(authority.code, `spend mandate rejected: ${authority.reason}`);
      return;
    }

    // ── 2. 验证 Aegis 授权快照（guardrail 签名 + 防重放 nonce）────────────
    const snapshotVerdict = await verifySnapshot(snapshot, {
      verify: verifyGuardrailMessage,
      nonceRegistry: state.evidenceNonces,
    });
    if (!snapshotVerdict.valid) {
      reject402('SNAPSHOT_REJECTED', snapshotVerdict.reason);
      return;
    }

    // ── 3. 验证 Payment Authorization（agent 签发 + 限额/作用域/重放）──────
    const authorization = verifyAuthorization({
      mandate: authority.mandate,
      intent,
      signature: intentSignature,
      recipient: merchantAddress,
      nonceHighWater: state.nonceHighWater,
      dailySpent: state.dailySpent,
    });
    if (!authorization.ok) {
      reject402(authorization.code, `payment authorization rejected: ${authorization.reason}`);
      return;
    }

    // ── 4. 验证 AP2 Payment Mandate 的联签与 Spend Mandate 绑定 ───────────
    const builder = createAp2MandateBuilder({
      sign: async () => {
        throw new Error('merchant verifier does not co-sign');
      },
      verify: verifyGuardrailMessage,
    });
    const ap2Verdict = await builder.verifyCosignature(paymentMandate, {
      snapshot,
      mandateDigest: authority.digest,
    });
    if (!ap2Verdict.ok) {
      reject402('AP2_COSIGNATURE_REJECTED', ap2Verdict.errors.join('; '));
      return;
    }

    // ── 5. 校验 AP2 / 快照 / Intent / x402 requirement 四方一致 ───────────
    const details = paymentMandate.payment_mandate?.payment_details;
    const bound =
      snapshot.decision === DECISIONS.ALLOW &&
      snapshot.agentId === authority.mandate.agentId &&
      snapshot.chain === NETWORK &&
      snapshot.asset === 'USDC' &&
      String(snapshot.amount) === String(requirement.amount) &&
      String(snapshot.payTo).toLowerCase() === merchantAddress.toLowerCase() &&
      paymentMandate.aegis?.mandate_digest === authority.digest &&
      String(details?.total) === String(intent.amount) &&
      details?.currency === 'USDC' &&
      String(details?.recipient).toLowerCase() === merchantAddress.toLowerCase() &&
      details?.chain === NETWORK &&
      paymentMandate.payment_mandate?.payment_method === 'x402' &&
      String(intent.amount) === String(requirement.amount) &&
      String(intent.recipient).toLowerCase() === merchantAddress.toLowerCase();
    if (!bound) {
      reject402('AP2_BINDING_MISMATCH', 'AP2 mandate does not match requirement / intent / snapshot');
      return;
    }

    // ── 6. 验证 x402 EIP-3009 支付签名（付款人必须是 mandate.agentKey）────
    const auth = paymentPayload?.payload?.authorization;
    const paySig = paymentPayload?.payload?.signature;
    const accepted = paymentPayload?.accepted;
    if (paymentPayload?.x402Version !== 2 || !auth || !paySig || !accepted) {
      reject402('PAYMENT_MALFORMED', 'invalid x402 v2 payment payload');
      return;
    }
    if (
      String(accepted.amount) !== String(requirement.amount) ||
      accepted.network !== NETWORK ||
      String(accepted.payTo).toLowerCase() !== merchantAddress.toLowerCase() ||
      String(auth.from).toLowerCase() !== authority.mandate.agentKey.toLowerCase() ||
      String(auth.to).toLowerCase() !== merchantAddress.toLowerCase() ||
      String(auth.value) !== String(requirement.amount)
    ) {
      reject402('PAYMENT_SCOPE_MISMATCH', 'x402 payment does not match the authorized payment');
      return;
    }
    if (!/^0x[0-9a-f]{64}$/i.test(auth.nonce ?? '')) {
      reject402('PAYMENT_MALFORMED', 'EIP-3009 nonce must be bytes32');
      return;
    }
    if (state.usedPaymentNonces.has(auth.nonce.toLowerCase())) {
      reject402('PAYMENT_NONCE_REPLAY', 'EIP-3009 authorization nonce already used');
      return;
    }
    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    if (BigInt(auth.validAfter) > nowSec || BigInt(auth.validBefore) <= nowSec) {
      reject402('PAYMENT_EXPIRED', 'EIP-3009 authorization is outside its validity window');
      return;
    }
    let recovered;
    try {
      recovered = ethers.verifyTypedData(
        { ...USDC_DOMAIN, chainId: CHAIN_ID, verifyingContract: USDC_CHECKSUM },
        TRANSFER_WITH_AUTHORIZATION_TYPES,
        {
          from: ethers.getAddress(auth.from),
          to: ethers.getAddress(auth.to),
          value: BigInt(auth.value),
          validAfter: BigInt(auth.validAfter),
          validBefore: BigInt(auth.validBefore),
          nonce: auth.nonce,
        },
        paySig
      );
    } catch {
      reject402('PAYMENT_BAD_SIGNATURE', 'invalid EIP-3009 signature');
      return;
    }
    if (recovered.toLowerCase() !== authority.mandate.agentKey.toLowerCase()) {
      reject402('PAYMENT_BAD_SIGNATURE', 'EIP-3009 signer is not the mandated agent key');
      return;
    }

    // ── 7. 全部校验通过：记账并返回 200 + 模拟结算回执 ─────────────────────
    state.usedPaymentNonces.add(auth.nonce.toLowerCase());
    state.nonceHighWater = Number(intent.nonce);
    state.dailySpent += BigInt(intent.amount);

    const settlement = {
      success: true,
      transaction: '0x' + crypto.randomBytes(32).toString('hex'),
      network: NETWORK,
      payer: authority.mandate.agentKey,
    };
    res.writeHead(200, {
      'content-type': 'application/json',
      'PAYMENT-RESPONSE': b64Json(settlement),
      'X-AEGIS-VERIFIED': b64Json({
        mandate_digest: authority.digest,
        snapshot_hash: paymentMandate.aegis.snapshot_hash,
        steps: ['mandate', 'snapshot', 'authorization', 'ap2-cosignature', 'binding', 'eip3009'],
      }),
    });
    res.end(
      JSON.stringify({
        ok: true,
        data: { report: 'AP2 + x402 verified payload' },
        ap2: {
          payment_mandate_id: paymentMandate.payment_mandate.payment_mandate_id,
          payment_method: paymentMandate.payment_mandate.payment_method,
          mandate_digest: paymentMandate.aegis.mandate_digest,
          snapshot_hash: paymentMandate.aegis.snapshot_hash,
        },
        settlement,
      })
    );
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return {
    baseUrl,
    state,
    close: () =>
      new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections?.();
      }),
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 客户端（Agent）：构造 intent、护栏快照、AP2 Payment Mandate、x402 支付
// ─────────────────────────────────────────────────────────────────────────────
async function buildPaymentPayload(agent, requirement, paymentRequired) {
  const nowSec = Math.floor(Date.now() / 1000);
  const authorization = {
    from: agent.address,
    to: ethers.getAddress(requirement.payTo),
    value: String(requirement.amount),
    validAfter: String(nowSec - 30),
    validBefore: String(nowSec + Number(requirement.maxTimeoutSeconds ?? 60)),
    nonce: '0x' + crypto.randomBytes(32).toString('hex'),
  };
  const signature = await agent.signTypedData(
    { ...USDC_DOMAIN, chainId: CHAIN_ID, verifyingContract: USDC_CHECKSUM },
    TRANSFER_WITH_AUTHORIZATION_TYPES,
    {
      from: ethers.getAddress(authorization.from),
      to: ethers.getAddress(authorization.to),
      value: BigInt(authorization.value),
      validAfter: BigInt(authorization.validAfter),
      validBefore: BigInt(authorization.validBefore),
      nonce: authorization.nonce,
    }
  );
  return {
    x402Version: 2,
    payload: { authorization, signature },
    extensions: {},
    resource: paymentRequired.resource,
    accepted: requirement,
  };
}

async function main() {
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('  Aegis × AP2 × x402 联调：mandate + guardrail + AP2 联签 + 402 支付');
  console.log('═══════════════════════════════════════════════════════════════\n');

  // 四个独立角色钱包：owner（预算授权）、agent（付款 Agent）、guardrail（风控签名）、merchant（收款）
  const owner = ethers.Wallet.createRandom();
  const agent = ethers.Wallet.createRandom();
  const guardrailSigner = ethers.Wallet.createRandom();
  const merchant = ethers.Wallet.createRandom();
  const verifyGuardrailMessage = async (preimage, signature) =>
    ethers.verifyMessage(preimage, signature).toLowerCase() ===
    guardrailSigner.address.toLowerCase();

  console.log('── 0. 角色与配置 ─────────────────────────────────────────────');
  console.log(`  Owner        : ${owner.address}`);
  console.log(`  Agent        : ${agent.address}`);
  console.log(`  Guardrail    : ${guardrailSigner.address}`);
  console.log(`  Merchant     : ${merchant.address}`);
  console.log(`  SmartAccount : ${SMART_ACCOUNT}`);
  console.log(`  Network      : ${NETWORK} · USDC ${USDC_CHECKSUM}`);

  // ── 1. Owner 签发 Spend Mandate ────────────────────────────────────────
  console.log('\n── 1. Owner 签发 Spend Mandate ──────────────────────────────');
  const now = Date.now();
  const mandate = {
    v: 1,
    account: SMART_ACCOUNT,
    sessionId: SESSION_ID,
    agentId: AGENT_ID,
    agentKey: agent.address.toLowerCase(),
    chainId: CHAIN_ID,
    asset: USDC,
    maxPerTx: MANDATE_MAX_PER_TX,
    maxDaily: MANDATE_MAX_DAILY,
    issuedAt: now - 5_000,
    expiresAt: now + 3600_000,
  };
  const canonicalMandate = canonicalizeMandate(mandate);
  const digest = mandateDigest(canonicalMandate);
  const mandateSignature = signIntentDigest(digest, owner.privateKey);
  console.log(`  mandate_digest: ${digest}`);
  console.log(`  maxPerTx=${mandate.maxPerTx} atomic · maxDaily=${mandate.maxDaily} atomic · expiresAt=${new Date(mandate.expiresAt).toISOString()}`);

  const authority = verifyMandate(canonicalMandate, {
    signature: mandateSignature,
    owner: owner.address,
    now: Date.now(),
    chainId: CHAIN_ID,
    acceptedAssets: [USDC],
  });
  assert(authority.ok, 'verifyMandate：owner 签名 + 链/资产/有效期校验通过');

  // 负例：篡改限额后 owner 签名失效
  const tamperedMandate = canonicalMandate.replace(
    `"maxPerTx":"${MANDATE_MAX_PER_TX}"`,
    '"maxPerTx":"90000"'
  );
  const tampered = verifyMandate(tamperedMandate, {
    signature: mandateSignature,
    owner: owner.address,
    now: Date.now(),
    chainId: CHAIN_ID,
    acceptedAssets: [USDC],
  });
  assert(!tampered.ok && tampered.code === 'MANDATE_BAD_SIGNATURE',
    `篡改 maxPerTx 被拒绝（${tampered.code}）`);

  // 负例：非 owner（agent 私钥）签发的 mandate 被拒绝
  const forgedMandateSig = signIntentDigest(digest, agent.privateKey);
  const forged = verifyMandate(canonicalMandate, {
    signature: forgedMandateSig,
    owner: owner.address,
    now: Date.now(),
    chainId: CHAIN_ID,
    acceptedAssets: [USDC],
  });
  assert(!forged.ok && forged.code === 'MANDATE_BAD_SIGNATURE',
    `非 owner 签发 mandate 被拒绝（${forged.code}）`);

  // ── 2. 启动商户资源服务（x402 402 + 全链路校验）────────────────────────
  const resource = await startMerchantServer({
    merchantAddress: merchant.address,
    ownerAddress: owner.address,
    guardrailAddress: guardrailSigner.address,
    verifyGuardrailMessage,
  });

  try {
    const resourceUrl = `${resource.baseUrl}/api/paid-data`;

    // ── 3. 首次请求拿到 402 挑战 ──────────────────────────────────────────
    console.log('\n── 2. 未付费请求 → 402 挑战 ────────────────────────────────');
    const challengeRes = await fetch(resourceUrl);
    assert(challengeRes.status === 402, '资源服务器返回 402');
    const requiredHeader = challengeRes.headers.get('payment-required');
    assert(Boolean(requiredHeader), 'PAYMENT-REQUIRED 头部存在');
    const paymentRequired = unb64Json(requiredHeader);
    const requirement = paymentRequired.accepts[0];
    printObj('accepts[0]', {
      scheme: requirement.scheme,
      network: requirement.network,
      asset: requirement.asset,
      amount: requirement.amount,
      payTo: requirement.payTo,
      extra: requirement.extra,
    });
    assert(
      requirement.scheme === 'exact' &&
        requirement.network === NETWORK &&
        requirement.amount === PRICE_ATOMIC,
      '402 收款条件为 exact / Base Sepolia / 10000 atomic USDC'
    );

    // ── 4. Agent 根据 402 挑战构造支付意图并签名 ──────────────────────────
    console.log('\n── 3. Agent 构造并签名 Payment Authorization ────────────────');
    const intent = {
      action: 'transfer',
      chain: 'base-sepolia',
      asset: 'USDC',
      amount: Number(requirement.amount),
      recipient: requirement.payTo.toLowerCase(),
      contract: USDC,
      method: 'transfer',
      nonce: 1,
      agentId: AGENT_ID,
      sessionIssuedAt: mandate.issuedAt,
      sessionExpiresAt: mandate.expiresAt,
      sessionId: SESSION_ID,
    };
    const intentDigest = hashIntentDigest(intent, {
      chainId: mandate.chainId,
      verifyingContract: mandate.account,
    });
    const intentSignature = signIntentDigest(intentDigest, agent.privateKey);
    printObj('intent', {
      action: intent.action,
      chain: intent.chain,
      asset: intent.asset,
      amount: intent.amount,
      recipient: intent.recipient,
      nonce: intent.nonce,
      sessionId: intent.sessionId,
    });
    console.log(`  intent_digest: ${intentDigest}`);

    // ── 5. Guardrail 评估 → ALLOW + 签名快照 ──────────────────────────────
    console.log('\n── 4. Aegis Guardrail 评估并签发授权快照 ────────────────────');
    const policy = {
      type: 'limit',
      maxPerTx: MANDATE_MAX_PER_TX,
      maxDaily: MANDATE_MAX_DAILY,
      tierThresholds: { smallThreshold: '50000', largeThreshold: '100000' },
      allowedRecipients: [merchant.address],
      allowedAssets: ['USDC'],
      allowedChains: [NETWORK],
    };
    const guardrail = createX402Guardrail({
      agentId: AGENT_ID,
      policy,
      sign: async (preimage) => guardrailSigner.signMessage(preimage),
    });
    const evaluation = await guardrail.evaluatePayment({
      amount: requirement.amount,
      payTo: requirement.payTo,
      asset: 'USDC',
      chain: requirement.network,
      purpose: 'AP2 × x402 interop demo',
      requestId: 'ap2-x402-001',
    });
    assert(evaluation.decision === DECISIONS.ALLOW, `护栏决策 = ${evaluation.decision}（${evaluation.tier}）`);
    assert(Boolean(evaluation.snapshot?.signature), '护栏返回已签名授权快照');
    const snapshot = evaluation.snapshot;
    printObj('snapshot', {
      decision: snapshot.decision,
      tier: snapshot.tier,
      amount: snapshot.amount,
      asset: snapshot.asset,
      chain: snapshot.chain,
      payTo: snapshot.payTo,
      agentId: snapshot.agentId,
      nonce: snapshot.nonce,
    });

    // 负例：中额 0.07 USDC 进入 HOLD（可撤销窗口），不能铸造成可支付 AP2 mandate
    const holdGuardrail = createX402Guardrail({
      agentId: AGENT_ID,
      policy,
      sign: async (preimage) => guardrailSigner.signMessage(preimage),
    });
    const holdEval = await holdGuardrail.evaluatePayment({
      amount: '70000',
      payTo: requirement.payTo,
      asset: 'USDC',
      chain: requirement.network,
      purpose: 'HOLD negative case',
      requestId: 'ap2-x402-hold',
    });
    assert(holdEval.decision === DECISIONS.HOLD, '0.07 USDC 进入 HOLD（中额可撤销档）');
    assert(!holdEval.snapshot, 'HOLD 不签发可执行授权快照（Guardrail 不给出可支付证据）');
    const builder = createAp2MandateBuilder({
      sign: async (preimage) => guardrailSigner.signMessage(preimage),
      verify: verifyGuardrailMessage,
    });
    let holdBlocked = false;
    try {
      await builder.toPaymentMandate(
        { ...snapshot, decision: DECISIONS.HOLD },
        {
          paymentMandateId: 'ap2-x402-hold',
          paymentMethod: 'x402',
          mandateDigest: digest,
        }
      );
    } catch (err) {
      holdBlocked = /not payable/i.test(err.message);
    }
    assert(holdBlocked, '即使伪造 hold 快照也无法生成 AP2 Payment Mandate（fail-closed）');

    // ── 6. 生成绑定 Spend Mandate 的 AP2 Payment Mandate ─────────────────
    console.log('\n── 5. 生成 AP2 Payment Mandate（绑定快照 + Spend Mandate）────');
    const paymentMandate = await builder.toPaymentMandate(snapshot, {
      paymentMandateId: 'ap2-x402-001',
      merchantOrigin: resource.baseUrl,
      paymentMethod: 'x402',
      mandateDigest: digest,
    });
    printObj('payment_mandate', paymentMandate.payment_mandate);
    printObj('aegis', {
      binding_version: paymentMandate.aegis.binding_version,
      decision: paymentMandate.aegis.decision,
      snapshot_hash: paymentMandate.aegis.snapshot_hash,
      mandate_digest: paymentMandate.aegis.mandate_digest,
      cosignature: {
        payload_hash: paymentMandate.aegis.cosignature.payload_hash,
        snapshot_hash: paymentMandate.aegis.cosignature.snapshot_hash,
        signature: paymentMandate.aegis.cosignature.signature.slice(0, 18) + '…',
      },
    });

    // ── 7. 发送带完整证据的 x402 支付请求 ────────────────────────────────
    console.log('\n── 6. 携带 x402 支付 + AP2/Mandate 证据请求资源 ─────────────');
    const paymentPayload = await buildPaymentPayload(agent, requirement, paymentRequired);
    const paid = await fetch(resourceUrl, {
      headers: {
        'PAYMENT-SIGNATURE': b64Json(paymentPayload),
        'X-AEGIS-MANDATE': b64Text(canonicalMandate),
        'X-AEGIS-MANDATE-SIG': mandateSignature,
        'X-AEGIS-INTENT': b64Json(intent),
        'X-AEGIS-INTENT-SIG': intentSignature,
        'X-AEGIS-AP2-MANDATE': b64Json(paymentMandate),
        'X-AEGIS-SNAPSHOT': b64Json(snapshot),
      },
    });
    const paidBody = await paid.json();
    const settlement = unb64Json(paid.headers.get('payment-response'));
    console.log(`  HTTP 状态: ${paid.status}`);
    printObj('settlement', settlement);
    assert(paid.status === 200, '商户按序验证全部证据通过 → 返回 200');
    assert(settlement.success === true && /^0x[0-9a-f]{64}$/.test(settlement.transaction),
      '返回 PAYMENT-RESPONSE 模拟结算回执');
    assert(paidBody.ap2?.mandate_digest === digest,
      '响应中的 AP2 mandate_digest 与 Spend Mandate 摘要一致');
    assert(resource.state.nonceHighWater === 1 && resource.state.dailySpent === BigInt(PRICE_ATOMIC),
      '商户状态已记账：nonceHighWater=1 · dailySpent=10000 atomic');

    // ── 8. 负例：重放同一请求 ────────────────────────────────────────────
    const replay = await fetch(resourceUrl, {
      headers: {
        'PAYMENT-SIGNATURE': b64Json(paymentPayload),
        'X-AEGIS-MANDATE': b64Text(canonicalMandate),
        'X-AEGIS-MANDATE-SIG': mandateSignature,
        'X-AEGIS-INTENT': b64Json(intent),
        'X-AEGIS-INTENT-SIG': intentSignature,
        'X-AEGIS-AP2-MANDATE': b64Json(paymentMandate),
        'X-AEGIS-SNAPSHOT': b64Json(snapshot),
      },
    });
    const replayBody = await replay.json();
    assert(replay.status === 402, `重放相同证据请求被拒绝（${replayBody.code}）`);
    assert(/SNAPSHOT_REJECTED|PAYMENT_NONCE_REPLAY/.test(replayBody.code || ''),
      `重放命中快照/支付 nonce 防重放（${replayBody.reason ?? replayBody.error}）`);

    // ── 9. 负例：授权层（超额 / 重放 nonce / 日限额）────────────────────
    console.log('\n── 7. 授权层负例 ───────────────────────────────────────────');
    const overIntent = {
      ...intent,
      amount: Number(MANDATE_MAX_PER_TX) + 50000,
      nonce: 2,
    };
    const overSig = signIntentDigest(
      hashIntentDigest(overIntent, { chainId: mandate.chainId, verifyingContract: mandate.account }),
      agent.privateKey
    );
    const over = verifyAuthorization({
      mandate: authority.mandate,
      intent: overIntent,
      signature: overSig,
      recipient: merchant.address,
      nonceHighWater: 1,
      dailySpent: resource.state.dailySpent,
    });
    assert(!over.ok && over.code === 'AUTH_OVER_LIMIT',
      `单笔超限 intent 被拒绝（${over.code}: ${over.reason}）`);

    const replayAuth = verifyAuthorization({
      mandate: authority.mandate,
      intent,
      signature: intentSignature,
      recipient: merchant.address,
      nonceHighWater: 1,
      dailySpent: resource.state.dailySpent,
    });
    assert(!replayAuth.ok && replayAuth.code === 'AUTH_REPLAY',
      `重复 nonce=1 被拒绝（${replayAuth.code}: ${replayAuth.reason}）`);

    const daily = verifyAuthorization({
      mandate: authority.mandate,
      intent,
      signature: intentSignature,
      recipient: merchant.address,
      nonceHighWater: 0,
      dailySpent: BigInt(MANDATE_MAX_DAILY) - 1000n,
    });
    assert(!daily.ok && daily.code === 'AUTH_OVER_LIMIT',
      `日限额超额被拒绝（${daily.code}: ${daily.reason}）`);

    const wrongRecipientIntent = { ...intent, recipient: guardrailSigner.address.toLowerCase() };
    const wrongRecipientSig = signIntentDigest(
      hashIntentDigest(wrongRecipientIntent, {
        chainId: mandate.chainId,
        verifyingContract: mandate.account,
      }),
      agent.privateKey
    );
    const wrongRecipient = verifyAuthorization({
      mandate: authority.mandate,
      intent: wrongRecipientIntent,
      signature: wrongRecipientSig,
      recipient: merchant.address,
      nonceHighWater: 0,
      dailySpent: 0n,
    });
    assert(!wrongRecipient.ok && wrongRecipient.code === 'AUTH_SCOPE_MISMATCH',
      `收款方被篡改的 intent 被拒绝（${wrongRecipient.code}）`);

    // ── 10. 负例：AP2 证据层（跨授权复用 / 篡改 / 未绑定）────────────────
    console.log('\n── 8. AP2 证据层负例 ───────────────────────────────────────');
    const wrongAuthority = await builder.verifyCosignature(paymentMandate, {
      snapshot,
      mandateDigest: '0x' + 'ff'.repeat(32),
    });
    assert(!wrongAuthority.ok && wrongAuthority.errors.some((e) => /different authority/.test(e)),
      `AP2 mandate 绑定到其他 Spend Mandate 时被拒绝（${wrongAuthority.errors.join('; ')}）`);

    const tamperedAp2 = JSON.parse(JSON.stringify(paymentMandate));
    tamperedAp2.payment_mandate.payment_details.total = '999999';
    const tamperedAp2Verdict = await builder.verifyCosignature(tamperedAp2, {
      snapshot,
      mandateDigest: digest,
    });
    assert(!tamperedAp2Verdict.ok &&
      tamperedAp2Verdict.errors.some((e) => /payload hash mismatch/.test(e)),
      `篡改 AP2 payment_details.total 后联签失效（${tamperedAp2Verdict.errors.join('; ')}）`);

    // 不带 mandateDigest 生成的 AP2 mandate：无法证明护栏决策本身被授权
    const unboundMandate = await builder.toPaymentMandate(snapshot, {
      paymentMandateId: 'ap2-x402-unbound',
      paymentMethod: 'x402',
    });
    const unbound = await builder.verifyCosignature(unboundMandate, {
      snapshot,
      mandateDigest: digest,
    });
    assert(!unbound.ok && unbound.errors.some((e) => /no mandate digest bound/.test(e)),
      `未绑定 Spend Mandate 摘要的 AP2 证据被拒绝（${unbound.errors.join('; ')}）`);

    const holdSnapshotVerdict = await verifySnapshot(
      { ...snapshot, decision: DECISIONS.HOLD },
      { verify: verifyGuardrailMessage, consumeNonce: false }
    );
    assert(!holdSnapshotVerdict.valid && /not allow/.test(holdSnapshotVerdict.reason),
      `HOLD 快照不能作为可支付授权通过 verifySnapshot（${holdSnapshotVerdict.reason}）`);

    console.log('\n── 9. 汇总 ─────────────────────────────────────────────────');
    console.log(`  商户校验次数: ${resource.state.verificationAttempts} · 拒绝次数: ${resource.state.rejectedAttempts}`);
    console.log(`  Spend Mandate digest : ${digest}`);
    console.log(`  AP2 payment_mandate_id: ${paymentMandate.payment_mandate.payment_mandate_id}`);
    console.log(`  AP2 snapshot_hash    : ${paymentMandate.aegis.snapshot_hash}`);
    console.log(`  模拟 x402 结算交易   : ${settlement.transaction}`);
    console.log('\n═══════════ AP2 × x402 INTEROP PASS ═════════════');
  } finally {
    await resource.close();
  }
}

main().catch((err) => {
  console.error('\n[ERROR]', err?.message || err);
  process.exit(1);
});
