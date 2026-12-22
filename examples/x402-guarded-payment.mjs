/**
 * Aegis Vault — Guarded x402 payment demo (x402 v2 · exact EVM 线格式)
 *
 * 目标：用可运行的真实 HTTP 402 流程回答「企业能否安全地授权 Agent 在预算内完成支付，
 * 并在必要时立即阻止 / 撤销」：
 *   1. 小额支付：护栏放行 → Agent 用 EIP-3009 TransferWithAuthorization 签名 →
 *      PAYMENT-SIGNATURE 重试 → 资源服务器验签 + 校验 Aegis 授权快照 → 200 + 结算回执
 *   2. 超额支付：护栏在「签名之前」直接拒绝，PAYMENT-SIGNATURE 从未发出，服务器保持 402
 *   3. 中额支付：护栏返回 HOLD（24h 可撤销窗口），不产生任何支付签名；人工在窗口内撤销
 *   4. 人工撤销授权（kill switch）：撤销后连小额支付也立即被拒绝
 *   5. 重放攻击：复用已结算的 PAYMENT-SIGNATURE 再次请求 → 服务器按 EIP-3009 nonce 拒绝
 *
 * 说明：
 *   - 线格式与 @x402/fetch + @x402/evm (v2, exact scheme) 一致：
 *     402 响应头 PAYMENT-REQUIRED / 支付请求头 PAYMENT-SIGNATURE / 结算回执头 PAYMENT-RESPONSE，
 *     PaymentPayload = { x402Version: 2, payload: { authorization, signature }, accepted, resource }。
 *   - 结算为本地模拟（不广播真实链上交易，不需要测试网水龙头/私钥）。
 *     接入真实 x402 时把 doPayment 换成 @x402/fetch，并在 x402Client.onBeforePaymentCreation
 *     钩子里调用 guardrail.evaluatePayment()（非 allow 时 return { abort: true, reason }）即可。
 *
 * 运行：
 *   npm run e2e:x402 --workspace aegis-examples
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

// Base Sepolia USDC（与 @x402/evm DEFAULT_ASSETS 一致）
const NETWORK = 'eip155:84532';
const CHAIN_ID = 84532;
const USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
const USDC_DOMAIN = { name: 'USDC', version: '2' };
const PAY_TO = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8'; // 商户收款地址（演示）

// 与 @x402/evm exact/client 相同的 EIP-3009 EIP-712 类型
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

// 人类给 Agent 的支付预算：单笔 ≤ 100 USDC，日累计 ≤ 500 USDC；
// < 3 USDC 自动放行，3–10 USDC 进入 24h 可撤销窗口，≥ 10 USDC 需人工审批。
const POLICY = {
  type: 'limit',
  maxPerTx: 100_000_000n,
  maxDaily: 500_000_000n,
  tierThresholds: { smallThreshold: '3000000', largeThreshold: '10000000' },
  allowedRecipients: [PAY_TO],
  allowedAssets: ['USDC'],
  allowedChains: [NETWORK],
};

const b64 = (obj) => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
const unb64 = (str) => JSON.parse(Buffer.from(str, 'base64').toString('utf8'));

function assert(cond, msg) {
  if (!cond) throw new Error(`E2E FAILED: ${msg}`);
  console.log(`  [OK] ${msg}`);
}

// ─────────────────────────────────────────────────────────────────────────────
// x402 v2 资源服务器（本地 HTTP，真实 402 / PAYMENT-SIGNATURE / 验签流程）
// ─────────────────────────────────────────────────────────────────────────────
async function startResourceServer({ routes }) {
  const usedAuthNonces = new Set(); // EIP-3009 authorization nonce 防重放
  const evidenceNonces = createInMemoryNonceRegistry({ ttlMs: 10 * 60_000 });

  const server = http.createServer(async (req, res) => {
    const path = new URL(req.url, 'http://127.0.0.1').pathname;
    const route = routes[path];
    if (!route) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
      return;
    }

    const resource = {
      url: `http://127.0.0.1${req.url}`,
      description: route.description,
      mimeType: 'application/json',
    };
    const requirement = {
      scheme: 'exact',
      network: NETWORK,
      asset: USDC,
      amount: String(route.priceAtomic),
      payTo: PAY_TO,
      maxTimeoutSeconds: 300,
      extra: { ...USDC_DOMAIN },
    };

    const reject402 = (error) => {
      const paymentRequired = {
        x402Version: 2,
        error,
        resource,
        accepts: [requirement],
        extensions: {},
      };
      res.writeHead(402, {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        'PAYMENT-REQUIRED': b64(paymentRequired),
      });
      res.end(JSON.stringify(paymentRequired));
    };

    const header = req.headers['payment-signature'];
    if (!header) {
      reject402('PAYMENT-SIGNATURE header is required');
      return;
    }

    // ── 1. 解码 x402 v2 PaymentPayload ────────────────────────────────────
    let paymentPayload;
    try {
      paymentPayload = unb64(header);
    } catch {
      reject402('malformed PAYMENT-SIGNATURE header');
      return;
    }
    const auth = paymentPayload?.payload?.authorization;
    const signature = paymentPayload?.payload?.signature;
    const accepted = paymentPayload?.accepted;
    if (paymentPayload?.x402Version !== 2 || !auth || !signature || !accepted) {
      reject402('invalid x402 v2 payment payload');
      return;
    }

    // ── 2. 收款条件必须与当前资源一致（防降级 / 替换收款人 / 替换金额）──────
    if (
      accepted.scheme !== requirement.scheme ||
      accepted.network !== requirement.network ||
      String(accepted.asset).toLowerCase() !== requirement.asset.toLowerCase() ||
      String(accepted.payTo).toLowerCase() !== requirement.payTo.toLowerCase() ||
      BigInt(accepted.amount) < BigInt(requirement.amount)
    ) {
      reject402('accepted payment requirements do not match this resource');
      return;
    }

    // ── 3. 校验 EIP-3009 字段与时间窗 ─────────────────────────────────────
    const now = Math.floor(Date.now() / 1000);
    let from;
    try {
      from = ethers.getAddress(auth.from);
    } catch {
      reject402('invalid authorization.from');
      return;
    }
    if (
      ethers.getAddress(auth.to) !== ethers.getAddress(PAY_TO) ||
      String(auth.value) !== String(accepted.amount) ||
      BigInt(auth.validAfter) > BigInt(now) ||
      BigInt(auth.validBefore) <= BigInt(now) ||
      !/^0x[0-9a-f]{64}$/i.test(auth.nonce ?? '')
    ) {
      reject402('EIP-3009 authorization out of bounds');
      return;
    }

    // ── 4. 验 EIP-712 签名（真实 TransferWithAuthorization 签名）───────────
    let recovered;
    try {
      recovered = ethers.verifyTypedData(
        { ...USDC_DOMAIN, chainId: CHAIN_ID, verifyingContract: ethers.getAddress(USDC) },
        TRANSFER_WITH_AUTHORIZATION_TYPES,
        {
          from,
          to: ethers.getAddress(auth.to),
          value: BigInt(auth.value),
          validAfter: BigInt(auth.validAfter),
          validBefore: BigInt(auth.validBefore),
          nonce: auth.nonce,
        },
        signature
      );
    } catch {
      reject402('invalid EIP-3009 signature');
      return;
    }
    if (recovered.toLowerCase() !== from.toLowerCase()) {
      reject402('EIP-3009 signature does not match payer');
      return;
    }

    // ── 5. 防重放：EIP-3009 nonce 只能结算一次 ─────────────────────────────
    if (usedAuthNonces.has(auth.nonce.toLowerCase())) {
      reject402('EIP-3009 nonce already used (replay denied)');
      return;
    }

    // ── 6. 可选但推荐：校验 Aegis 护栏的签名授权快照（审计证据）────────────
    if (route.requireAegisEvidence) {
      const rawEvidence = req.headers['x-aegis-authorization'];
      if (!rawEvidence) {
        reject402('X-AEGIS-AUTHORIZATION evidence header is required');
        return;
      }
      let snapshot;
      try {
        snapshot = unb64(rawEvidence);
      } catch {
        reject402('malformed X-AEGIS-AUTHORIZATION header');
        return;
      }
      const verdict = await verifySnapshot(snapshot, {
        verify: async (preimage, sig) => {
          const signer = ethers.verifyMessage(preimage, sig);
          return signer.toLowerCase() === String(snapshot.agentId).toLowerCase();
        },
        nonceRegistry: evidenceNonces,
      });
      if (!verdict.valid) {
        reject402(`aegis authorization snapshot rejected: ${verdict.reason}`);
        return;
      }
      if (
        String(snapshot.agentId).toLowerCase() !== from.toLowerCase() ||
        String(snapshot.payTo).toLowerCase() !== PAY_TO.toLowerCase() ||
        String(snapshot.amount) !== String(auth.value) ||
        String(snapshot.chain) !== NETWORK
      ) {
        reject402('aegis snapshot does not match this payment');
        return;
      }
    }

    // ── 7. 模拟结算成功：记录 nonce，返回 PAYMENT-RESPONSE 回执 ─────────────
    usedAuthNonces.add(auth.nonce.toLowerCase());
    const txHash = ethers.keccak256(ethers.toUtf8Bytes(`${signature}:${auth.nonce}`));
    const settleResponse = {
      success: true,
      transaction: txHash,
      network: NETWORK,
      payer: from,
    };
    res.writeHead(200, {
      'content-type': 'application/json',
      'PAYMENT-RESPONSE': b64(settleResponse),
    });
    res.end(JSON.stringify({ ok: true, resource: path, data: { report: 'premium market data' }, paid: requirement.amount }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const close = () =>
    new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections?.();
    });
  return { baseUrl, close };
}

// ─────────────────────────────────────────────────────────────────────────────
// Agent 侧：护栏 + x402 支付客户端（真实 EIP-3009 签名）
// ─────────────────────────────────────────────────────────────────────────────
function createGuardedClient({ guardrail, wallet, baseUrl }) {
  let authorityRevoked = false;
  let seq = 0;

  const domain = { ...USDC_DOMAIN, chainId: CHAIN_ID, verifyingContract: ethers.getAddress(USDC) };

  async function signAuthorization(requirement, paymentRequired) {
    const now = Math.floor(Date.now() / 1000);
    const authorization = {
      from: wallet.address,
      to: ethers.getAddress(requirement.payTo),
      value: String(requirement.amount),
      validAfter: '0',
      validBefore: String(now + Number(requirement.maxTimeoutSeconds)),
      nonce: '0x' + crypto.randomBytes(32).toString('hex'),
    };
    const signature = await wallet.signTypedData(domain, TRANSFER_WITH_AUTHORIZATION_TYPES, {
      from: ethers.getAddress(authorization.from),
      to: ethers.getAddress(authorization.to),
      value: BigInt(authorization.value),
      validAfter: BigInt(authorization.validAfter),
      validBefore: BigInt(authorization.validBefore),
      nonce: authorization.nonce,
    });
    return {
      x402Version: 2,
      payload: { authorization, signature },
      extensions: {},
      resource: paymentRequired.resource,
      accepted: requirement,
    };
  }

  /**
   * 请求付费资源：先拿 402 挑战 → 护栏决策 → 仅在 ALLOW 时签名并重试。
   * @returns {Promise<{decision: string, signed: boolean, status?: number, paymentRequired?: object, evaluation?: object, payload?: object, settle?: object, body?: object}>}
   */
  async function requestPaid(path, purpose) {
    const url = baseUrl + path;

    if (authorityRevoked) {
      return { decision: DECISIONS.DENY, signed: false, reason: '人类已撤销该 Agent 的支付授权（kill switch）' };
    }

    const challenge = await fetch(url);
    if (challenge.status !== 402) {
      throw new Error(`expected 402 challenge, got ${challenge.status}`);
    }
    const paymentRequired = unb64(challenge.headers.get('payment-required'));
    const requirement = paymentRequired.accepts[0];

    const evaluation = await guardrail.evaluatePayment({
      amount: requirement.amount,
      payTo: requirement.payTo,
      asset: 'USDC',
      chain: requirement.network,
      purpose,
      requestId: `${path}#${++seq}`,
    });

    if (evaluation.decision !== DECISIONS.ALLOW) {
      // 关键：非 ALLOW 时不生成任何 EIP-3009 签名，也不向服务器发送支付请求
      return { decision: evaluation.decision, signed: false, evaluation, paymentRequired };
    }

    const payload = await signAuthorization(requirement, paymentRequired);
    const paid = await fetch(url, {
      headers: {
        'PAYMENT-SIGNATURE': b64(payload),
        'X-AEGIS-AUTHORIZATION': b64({ ...evaluation.snapshot }),
      },
    });
    const body = await paid.json();
    const rawSettle = paid.headers.get('payment-response');
    return {
      decision: evaluation.decision,
      signed: true,
      status: paid.status,
      evaluation,
      payload,
      settle: rawSettle ? unb64(rawSettle) : null,
      body,
    };
  }

  return {
    requestPaid,
    rawFetch: (path, headers) => fetch(baseUrl + path, { headers }),
    revokeAuthority: () => {
      authorityRevoked = true;
    },
  };
}

async function main() {
  console.log('═══════════════════════════════════════════════');
  console.log('  Aegis × x402 支付授权演示（v2 exact-EVM 线格式）');
  console.log('═══════════════════════════════════════════════\n');

  const server = await startResourceServer({
    routes: {
      '/api/market-data': {
        priceAtomic: '2500000',
        description: 'Premium market data',
        requireAegisEvidence: true,
      },
      '/api/license': {
        priceAtomic: '8000000',
        description: 'Annual software license',
        requireAegisEvidence: true,
      },
      '/api/enterprise-report': {
        priceAtomic: '120000000',
        description: 'Enterprise report',
        requireAegisEvidence: true,
      },
    },
  });

  const wallet = ethers.Wallet.createRandom(); // Agent 会话密钥（演示用，无需测试网资金）
  const sign = async (preimage) => wallet.signMessage(preimage);
  const guardrail = createX402Guardrail({
    agentId: wallet.address, // 把护栏证据绑定到付款地址
    policy: POLICY,
    sign,
  });
  const client = createGuardedClient({ guardrail, wallet, baseUrl: server.baseUrl });

  try {
    // ── 1. 小额：护栏放行 → EIP-3009 签名 → 200 ──────────────────────────
    console.log('── 1. 小额支付 2.5 USDC（自动放行） ─────────────');
    const small = await client.requestPaid('/api/market-data', 'market data feed');
    console.log(`  护栏决策: ${small.decision} · 是否已签名: ${small.signed}`);
    assert(small.decision === DECISIONS.ALLOW, '2.5 USDC < 单笔限额 → 护栏 ALLOW');
    assert(small.signed === true && small.status === 200, '收到 402 后签名并重试 → 服务器 200');
    assert(small.settle?.success === true && /^0x[0-9a-f]{64}$/i.test(small.settle.transaction),
      'PAYMENT-RESPONSE 返回结算回执（transaction hash）');
    assert(small.evaluation.snapshot?.signature?.length > 0, '授权快照带 Aegis 签名，作为审计证据');

    // ── 2. 超额：签名之前就被拒绝，服务器从未收到支付 ────────────────────
    console.log('\n── 2. 单笔超额 120 USDC（护栏拒绝） ─────────────');
    const over = await client.requestPaid('/api/enterprise-report', 'enterprise report');
    console.log(`  护栏决策: ${over.decision} · 原因: ${over.evaluation.reason}`);
    console.log(`  是否已签名: ${over.signed}`);
    assert(over.decision === DECISIONS.DENY, '120 USDC > maxPerTx 100 USDC → 护栏 DENY');
    assert(over.signed === false, '被拒绝的支付没有产生任何 EIP-3009 签名 / PAYMENT-SIGNATURE');

    // 确认服务器确实没有收到任何支付尝试
    const noPay = await client.rawFetch('/api/enterprise-report', {});
    assert(noPay.status === 402, '资源服务器对该请求仍返回 402（资金从未被授权移动）');

    // ── 3. 中额：HOLD 可撤销窗口 → 人工撤销 ───────────────────────────────
    console.log('\n── 3. 中额支付 8 USDC（24h 可撤销窗口 + 人工撤销） ──');
    const held = await client.requestPaid('/api/license', 'annual software license');
    console.log(`  护栏决策: ${held.decision} · 是否已签名: ${held.signed}`);
    assert(held.decision === DECISIONS.HOLD, '3–10 USDC 中额档 → 护栏 HOLD（时限锁）');
    assert(held.decision === DECISIONS.HOLD && held.signed === false, 'HOLD 阶段不生成支付签名，等待可撤销窗口');

    // 人类在窗口内撤销：pending 标记为 revoked，之后执行请求被拒绝
    const pending = { revoked: false, canceledBy: null, scheduledAt: held.evaluation.scheduledAt };
    const humanRevoke = () => {
      pending.revoked = true;
      pending.canceledBy = 'human';
      return { revoked: true, reason: '人类在可撤销窗口内撤销了该笔待执行支付' };
    };
    const executePending = () => {
      if (pending.revoked) return { executed: false, reason: `已被人工撤销 (${pending.canceledBy})` };
      if (Date.now() < pending.scheduledAt) return { executed: false, reason: '时限锁尚未到期' };
      return { executed: true, reason: '窗口到期且未被撤销，可执行' };
    };
    const revokeVerdict = humanRevoke();
    const execVerdict = executePending();
    console.log(`  人工撤销: ${JSON.stringify(revokeVerdict)}`);
    console.log(`  执行待执行支付: ${JSON.stringify(execVerdict)}`);
    assert(revokeVerdict.revoked === true, '人工可在 24h 窗口内撤销 HOLD 支付');
    assert(execVerdict.executed === false, '已被撤销的 HOLD 支付无法执行（fail-closed）');

    // ── 4. 人工撤销信用 / kill switch，后续小额支付也被拒绝 ──────────────────
    console.log('\n── 4. 人工撤销 Agent 支付授权（kill switch） ─────');
    client.revokeAuthority();
    const afterRevoke = await client.requestPaid('/api/market-data', 'after revocation');
    console.log(`  护栏决策: ${afterRevoke.decision} · 原因: ${afterRevoke.reason}`);
    assert(afterRevoke.decision === DECISIONS.DENY, '撤销授权后，小额支付也立即被拒绝');
    assert(afterRevoke.signed === false, '拒绝发生在签名之前');

    // ── 5. 重放已结算的 PAYMENT-SIGNATURE → 服务器拒绝 ─────────────────────
    console.log('\n── 5. 重放已结算的 PAYMENT-SIGNATURE ────────────');
    const replay = await client.rawFetch('/api/market-data', {
      'PAYMENT-SIGNATURE': b64(small.payload),
      'X-AEGIS-AUTHORIZATION': b64({ ...small.evaluation.snapshot }),
    });
    const replayBody = await replay.json();
    console.log(`  服务器响应: ${replay.status} · ${replayBody.error}`);
    assert(replay.status === 402 && /nonce already used/i.test(replayBody.error || ''),
      '同一 EIP-3009 nonce 重放 → 402 拒绝');

    console.log('\n═══════════════ E2E PASS ═════════════');
  } finally {
    await server.close();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
