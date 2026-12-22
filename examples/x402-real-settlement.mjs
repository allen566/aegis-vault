/**
 * Aegis Vault — x402 官方 SDK 联调 + Base Sepolia 真实 USDC 结算
 *
 * 目标：用官方 @x402/fetch + @x402/evm + @x402/express + @x402/core 与公共
 * facilitator（默认 https://x402.org/facilitator）完成一笔 Base Sepolia 真实结算，
 * 并把 Aegis 护栏接入官方客户端的支付创建前钩子（onBeforePaymentCreation）：
 *
 *   1. 超额支付：护栏 DENY → 官方 SDK 在创建支付载荷前 abort → 不产生 PAYMENT-SIGNATURE，
 *      服务器保持 402（无需测试网资金，可先行验证联调链路）
 *   2. 小额支付：护栏 ALLOW → 官方 SDK 生成 EIP-3009 授权 → facilitator verify + settle
 *      → server 返回 200 + PAYMENT-RESPONSE（含真实链上交易哈希）
 *   3. 链上核验：读取交易回执，确认 USDC Transfer 事件（from=付款人, to=商户, value=0.01 USDC）
 *      以及双方 USDC 余额变化
 *   4. 全链路授权证据：付费请求携带 Spend Mandate + Payment Authorization + Aegis 快照 +
 *      AP2 Payment Mandate，服务端在 facilitator verify/settle 之前按顺序完成校验
 *
 * 用法：
 *   npm run e2e:x402-live --workspace aegis-examples -- --new-wallet
 *     → 生成 .secrets/x402-payer.json 并打印付款地址（仅地址，不打印私钥）
 *   # 给该地址充值少量 Base Sepolia USDC（例如 0.05 USDC）后：
 *   npm run e2e:x402-live --workspace aegis-examples
 *
 * 环境变量：
 *   PAYER_PRIVATE_KEY     付款人私钥（优先；也可用 EVM_PRIVATE_KEY）
 *   X402_PAYER_KEY_FILE   私钥 JSON 文件路径（默认 .secrets/x402-payer.json）
 *   BASE_SEPOLIA_RPC_URL  Base Sepolia RPC（默认 https://sepolia.base.org）
 *   X402_FACILITATOR_URL  facilitator 地址（默认 https://x402.org/facilitator）
 *   PAY_TO                商户收款地址（可选，默认演示商户地址）
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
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
import {
  wrapFetchWithPayment,
  x402Client,
  decodePaymentResponseHeader,
} from '@x402/fetch';
import { ExactEvmScheme as ExactEvmClientScheme } from '@x402/evm/exact/client';
import { ExactEvmScheme as ExactEvmServerScheme } from '@x402/evm/exact/server';
import { paymentMiddleware, x402ResourceServer } from '@x402/express';
import { HTTPFacilitatorClient } from '@x402/core/server';
import { decodePaymentRequiredHeader } from '@x402/core/http';
import { createPublicClient, http as viemHttp, parseAbi, getAddress } from 'viem';
import { baseSepolia } from 'viem/chains';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DEFAULT_KEY_FILE = path.join(REPO_ROOT, '.secrets', 'x402-payer.json');

const NETWORK = 'eip155:84532'; // Base Sepolia
const USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e'; // Base Sepolia USDC (6 decimals)
const USDC_ABI = parseAbi(['function balanceOf(address) view returns (uint256)']);
const TRANSFER_TOPIC = ethers.id('Transfer(address,address,uint256)').toLowerCase();

const RPC_URL = process.env.BASE_SEPOLIA_RPC_URL || 'https://sepolia.base.org';
const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || 'https://x402.org/facilitator';
const PAY_TO = getAddress(process.env.PAY_TO || '0x70997970C51812dc3A010C7d01b50e0d17dc79C8');

// 官方 ExactEvmScheme 会按 Base Sepolia 默认 USDC（6 位小数）把美元价格转成 atomic amount
const PRICE_SMALL_USD = '$0.01'; // 10_000 atomic units
const PRICE_OVER_USD = '$0.50'; // 500_000 atomic units
const PRICE_SMALL_ATOMIC = 10_000n;
const PRICE_OVER_ATOMIC = 500_000n;

// 人类给该 Agent 的预算：单笔 ≤ 0.10 USDC，日累计 ≤ 0.50 USDC；
// < 0.05 USDC 自动放行，0.05–0.10 USDC 进入可撤销窗口，≥ 0.10 USDC 需人工审批。
const POLICY = {
  type: 'limit',
  maxPerTx: '100000', // 0.10 USDC
  maxDaily: '500000', // 0.50 USDC
  tierThresholds: { smallThreshold: '50000', largeThreshold: '100000' },
  allowedRecipients: [PAY_TO],
  allowedAssets: ['USDC'],
  allowedChains: [NETWORK],
};

// 演示用 SmartAccount 占位地址（mandate.account / EIP-712 verifyingContract）
const SMART_ACCOUNT = '0x' + '22'.repeat(20);
const SESSION_ID = ethers.hexlify(ethers.randomBytes(32));
const AGENT_ID = 'live-x402-agent';

const b64 = (value) => Buffer.from(JSON.stringify(value), 'utf8').toString('base64');
const b64Text = (value) => Buffer.from(String(value), 'utf8').toString('base64');
const unb64Text = (value) => {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(normalized, 'base64').toString('utf8');
};
const unb64 = (value) => JSON.parse(unb64Text(value));

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERT FAILED: ${msg}`);
  console.log(`  [OK] ${msg}`);
}

function createOrShowWallet() {
  if (!fs.existsSync(DEFAULT_KEY_FILE)) {
    const privateKey = generatePrivateKey();
    const account = privateKeyToAccount(privateKey);
    fs.mkdirSync(path.dirname(DEFAULT_KEY_FILE), { recursive: true });
    fs.writeFileSync(
      DEFAULT_KEY_FILE,
      JSON.stringify({ address: account.address, privateKey }, null, 2) + '\n',
      'utf8'
    );
    console.log('═══════════════════════════════════════════════');
    console.log('  已生成 Base Sepolia 联调付款钱包');
    console.log('═══════════════════════════════════════════════');
    console.log(`付款地址: ${account.address}`);
    console.log(`私钥文件: ${DEFAULT_KEY_FILE}（已加入 .gitignore，请不要提交或外发）`);
  } else {
    const { address } = JSON.parse(fs.readFileSync(DEFAULT_KEY_FILE, 'utf8'));
    console.log(`付款钱包已存在: ${address}`);
    console.log(`私钥文件: ${DEFAULT_KEY_FILE}`);
  }
  console.log('\n下一步：');
  console.log('  1. 通过 Circle 水龙头（https://faucet.circle.com，网络选 Base Sepolia）');
  console.log('     或 Coinbase CDP 水龙头，为该地址充值至少 0.01 USDC（建议 0.05 USDC）。');
  console.log('  2. 重新运行：npm run e2e:x402-live --workspace aegis-examples');
}

function loadPayerAccount() {
  let privateKey = process.env.PAYER_PRIVATE_KEY || process.env.EVM_PRIVATE_KEY || '';
  if (!privateKey) {
    const keyFile = process.env.X402_PAYER_KEY_FILE || DEFAULT_KEY_FILE;
    if (fs.existsSync(keyFile)) {
      const saved = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
      privateKey = saved.privateKey || saved.private_key || '';
    }
  }
  if (!privateKey) {
    throw new Error(
      '未找到付款人私钥：请设置 PAYER_PRIVATE_KEY 环境变量，或先运行 ' +
        '`npm run e2e:x402-live --workspace aegis-examples -- --new-wallet` 生成 .secrets/x402-payer.json'
    );
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error('付款人私钥格式无效（需要 0x + 64 位十六进制）');
  }
  return { account: privateKeyToAccount(privateKey), privateKey };
}

async function startPaidResourceServer({ ownerAddress, verifyGuardrailMessage }) {
  const stats = {
    paymentSignatureRequests: 0,
    evidenceRejected: 0,
    evidenceAccepted: 0,
    ap2Verified: 0,
  };
  const evidenceNonces = createInMemoryNonceRegistry({ ttlMs: 10 * 60_000 });
  const mandateState = { nonceHighWater: 0, dailySpent: 0n };
  const ap2Verifier = createAp2MandateBuilder({
    sign: async () => {
      throw new Error('server verifier does not co-sign');
    },
    verify: verifyGuardrailMessage,
  });

  const facilitatorClient = new HTTPFacilitatorClient({ url: FACILITATOR_URL });
  const resourceServer = new x402ResourceServer(facilitatorClient).register(
    NETWORK,
    new ExactEvmServerScheme()
  );

  const routes = {
    'GET /api/paid-data': {
      accepts: [{ scheme: 'exact', price: PRICE_SMALL_USD, network: NETWORK, payTo: PAY_TO }],
      description: 'Premium market data (Base Sepolia USDC)',
      mimeType: 'application/json',
    },
    'GET /api/enterprise-report': {
      accepts: [{ scheme: 'exact', price: PRICE_OVER_USD, network: NETWORK, payTo: PAY_TO }],
      description: 'Enterprise report (Base Sepolia USDC)',
      mimeType: 'application/json',
    },
  };

  const app = express();
  app.disable('x-powered-by');

  // ── 结算前证据闸门：PAYMENT-SIGNATURE 存在时按顺序校验完整授权链 ────────────
  // Spend Mandate → Aegis 快照 → Payment Authorization → AP2 联签 → x402 载荷绑定。
  // 任一环节失败都在 facilitator verify/settle 之前直接 402，避免已上链才发现授权不合规。
  app.use(async (req, res, next) => {
    const paymentHeader = req.headers['payment-signature'] || req.headers['x-payment'];
    if (!paymentHeader) return next();
    stats.paymentSignatureRequests += 1;

    const reject = (code, error) => {
      stats.evidenceRejected += 1;
      res.status(402).json({ code, error });
    };

    const rawEvidence = req.headers['x-aegis-authorization'];
    if (!rawEvidence) return reject('EVIDENCE_MISSING', 'X-AEGIS-AUTHORIZATION evidence header is required');

    let snapshot;
    let paymentPayload;
    let mandateRaw;
    let intent;
    let paymentMandate;
    try {
      snapshot = unb64(rawEvidence);
      paymentPayload = unb64(paymentHeader);
      mandateRaw = unb64Text(req.headers['x-aegis-mandate']);
      intent = unb64(req.headers['x-aegis-intent']);
      paymentMandate = unb64(req.headers['x-aegis-ap2-mandate']);
    } catch {
      return reject('EVIDENCE_MALFORMED', 'missing/malformed Aegis or AP2 evidence headers');
    }
    const mandateSignature = req.headers['x-aegis-mandate-sig'];
    const intentSignature = req.headers['x-aegis-intent-sig'];
    if (!mandateSignature || !intentSignature) {
      return reject('EVIDENCE_MISSING', 'missing mandate or intent signature headers');
    }

    const auth = paymentPayload?.payload?.authorization;
    const accepted = paymentPayload?.accepted;
    if (paymentPayload?.x402Version !== 2 || !auth || !accepted) {
      return reject('PAYMENT_MALFORMED', 'invalid x402 v2 payment payload');
    }

    // 1. Spend Mandate（owner 签发）
    const authority = verifyMandate(mandateRaw, {
      signature: mandateSignature,
      owner: ownerAddress,
      now: Date.now(),
      chainId: 84532,
      acceptedAssets: [USDC],
    });
    if (!authority.ok) return reject(authority.code, `spend mandate rejected: ${authority.reason}`);

    // 2. Aegis 授权快照（guardrail 签名 + 防重放 nonce）
    const verdict = await verifySnapshot(snapshot, {
      verify: verifyGuardrailMessage,
      nonceRegistry: evidenceNonces,
    });
    if (!verdict.valid) return reject('SNAPSHOT_REJECTED', `aegis authorization snapshot rejected: ${verdict.reason}`);

    // 3. Payment Authorization（agent 签发 + 限额/作用域/重放）
    const authorization = verifyAuthorization({
      mandate: authority.mandate,
      intent,
      signature: intentSignature,
      recipient: PAY_TO,
      nonceHighWater: mandateState.nonceHighWater,
      dailySpent: mandateState.dailySpent,
    });
    if (!authorization.ok) {
      return reject(authorization.code, `payment authorization rejected: ${authorization.reason}`);
    }

    // 4. AP2 Payment Mandate 联签校验（必须绑定本次 Spend Mandate 摘要）
    const ap2Verdict = await ap2Verifier.verifyCosignature(paymentMandate, {
      snapshot,
      mandateDigest: authority.digest,
    });
    if (!ap2Verdict.ok) return reject('AP2_COSIGNATURE_REJECTED', ap2Verdict.errors.join('; '));

    // 5. 四方一致性：快照 / AP2 / intent / x402 收款条件必须完全一致
    const details = paymentMandate.payment_mandate?.payment_details;
    const bound =
      snapshot.decision === DECISIONS.ALLOW &&
      snapshot.agentId === authority.mandate.agentId &&
      snapshot.chain === NETWORK &&
      snapshot.asset === 'USDC' &&
      String(snapshot.amount) === String(auth.value) &&
      String(snapshot.payTo).toLowerCase() === String(auth.to).toLowerCase() &&
      String(auth.from).toLowerCase() === authority.mandate.agentKey.toLowerCase() &&
      String(auth.to).toLowerCase() === PAY_TO.toLowerCase() &&
      String(auth.value) === String(accepted.amount) &&
      String(accepted.payTo).toLowerCase() === PAY_TO.toLowerCase() &&
      accepted.network === NETWORK &&
      String(intent.amount) === String(auth.value) &&
      String(intent.recipient).toLowerCase() === PAY_TO.toLowerCase() &&
      intent.sessionId === authority.mandate.sessionId &&
      paymentMandate.aegis?.mandate_digest === authority.digest &&
      String(details?.total) === String(auth.value) &&
      details?.currency === 'USDC' &&
      String(details?.recipient).toLowerCase() === PAY_TO.toLowerCase() &&
      details?.chain === NETWORK &&
      paymentMandate.payment_mandate?.payment_method === 'x402';
    if (!bound) {
      return reject('AP2_BINDING_MISMATCH', 'Aegis/AP2 evidence does not match this x402 payment');
    }

    // 全部通过后才消费授权状态（fail-closed：即使后续结算失败，也不会放行重复 nonce）
    mandateState.nonceHighWater = Number(intent.nonce);
    mandateState.dailySpent += BigInt(intent.amount);
    stats.ap2Verified += 1;
    stats.evidenceAccepted += 1;
    req.aegisSnapshot = snapshot;
    req.aegisEvidence = {
      mandateDigest: authority.digest,
      intentNonce: intent.nonce,
      ap2SnapshotHash: paymentMandate.aegis.snapshot_hash,
    };
    next();
  });

  app.use(paymentMiddleware(routes, resourceServer));

  app.get('/api/paid-data', (req, res) => {
    res.json({
      ok: true,
      data: { report: 'premium market data' },
      aegis: {
        decision: req.aegisSnapshot?.decision,
        tier: req.aegisSnapshot?.tier,
        snapshotNonce: req.aegisSnapshot?.nonce,
        mandateDigest: req.aegisEvidence?.mandateDigest,
        ap2SnapshotHash: req.aegisEvidence?.ap2SnapshotHash,
        intentNonce: req.aegisEvidence?.intentNonce,
      },
    });
  });
  app.get('/api/enterprise-report', (req, res) => {
    res.json({ ok: true, data: { report: 'enterprise report' } });
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const close = () =>
    new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections?.();
    });
  return { baseUrl, close, stats };
}

async function main() {
  console.log('═══════════════════════════════════════════════════════');
  console.log('  Aegis × AP2 × x402 官方 SDK 联调 · Base Sepolia 真实结算');
  console.log('═══════════════════════════════════════════════════════\n');

  const { account, privateKey } = loadPayerAccount();
  const owner = ethers.Wallet.createRandom();
  const guardrailSigner = ethers.Wallet.createRandom();
  const verifyGuardrailMessage = async (preimage, signature) =>
    ethers.verifyMessage(preimage, signature).toLowerCase() === guardrailSigner.address.toLowerCase();

  const publicClient = createPublicClient({ chain: baseSepolia, transport: viemHttp(RPC_URL) });
  const usdcBalanceOf = (address) =>
    publicClient.readContract({ address: USDC, abi: USDC_ABI, functionName: 'balanceOf', args: [address] });

  // ── Owner 签发 Spend Mandate（授权 Agent 在预算内完成 x402 支付）─────────────
  const mandateNow = Date.now();
  const mandate = {
    v: 1,
    account: SMART_ACCOUNT,
    sessionId: SESSION_ID,
    agentId: AGENT_ID,
    agentKey: account.address.toLowerCase(),
    chainId: 84532,
    asset: USDC.toLowerCase(),
    maxPerTx: POLICY.maxPerTx,
    maxDaily: POLICY.maxDaily,
    issuedAt: mandateNow - 5_000,
    expiresAt: mandateNow + 3600_000,
  };
  const canonicalMandate = canonicalizeMandate(mandate);
  const mandateDigestHex = mandateDigest(canonicalMandate);
  const mandateSignature = signIntentDigest(mandateDigestHex, owner.privateKey);

  console.log('── 0. 预检（RPC / facilitator / 账户余额 / Mandate） ───');
  console.log(`  付款 Agent : ${account.address}`);
  console.log(`  Owner      : ${owner.address}`);
  console.log(`  Guardrail  : ${guardrailSigner.address}`);
  console.log(`  商户地址   : ${PAY_TO}`);
  console.log(`  RPC        : ${RPC_URL}`);
  console.log(`  Facilitator: ${FACILITATOR_URL}`);
  console.log(`  Mandate    : maxPerTx=${mandate.maxPerTx} atomic · maxDaily=${mandate.maxDaily} atomic · expiresAt=${new Date(mandate.expiresAt).toISOString()}`);
  console.log(`  mandate_digest: ${mandateDigestHex}`);

  const chainId = await publicClient.getChainId();
  assert(chainId === 84532, `RPC chainId = ${chainId}（Base Sepolia 84532）`);

  const facilitator = new HTTPFacilitatorClient({ url: FACILITATOR_URL });
  const supported = await facilitator.getSupported();
  const hasExactKind = (supported.kinds || []).some(
    (k) => k.x402Version === 2 && k.scheme === 'exact' && k.network === NETWORK
  );
  assert(hasExactKind, `facilitator 支持 x402 v2 exact ${NETWORK}`);

  if (PAY_TO.toLowerCase() === account.address.toLowerCase()) {
    console.log('  [注意] 商户地址与付款人地址相同，将无法通过余额差验证资金流向');
  }

  const server = await startPaidResourceServer({
    ownerAddress: owner.address,
    verifyGuardrailMessage,
  });
  let exitCode = 0;

  try {
    // ── 1. 官方 SDK + 护栏拒绝路径（无需资金） ─────────────────────────────
    console.log('\n── 1. 官方 SDK 联调：超额 0.50 USDC → 护栏拒绝（签名前拦截） ──');
    const guardrail = createX402Guardrail({
      agentId: AGENT_ID,
      policy: POLICY,
      sign: async (preimage) => guardrailSigner.signMessage(preimage),
    });
    const ap2Builder = createAp2MandateBuilder({
      sign: async (preimage) => guardrailSigner.signMessage(preimage),
      verify: verifyGuardrailMessage,
    });

    let lastEvaluation = null;
    let lastAllowSnapshot = null;
    let lastPaymentEvidence = null;
    let lastPaymentPayload = null;
    let intentNonce = 0;

    const client = new x402Client().register(NETWORK, new ExactEvmClientScheme(account));
    client.onBeforePaymentCreation(async ({ selectedRequirements }) => {
      const evaluation = await guardrail.evaluatePayment({
        amount: selectedRequirements.amount,
        payTo: selectedRequirements.payTo,
        asset: 'USDC',
        chain: selectedRequirements.network,
        purpose: 'x402 live settlement with AP2 evidence',
        requestId: `live-${Date.now()}`,
      });
      lastEvaluation = evaluation;
      lastAllowSnapshot = null;
      lastPaymentEvidence = null;
      if (evaluation.decision !== DECISIONS.ALLOW) {
        return { abort: true, reason: evaluation.reason };
      }
      const snapshot = evaluation.snapshot;
      lastAllowSnapshot = snapshot;

      intentNonce += 1;
      const intent = {
        action: 'transfer',
        chain: 'base-sepolia',
        asset: 'USDC',
        amount: Number(selectedRequirements.amount),
        recipient: String(selectedRequirements.payTo).toLowerCase(),
        contract: USDC.toLowerCase(),
        method: 'transfer',
        nonce: intentNonce,
        agentId: AGENT_ID,
        sessionIssuedAt: mandate.issuedAt,
        sessionExpiresAt: mandate.expiresAt,
        sessionId: SESSION_ID,
      };
      const intentDigest = hashIntentDigest(intent, {
        chainId: mandate.chainId,
        verifyingContract: mandate.account,
      });
      const intentSignature = signIntentDigest(intentDigest, privateKey);
      const paymentMandate = await ap2Builder.toPaymentMandate(snapshot, {
        paymentMandateId: snapshot.requestId ?? `live-${Date.now()}`,
        merchantOrigin: server.baseUrl,
        paymentMethod: 'x402',
        mandateDigest: mandateDigestHex,
      });
      lastPaymentEvidence = {
        mandateRaw: canonicalMandate,
        mandateSignature,
        intent,
        intentSignature,
        paymentMandate,
      };
    });
    client.onAfterPaymentCreation(async ({ paymentPayload }) => {
      lastPaymentPayload = paymentPayload;
    });

    // 官方 wrapper 只把 PAYMENT-SIGNATURE 放进重试请求；这里在外层补上 Mandate + AP2 证据头
    const aegisFetch = async (input, init) => {
      const req = new Request(input, init);
      const headers = new Headers(req.headers);
      if (headers.has('PAYMENT-SIGNATURE') || headers.has('X-PAYMENT')) {
        if (!lastAllowSnapshot || !lastPaymentEvidence) {
          throw new Error('missing Aegis/AP2 evidence for payment request');
        }
        headers.set('X-AEGIS-AUTHORIZATION', b64(lastAllowSnapshot));
        headers.set('X-AEGIS-MANDATE', b64Text(lastPaymentEvidence.mandateRaw));
        headers.set('X-AEGIS-MANDATE-SIG', lastPaymentEvidence.mandateSignature);
        headers.set('X-AEGIS-INTENT', b64(lastPaymentEvidence.intent));
        headers.set('X-AEGIS-INTENT-SIG', lastPaymentEvidence.intentSignature);
        headers.set('X-AEGIS-AP2-MANDATE', b64(lastPaymentEvidence.paymentMandate));
      }
      return fetch(new Request(req, { headers }));
    };
    const fetchWithPay = wrapFetchWithPayment(aegisFetch, client);

    const attemptBeforeDeny = server.stats.paymentSignatureRequests;
    let denyError = null;
    try {
      await fetchWithPay(`${server.baseUrl}/api/enterprise-report`);
    } catch (err) {
      denyError = err;
    }
    console.log(`  护栏决策: ${lastEvaluation?.decision} · 原因: ${lastEvaluation?.reason}`);
    console.log(`  SDK 抛出: ${denyError?.message}`);
    assert(lastEvaluation?.decision === DECISIONS.DENY, '0.50 USDC > maxPerTx 0.10 USDC → 护栏 DENY');
    assert(denyError && /Payment creation aborted/i.test(denyError.message),
      '官方 SDK 在创建支付载荷前 abort（未生成 PAYMENT-SIGNATURE）');
    assert(server.stats.paymentSignatureRequests === attemptBeforeDeny,
      '服务器未收到任何带 PAYMENT-SIGNATURE 的请求');

    const rawChallenge = await fetch(`${server.baseUrl}/api/enterprise-report`);
    const requiredHeader = rawChallenge.headers.get('payment-required');
    const paymentRequired = requiredHeader
      ? decodePaymentRequiredHeader(requiredHeader)
      : await rawChallenge.json();
    assert(rawChallenge.status === 402, '未付费请求仍返回 402 挑战（PAYMENT-REQUIRED 头部）');
    const overReq = paymentRequired.accepts?.[0];
    console.log(`  402 收款条件: ${overReq?.amount} atomic · network=${overReq?.network} · scheme=${overReq?.scheme}`);
    assert(overReq && String(overReq.amount) === String(PRICE_OVER_ATOMIC),
      `0.50 USD 被官方 server 转为 ${PRICE_OVER_ATOMIC} atomic USDC`);

    // ── 2. 余额检查：不足则停在这里，等待充值 ───────────────────────────────
    console.log('\n── 2. 余额检查（真实结算需要 Base Sepolia USDC） ─────────');
    const payerUsdcBefore = await usdcBalanceOf(account.address);
    const merchantUsdcBefore = await usdcBalanceOf(PAY_TO);
    console.log(`  付款人 USDC: ${Number(payerUsdcBefore) / 1e6}`);
    console.log(`  商户   USDC: ${Number(merchantUsdcBefore) / 1e6}`);
    if (payerUsdcBefore < PRICE_SMALL_ATOMIC) {
      console.log('\n  [WAITING_FOR_FUNDS] 付款人 Base Sepolia USDC 余额不足，无法执行真实结算。');
      console.log('  请给以下地址充值至少 0.01 USDC（建议 0.05 USDC）：');
      console.log(`  ${account.address}`);
      console.log('  Circle 水龙头: https://faucet.circle.com （网络选择 Base Sepolia）');
      console.log('  充值完成后重新运行: npm run e2e:x402-live --workspace aegis-examples');
      process.exitCode = 2;
      return;
    }

    // ── 3. 小额支付：护栏放行 → 官方 SDK → facilitator verify + settle ─────
    console.log('\n── 3. 小额支付 0.01 USDC → 真实链上结算 ─────────────');
    const attemptsBeforePay = server.stats.paymentSignatureRequests;
    const paidRes = await fetchWithPay(`${server.baseUrl}/api/paid-data`);
    const paidBody = await paidRes.json().catch(() => null);
    const settleHeader = paidRes.headers.get('payment-response');
    const settle = settleHeader ? decodePaymentResponseHeader(settleHeader) : null;

    console.log(`  HTTP 状态: ${paidRes.status}`);
    console.log(`  护栏决策: ${lastEvaluation?.decision} · tier=${lastEvaluation?.tier}`);
    console.log(`  结算回执: ${JSON.stringify(settle)}`);
    if (paidRes.status !== 200) {
      console.log(`  响应体: ${JSON.stringify(paidBody)}`);
      throw new Error(`真实结算失败：HTTP ${paidRes.status}`);
    }
    assert(lastEvaluation?.decision === DECISIONS.ALLOW, '0.01 USDC 属于小额档 → 护栏 ALLOW');
    assert(lastPaymentPayload?.x402Version === 2 && lastPaymentPayload?.payload?.signature,
      '官方 SDK 生成了 x402 v2 PaymentPayload（含 EIP-3009 签名）');
    assert(server.stats.paymentSignatureRequests === attemptsBeforePay + 1,
      '付费请求只发送了一次 PAYMENT-SIGNATURE');
    assert(
      lastPaymentEvidence?.paymentMandate?.aegis?.mandate_digest === mandateDigestHex,
      'AP2 Payment Mandate 已绑定本次 Spend Mandate 摘要'
    );
    assert(
      server.stats.ap2Verified >= 1 &&
        server.stats.evidenceAccepted >= 1 &&
        server.stats.evidenceRejected === 0,
      '服务端在结算前通过了 Mandate / 快照 / Authorization / AP2 全链路校验'
    );
    assert(settle?.success === true, 'facilitator 结算成功（PAYMENT-RESPONSE.success = true）');
    assert(/^0x[0-9a-f]{64}$/i.test(settle?.transaction || ''),
      `真实链上交易哈希: ${settle?.transaction}`);
    assert(paidBody?.aegis?.decision === 'allow', '响应体携带本次 Aegis 授权决策（allow）');
    assert(paidBody?.aegis?.mandateDigest === mandateDigestHex,
      '响应体携带本次 Spend Mandate 摘要（与 AP2 绑定一致）');

    // ── 4. 链上核验：交易回执 + USDC Transfer 事件 + 余额变化 ──────────────
    console.log('\n── 4. 链上核验（Base Sepolia 交易回执） ───────────────');
    const receipt = await publicClient.waitForTransactionReceipt({
      hash: settle.transaction,
      timeout: 120_000,
      pollingInterval: 2_000,
    });
    assert(receipt.status === 'success', `交易已上链且执行成功（block ${receipt.blockNumber}）`);
    assert(
      receipt.logs.some(
        (log) =>
          log.address.toLowerCase() === USDC.toLowerCase() &&
          log.topics[0]?.toLowerCase() === TRANSFER_TOPIC &&
          log.topics.length >= 3 &&
          ('0x' + log.topics[1].slice(26)).toLowerCase() === account.address.toLowerCase() &&
          ('0x' + log.topics[2].slice(26)).toLowerCase() === PAY_TO.toLowerCase() &&
          BigInt(log.data || '0x0') === PRICE_SMALL_ATOMIC
      ),
      `USDC Transfer 事件：${account.address} → ${PAY_TO}，金额 ${PRICE_SMALL_ATOMIC} atomic`
    );

    const payerUsdcAfter = await usdcBalanceOf(account.address);
    const merchantUsdcAfter = await usdcBalanceOf(PAY_TO);
    console.log(`  付款人 USDC: ${Number(payerUsdcBefore) / 1e6} → ${Number(payerUsdcAfter) / 1e6}`);
    console.log(`  商户   USDC: ${Number(merchantUsdcBefore) / 1e6} → ${Number(merchantUsdcAfter) / 1e6}`);
    if (PAY_TO.toLowerCase() !== account.address.toLowerCase()) {
      assert(payerUsdcBefore - payerUsdcAfter === PRICE_SMALL_ATOMIC,
        '付款人 USDC 余额精确减少 0.01 USDC');
      assert(merchantUsdcAfter - merchantUsdcBefore === PRICE_SMALL_ATOMIC,
        '商户 USDC 余额精确增加 0.01 USDC');
    }

    console.log('\n── 5. 证据与链接 ────────────────────────────────────');
    console.log(`  交易哈希: ${settle.transaction}`);
    console.log(`  Basescan: https://sepolia.basescan.org/tx/${settle.transaction}`);
    console.log(`  Aegis 快照: decision=${lastAllowSnapshot?.decision} tier=${lastAllowSnapshot?.tier} nonce=${lastAllowSnapshot?.nonce}`);
    console.log(`  Spend Mandate digest: ${mandateDigestHex}`);
    console.log(`  AP2 snapshot_hash   : ${lastPaymentEvidence?.paymentMandate?.aegis?.snapshot_hash}`);
    console.log(`  AP2 payment_mandate : ${lastPaymentEvidence?.paymentMandate?.payment_mandate?.payment_mandate_id}`);
    console.log(`  AP2 intent nonce    : ${lastPaymentEvidence?.intent?.nonce}`);
    console.log(`  EIP-3009 nonce: ${lastPaymentPayload?.payload?.authorization?.nonce}`);
    console.log('\n═══════════════ AP2 × x402 REAL SETTLEMENT PASS ═════════════');
  } finally {
    await server.close();
  }

  process.exitCode = exitCode;
}

if (process.argv.includes('--new-wallet')) {
  createOrShowWallet();
} else {
  main().catch((err) => {
    console.error('\n[ERROR]', err?.message || err);
    process.exit(1);
  });
}
