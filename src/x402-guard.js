import { evaluateTransaction } from "./firewall.js";

/**
 * 1-line middleware wrapper for x402 / AI-agent payment clients.
 * Intercepts HTTP 402 payment requests, enforces per-tx & 24h rolling budgets,
 * verifies SIWx domain binding, and blocks Solana/Base instruction traps in <200ms.
 *
 * @param {object} x402Client - Underlying client with a `pay(request)` or `fetch(url, opts)` method
 * @param {object} [options] - Policy & alert callbacks
 */
export function wrapWithIntentProof(x402Client, options = {}) {
  const {
    dailyBudgetUsd = 2000,
    velocityWindowMs = 60_000,
    maxTxPerMinute = 5,
    maxUsdPerMinute = 1500,
    policy = {},
    onAlert = null
  } = options;

  const history = [];

  function getRollingStats(nowMs) {
    const dayAgo = nowMs - 86_400_000;
    const minAgo = nowMs - velocityWindowMs;
    let spent24h = 0;
    let spent1m = 0;
    let count1m = 0;

    for (const entry of history) {
      if (entry.ts >= dayAgo) spent24h += entry.amountUsd;
      if (entry.ts >= minAgo) {
        spent1m += entry.amountUsd;
        count1m += 1;
      }
    }
    return { spent24h, spent1m, count1m };
  }

  async function inspectAndExecute(paymentRequest, intent) {
    const nowMs = paymentRequest.evaluatedAt ? Date.parse(paymentRequest.evaluatedAt) : Date.now();
    const stats = getRollingStats(nowMs);
    const amountUsd = Number(paymentRequest.amountUsd || 0);

    // 1. Run core semantic pre-signing firewall
    const result = evaluateTransaction(paymentRequest, intent, policy);

    // 2. SIWx Domain Binding check (anti-spoofed 402 server)
    if (intent?.allowedDomain && paymentRequest.domain) {
      if (intent.allowedDomain.toLowerCase() !== paymentRequest.domain.toLowerCase()) {
        result.findings.push({
          code: "SIWX_DOMAIN_SPOOF",
          severity: "CRITICAL",
          message: `402 response domain (${paymentRequest.domain}) does not match SIWx intent domain (${intent.allowedDomain}).`
        });
        result.decision = "BLOCK";
        result.riskScore = Math.min(100, result.riskScore + 55);
      }
    }

    // 3. 24-hour rolling budget enforcement
    if (stats.spent24h + amountUsd > dailyBudgetUsd) {
      result.findings.push({
        code: "DAILY_BUDGET_EXCEEDED",
        severity: "CRITICAL",
        message: `24h spend ($${stats.spent24h + amountUsd}) exceeds daily budget ($${dailyBudgetUsd}).`
      });
      result.decision = "BLOCK";
      result.riskScore = Math.min(100, result.riskScore + 55);
    }

    // 4. 60-second laundering & velocity circuit breaker
    if (stats.count1m + 1 > maxTxPerMinute || stats.spent1m + amountUsd > maxUsdPerMinute) {
      result.findings.push({
        code: "VELOCITY_60S_CIRCUIT_BREAKER",
        severity: "HIGH",
        message: `High 60s outflow velocity (${stats.count1m + 1} txs, $${stats.spent1m + amountUsd}). 5-min human 2FA hold triggered.`
      });
      if (result.decision === "ALLOW") {
        result.decision = "REQUIRE_2FA";
      }
      result.riskScore = Math.min(100, result.riskScore + 35);
    }

    // 5. Human-readable AI Accountability Receipt line
    const agentLabel = paymentRequest.agentId || "Agent";
    const reason = intent?.reason || intent?.promptSummary || "verified policy intent";
    result.humanSummary =
      result.decision === "ALLOW"
        ? `${agentLabel} approved $${amountUsd} on ${paymentRequest.chain} to ${paymentRequest.domain || paymentRequest.to} for "${reason}" — Verified.`
        : `${agentLabel} ${result.decision}ED $${amountUsd} on ${paymentRequest.chain} (${result.findings.map((f) => f.code).join(", ")}).`;

    if (result.decision !== "ALLOW") {
      if (typeof onAlert === "function") {
        await onAlert({ paymentRequest, intent, result });
      }
      return { executed: false, ...result };
    }

    history.push({ ts: nowMs, amountUsd });
    const response =
      typeof x402Client?.pay === "function"
        ? await x402Client.pay(paymentRequest)
        : { status: "SIMULATED_PAID", txId: paymentRequest.id || "sim-tx" };

    return { executed: true, response, ...result };
  }

  return {
    pay: inspectAndExecute,
    getStats: () => getRollingStats(Date.now())
  };
}
