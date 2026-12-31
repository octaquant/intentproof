import crypto from "node:crypto";
import { inspectThreatIntel } from "./threat-feed.js";
import { decodeEvmCalldata } from "./calldata-decoder.js";

const MAX_UINT256 = (1n << 256n) - 1n;
const UNLIMITED_THRESHOLD = 1n << 200n;

const DANGEROUS_SOLANA_INSTRUCTIONS = new Set([
  "SetAuthority",
  "ApproveChecked",
  "Approve",
  "CloseAccount"
]);

const DANGEROUS_EVM_METHODS = new Set([
  "setApprovalForAll",
  "transferOwnership",
  "upgradeToAndCall"
]);

export const DEFAULT_POLICY = {
  maxSingleTxUsd: 5000,
  freshWalletThresholdUsd: 500,
  minRecipientTxHistory: 3,
  minRecipientAgeDays: 7,
  requireIntentBinding: true,
  blockUnlimitedApprovals: true,
  blockAuthorityTransfer: true
};

/**
 * Deterministic canonical JSON stringify for SHA-256 receipts.
 */
function canonicalStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalStringify).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return (
    "{" +
    keys.map((k) => JSON.stringify(k) + ":" + canonicalStringify(value[k])).join(",") +
    "}"
  );
}

/**
 * Generates a deterministic SHA-256 accountability receipt for a firewall decision.
 */
export function createAccountabilityReceipt({ tx, intent, decision, findings, timestamp }) {
  const payload = {
    version: "intentproof.receipt.v1",
    timestamp: timestamp || new Date().toISOString(),
    chain: tx.chain,
    txId: tx.id || null,
    decision,
    findings: findings.map((f) => ({ code: f.code, severity: f.severity })),
    intentId: intent?.id || null
  };

  const hash = crypto
    .createHash("sha256")
    .update(canonicalStringify(payload))
    .digest("hex");

  return {
    ...payload,
    sha256: hash
  };
}

/**
 * Evaluates a candidate transaction against IntentProof's semantic pre-signing firewall.
 *
 * @param {object} tx - Candidate transaction payload (Base or Solana)
 * @param {object|null} intent - Cryptographic SIWx / x402 intent object
 * @param {object} [policyOverrides] - Optional policy overrides
 * @returns {object} Evaluation result with decision ("ALLOW" | "REQUIRE_2FA" | "BLOCK"), riskScore, findings, and receipt
 */
export function evaluateTransaction(tx, intent = null, policyOverrides = {}) {
  const policy = { ...DEFAULT_POLICY, ...policyOverrides };
  const findings = [];
  const nowMs = tx.evaluatedAt ? Date.parse(tx.evaluatedAt) : Date.now();

  // Auto-decode raw EVM hex calldata (`tx.data`) if provided
  if (!tx.call && typeof tx.data === "string" && tx.data.startsWith("0x")) {
    const decoded = decodeEvmCalldata(tx.data);
    if (decoded) {
      tx = { ...tx, call: decoded };
    }
  }

  // 0. Shared Threat Intel & Prompt-Injection Drift Detection
  findings.push(...inspectThreatIntel(tx, intent));

  // 1. Instruction Trap Guard (Solana & EVM/Base)
  if (tx.chain === "solana" && Array.isArray(tx.instructions)) {
    for (const ix of tx.instructions) {
      if (ix.type === "SetAuthority" && policy.blockAuthorityTransfer) {
        findings.push({
          code: "SOLANA_SET_AUTHORITY_TRAP",
          severity: "CRITICAL",
          message: `Blocked Solana SetAuthority instruction targeting ${ix.target || "account"}.`
        });
      } else if (
        (ix.type === "ApproveChecked" || ix.type === "Approve") &&
        policy.blockUnlimitedApprovals
      ) {
        const amount = BigInt(ix.amount || 0);
        if (ix.unlimited || amount >= UNLIMITED_THRESHOLD) {
          findings.push({
            code: "SOLANA_APPROVE_DRAIN_TRAP",
            severity: "CRITICAL",
            message: `Blocked dangerous Solana ${ix.type} delegation with excessive/unlimited allowance.`
          });
        }
      } else if (DANGEROUS_SOLANA_INSTRUCTIONS.has(ix.type) && ix.type === "CloseAccount") {
        findings.push({
          code: "SOLANA_CLOSE_ACCOUNT_RISK",
          severity: "HIGH",
          message: "CloseAccount instruction detected; requires explicit human review."
        });
      }
    }
  }

  if (tx.chain === "base" && tx.call) {
    const method = tx.call.method;
    if (method === "approve" && policy.blockUnlimitedApprovals) {
      let allowance = 0n;
      try {
        allowance = BigInt(tx.call.amount || 0);
      } catch {
        allowance = MAX_UINT256;
      }
      if (tx.call.unlimited || allowance >= UNLIMITED_THRESHOLD) {
        findings.push({
          code: "EVM_UNLIMITED_APPROVAL",
          severity: "CRITICAL",
          message: `Blocked unlimited ERC-20 approve() to spender ${tx.call.spender || tx.to}.`
        });
      }
    } else if (DANGEROUS_EVM_METHODS.has(method)) {
      findings.push({
        code: "EVM_DANGEROUS_METHOD",
        severity: "CRITICAL",
        message: `Blocked high-risk EVM method ${method}().`
      });
    }
  }

  // 2. Cryptographic Intent Binding (SIWx / x402)
  if (policy.requireIntentBinding) {
    if (!intent) {
      findings.push({
        code: "MISSING_CRYPTOGRAPHIC_INTENT",
        severity: "CRITICAL",
        message: "No signed SIWx / x402 intent attached to agent transaction."
      });
    } else {
      if (!intent.signature || intent.signature.length < 16) {
        findings.push({
          code: "INVALID_INTENT_SIGNATURE",
          severity: "CRITICAL",
          message: "Intent signature is missing or malformed."
        });
      }
      if (intent.expiresAt && Date.parse(intent.expiresAt) < nowMs) {
        findings.push({
          code: "EXPIRED_INTENT",
          severity: "CRITICAL",
          message: `Intent expired at ${intent.expiresAt}.`
        });
      }
      if (intent.chain && intent.chain !== tx.chain) {
        findings.push({
          code: "INTENT_CHAIN_MISMATCH",
          severity: "CRITICAL",
          message: `Intent bound to ${intent.chain}, but tx targets ${tx.chain}.`
        });
      }
      if (
        intent.allowedRecipient &&
        tx.to &&
        intent.allowedRecipient.toLowerCase() !== tx.to.toLowerCase()
      ) {
        findings.push({
          code: "INTENT_RECIPIENT_MISMATCH",
          severity: "CRITICAL",
          message: `Recipient ${tx.to} does not match intent recipient ${intent.allowedRecipient}.`
        });
      }
      if (typeof intent.maxUsd === "number" && typeof tx.amountUsd === "number" && tx.amountUsd > intent.maxUsd) {
        findings.push({
          code: "INTENT_AMOUNT_EXCEEDED",
          severity: "CRITICAL",
          message: `Transaction amount ($${tx.amountUsd}) exceeds signed intent cap ($${intent.maxUsd}).`
        });
      }
    }
  }

  // 3. Policy Cap & Fresh-Wallet 2FA Circuit Breaker
  if (typeof tx.amountUsd === "number" && tx.amountUsd > policy.maxSingleTxUsd) {
    findings.push({
      code: "POLICY_MAX_USD_EXCEEDED",
      severity: "HIGH",
      message: `Transaction ($${tx.amountUsd}) exceeds single-tx treasury cap ($${policy.maxSingleTxUsd}).`
    });
  }

  if (tx.recipientProfile && typeof tx.amountUsd === "number") {
    const { txCount = 0, ageDays = 0 } = tx.recipientProfile;
    const isFreshWallet =
      txCount < policy.minRecipientTxHistory || ageDays < policy.minRecipientAgeDays;

    if (isFreshWallet && tx.amountUsd >= policy.freshWalletThresholdUsd) {
      findings.push({
        code: "FRESH_WALLET_2FA_TRIGGER",
        severity: "HIGH",
        message: `Fresh destination wallet (${txCount} txs, ${ageDays}d old) receiving $${tx.amountUsd}. 2FA co-sign required.`
      });
    }
  }

  // 4. Decision & Risk Score
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const hasHigh = findings.some((f) => f.severity === "HIGH");

  let decision = "ALLOW";
  if (hasCritical) {
    decision = "BLOCK";
  } else if (hasHigh) {
    decision = "REQUIRE_2FA";
  }

  const riskScore = Math.min(
    100,
    findings.reduce((acc, f) => acc + (f.severity === "CRITICAL" ? 55 : 35), 0)
  );

  const receipt = createAccountabilityReceipt({
    tx,
    intent,
    decision,
    findings,
    timestamp: tx.evaluatedAt
  });

  return {
    decision,
    riskScore,
    findings,
    receipt
  };
}
