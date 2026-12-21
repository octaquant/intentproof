import test from "node:test";
import assert from "node:assert/strict";
import { wrapWithIntentProof } from "../src/x402-guard.js";
import { sendKillSwitchAlert } from "../src/killswitch-bot.js";

const baseIntent = {
  id: "x402-intent-guard-1",
  protocol: "x402",
  chain: "base",
  allowedDomain: "api.weatherdata.xyz",
  allowedRecipient: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
  maxUsd: 500,
  reason: "User Prompt #92 weather data",
  expiresAt: "2030-01-01T00:00:00.000Z",
  signature: "0x9f8e7d6c5b4a3210fedcba9876543210"
};

test("x402-guard allows valid domain-bound payment and produces human-readable receipt", async () => {
  const guarded = wrapWithIntentProof(
    { pay: async (req) => ({ paid: true, id: req.id }) },
    { dailyBudgetUsd: 1000 }
  );

  const res = await guarded.pay(
    {
      id: "pay-1",
      agentId: "Agent #4",
      chain: "base",
      domain: "api.weatherdata.xyz",
      to: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      amountUsd: 12.5,
      recipientProfile: { txCount: 50, ageDays: 120 }
    },
    baseIntent
  );

  assert.equal(res.executed, true);
  assert.equal(res.decision, "ALLOW");
  assert.match(res.humanSummary, /Agent #4 approved \$12\.5/);
});

test("x402-guard blocks spoofed 402 domain (SIWx mismatch)", async () => {
  let alerted = false;
  const guarded = wrapWithIntentProof(
    { pay: async () => ({ paid: true }) },
    { onAlert: async () => { alerted = true; } }
  );

  const res = await guarded.pay(
    {
      id: "pay-spoof",
      chain: "base",
      domain: "evil-drainer.io",
      to: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      amountUsd: 10,
      recipientProfile: { txCount: 50, ageDays: 120 }
    },
    baseIntent
  );

  assert.equal(res.executed, false);
  assert.equal(res.decision, "BLOCK");
  assert.equal(alerted, true);
  assert.ok(res.findings.some((f) => f.code === "SIWX_DOMAIN_SPOOF"));
});

test("x402-guard triggers 60-second velocity circuit breaker", async () => {
  const guarded = wrapWithIntentProof(
    { pay: async () => ({ paid: true }) },
    { maxTxPerMinute: 1, maxUsdPerMinute: 1000 }
  );

  const req = {
    id: "pay-v1",
    chain: "base",
    domain: "api.weatherdata.xyz",
    to: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
    amountUsd: 20,
    recipientProfile: { txCount: 50, ageDays: 120 }
  };

  const first = await guarded.pay(req, baseIntent);
  assert.equal(first.executed, true);

  const second = await guarded.pay({ ...req, id: "pay-v2" }, baseIntent);
  assert.equal(second.executed, false);
  assert.equal(second.decision, "REQUIRE_2FA");
  assert.ok(second.findings.some((f) => f.code === "VELOCITY_60S_CIRCUIT_BREAKER"));
});

test("killswitch-bot returns dry-run preview when no tokens are set", async () => {
  const out = await sendKillSwitchAlert({
    paymentRequest: { id: "tx-1", chain: "solana", amountUsd: 900, to: "VaultATA" },
    result: { decision: "BLOCK", riskScore: 90, findings: [{ code: "SOLANA_SET_AUTHORITY_TRAP" }], receipt: { sha256: "abcdef1234567890" } }
  });
  assert.equal(out.mode, "dry-run");
  assert.match(out.preview, /SOLANA_SET_AUTHORITY_TRAP/);
});
