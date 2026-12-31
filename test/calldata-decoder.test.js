import test from "node:test";
import assert from "node:assert/strict";
import { decodeEvmCalldata } from "../src/calldata-decoder.js";
import { evaluateTransaction } from "../src/firewall.js";

const validIntent = {
  id: "x402-intent-raw-1",
  protocol: "x402",
  chain: "base",
  allowedRecipient: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
  maxUsd: 1000,
  expiresAt: "2030-01-01T00:00:00.000Z",
  signature: "0x9f8e7d6c5b4a3210fedcba9876543210"
};

test("decodes raw EVM hex approve(MAX_UINT256) and blocks it automatically in firewall", () => {
  // Real ABI-encoded ERC-20 approve(0x1111...1111, MAX_UINT256)
  const rawHex =
    "0x095ea7b3" +
    "0000000000000000000000001111111111111111111111111111111111111111" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

  const decoded = decodeEvmCalldata(rawHex);
  assert.equal(decoded.method, "approve");
  assert.equal(decoded.spender, "0x1111111111111111111111111111111111111111");

  const result = evaluateTransaction(
    {
      id: "tx-raw-hex-approve",
      chain: "base",
      to: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      amountUsd: 10,
      data: rawHex,
      evaluatedAt: "2026-12-31T12:00:00.000Z"
    },
    validIntent
  );

  assert.equal(result.decision, "BLOCK");
  assert.ok(result.findings.some((f) => f.code === "EVM_UNLIMITED_APPROVAL"));
});

test("decodes raw EVM hex setApprovalForAll(operator, true) and blocks it", () => {
  const rawHex =
    "0xa22cb465" +
    "0000000000000000000000002222222222222222222222222222222222222222" +
    "0000000000000000000000000000000000000000000000000000000000000001";

  const result = evaluateTransaction(
    {
      id: "tx-raw-setapproval",
      chain: "base",
      to: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      amountUsd: 0,
      data: rawHex,
      evaluatedAt: "2026-12-31T12:00:00.000Z"
    },
    validIntent
  );

  assert.equal(result.decision, "BLOCK");
  assert.ok(result.findings.some((f) => f.code === "EVM_DANGEROUS_METHOD"));
});

test("decodes raw EVM hex multicall selector and flags obfuscated calldata for 2FA", () => {
  const rawHex = "0xac9650d80000000000000000000000000000000000000000000000000000000000000020";
  const result = evaluateTransaction(
    {
      id: "tx-raw-multicall",
      chain: "base",
      to: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
      amountUsd: 50,
      data: rawHex,
      evaluatedAt: "2026-12-31T12:00:00.000Z"
    },
    validIntent
  );

  assert.equal(result.decision, "REQUIRE_2FA");
  assert.ok(result.findings.some((f) => f.code === "OBFUSCATED_NESTED_CALLDATA"));
});
