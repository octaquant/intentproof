# IntentProof Open Standard Specification (v1.0)
## Semantic Pre-Signing Policy & Cryptographic Accountability Receipts for AI Agents and Web3 Treasuries

- **Status:** Public Draft v1.0 (MIT Open Standard)
- **Target Ecosystems:** Ethereum, Base (EVM), Solana (SVM), x402 & SIWx Agentic Payments
- **Reference Implementation:** https://github.com/octaquant/intentproof

---

## 1. Abstract

Operational signing breaches and autonomous AI-agent wallet drains occur when valid cryptographic signatures are produced for transactions that deviate from authorized business or user intent. This specification defines:
1. A chain-agnostic **Pre-Signing Evaluation Gate** (`ALLOW` | `REQUIRE_2FA` | `BLOCK`) operating in `<200ms`.
2. A **Raw Calldata & Instruction Inspection Contract** for EVM (`0x...` hex) and Solana (`SetAuthority`, `ApproveChecked`).
3. A **Deterministic SHA-256 Accountability Receipt (`intentproof.receipt.v1`)** for independent third-party auditability.

---

## 2. Cryptographic Intent Object (`SIWx` / `x402`)

Every autonomous agent or treasury signing request SHOULD bind to a signed intent object:

```json
{
  "id": "x402-intent-001",
  "protocol": "x402",
  "chain": "base",
  "allowedDomain": "api.provider.xyz",
  "allowedRecipient": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
  "maxUsd": 1000,
  "expiresAt": "2030-01-01T00:00:00.000Z",
  "signature": "0x..."
}
```

## 3. Mandatory Pre-Signing Checks

1. **Raw Calldata / Instruction Trap Guard:**
   - EVM: Decode 4-byte selectors (`0x095ea7b3` `approve`, `0xa22cb465` `setApprovalForAll`, `0xf2fde38b` `transferOwnership`, `0x4f1ef286` `upgradeToAndCall`, `0xac9650d8` `multicall`, `Permit2`). Block unlimited allowances (`>= 2^200`) and dangerous privilege transfers.
   - SVM (Solana): Block `SetAuthority` and unlimited `ApproveChecked` / `Approve` delegations.
2. **Prompt-Injection & Semantic Override Shield:** Inspect agent prompt/tool-output context for policy override patterns.
3. **Shared Threat Intelligence:** Block known drainer domains and contracts across all protected signers.
4. **60-Second Velocity & Fresh-Wallet 2FA Circuit Breaker:** Escalate to `REQUIRE_2FA` (human Kill-Switch hold) on zero-history destination wallets or abnormal 60s outflow spikes.

## 4. Deterministic Accountability Receipt (`intentproof.receipt.v1`)

Receipts MUST be canonicalized by lexicographically sorting all JSON object keys recursively before computing `SHA-256(canonical_json)`:

```json
{
  "version": "intentproof.receipt.v1",
  "timestamp": "2026-12-31T12:00:00.000Z",
  "chain": "base",
  "txId": "tx-001",
  "decision": "BLOCK",
  "findings": [{ "code": "EVM_UNLIMITED_APPROVAL", "severity": "CRITICAL" }],
  "intentId": "x402-intent-001",
  "sha256": "<64-char-lowercase-hex>"
}
```
