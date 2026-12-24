# IntentProof — Semantic Pre-Signing Firewall for AI Agents & Web3 Treasuries

[![Live Sandbox](https://img.shields.io/badge/Live_Sandbox-octaquant.github.io%2Fintentproof-38bdf8?style=for-the-badge)](https://octaquant.github.io/intentproof/)
[![Enterprise Brochure](https://img.shields.io/badge/Enterprise_Brochure-View_PDF%2FHTML-0284c7?style=for-the-badge)](https://octaquant.github.io/intentproof/brochure/IntentProof-Enterprise-Brochure.html)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-22c55e?style=for-the-badge)](#quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](#)

**Stop AI agent wallet drains, spoofed HTTP 402 endpoints, and operational signing breaches in `<200ms` before a single signature hits Base or Solana.**

---

## The Problem We Solve (2026 Operational Signing Gap)

Traditional wallets and transaction simulators (`Tenderly`, `Blowfish`) only tell you **what** a transaction will do — not **whether it matches authorized business or user intent**.

- **~80% of 2026 crypto losses** happened without private key leaks — attackers hijacked internal signing flows, approval services, or AI agent prompts.
- **196M+ AI-agent payments (x402)** on Base (~45%) and Solana (~34%) exposed new attack surfaces: spoofed HTTP 402 servers disguising Solana `SetAuthority` / `ApproveChecked` traps or unlimited EVM `approve()` calls as routine USDC payments.
- **<60-second laundering velocity:** Stolen funds exit via fresh zero-history wallets in under a minute, bypassing static daily spend caps.

---

## How IntentProof Works (4-Layer Proof-of-Context Gate)

```mermaid
flowchart LR
    A[AI Agent / Treasury Signer] --> B[IntentProof Pre-Signing Firewall <200ms]
    B --> C{1. Instruction Trap Guard}
    C -->|SetAuthority / Unlimited Approve| X[HARD BLOCK + SHA-256 Receipt]
    C -->|Clean| D{2. SIWx / x402 Intent Binding}
    D -->|Domain / Recipient / Cap Mismatch| X
    D -->|Verified| E{3. 60s Velocity & Fresh-Wallet 2FA}
    E -->|Anomaly Detected| H[HOLD + Telegram/Discord Kill-Switch]
    E -->|Safe| OK[ALLOW + SHA-256 Accountability Receipt]
```

1. **Instruction Trap Guard:** Blocks Solana `SetAuthority`, unlimited `ApproveChecked`/`Approve`, and EVM unlimited ERC-20 `approve()`, `setApprovalForAll()`, `transferOwnership()`, and `upgradeToAndCall()`.
2. **Cryptographic Intent Binding (SIWx / x402):** Verifies signed intent domain, recipient, chain, expiry, and USD spend cap before execution.
3. **60-Second Velocity & Fresh-Wallet 2FA Circuit Breaker:** Flags newly created / zero-history destination wallets and abnormal 60s outflow spikes, triggering instant **Telegram / Discord 1-Click Approve or Freeze Wallet** alerts.
4. **Deterministic SHA-256 Accountability Receipts:** Generates human-readable + cryptographic audit trails for CFOs, compliance teams, and DAO treasuries.

---

## Quick Start

```bash
git clone https://github.com/octaquant/intentproof.git
cd intentproof
npm test
```

### 1-Line `x402-guard` Middleware

```js
import { wrapWithIntentProof } from "./src/x402-guard.js";
import { sendKillSwitchAlert } from "./src/killswitch-bot.js";

const guardedClient = wrapWithIntentProof(myX402Client, {
  dailyBudgetUsd: 2000,
  maxTxPerMinute: 5,
  maxUsdPerMinute: 1500,
  onAlert: sendKillSwitchAlert
});

const result = await guardedClient.pay(paymentRequest, signedIntent);
// -> { executed, decision: "ALLOW" | "REQUIRE_2FA" | "BLOCK", riskScore, findings, humanSummary, receipt }
```

---

## Open-Source Core vs. Managed Enterprise Cloud

| Feature | Open-Source Core (`MIT`) | Startup Managed (`$999/mo`) | Protocol / Enterprise (`$3,500/mo`) |
| :--- | :---: | :---: | :---: |
| Base & Solana Instruction Trap Guard | ✅ | ✅ | ✅ |
| SIWx / x402 Intent Binding & SHA-256 Receipts | ✅ | ✅ | ✅ |
| Hosted Firewall API (`<200ms` SLA) + API Keys | — | ✅ | ✅ |
| 24/7 Telegram / Discord 1-Click Freeze Kill-Switch | Self-host | ✅ Managed | ✅ Managed |
| Live On-Chain Fresh-Wallet & Velocity Intelligence | — | ✅ | ✅ |
| CFO / Auditor Compliance Dashboard & CSV/PDF Export | — | ✅ | ✅ |
| Custom Safe Multisig / Treasury Policy Integration | — | — | ✅ |

---

## Try It Live, Start a Free 14-Day Pilot, or Earn 20% Recurring USDC

- **Live Interactive Sandbox:** https://octaquant.github.io/intentproof/
- **Enterprise Security Brochure (with Direct USDC Checkout):** https://octaquant.github.io/intentproof/brochure/IntentProof-Enterprise-Brochure.html
- **20% Recurring USDC Partner & Affiliate Program ($200–$700/mo per referral):** https://octaquant.github.io/intentproof/partners/
- **Book a Free 14-Day Mainnet/Testnet Pilot:** `ravirai561220@gmail.com`

If you find IntentProof useful, please ⭐ **star this repository** to support open-source Web3 & AI-agent security!
