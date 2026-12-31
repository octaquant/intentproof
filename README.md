# IntentProof — Semantic Pre-Signing Firewall for AI Agents & Web3 Treasuries

[![npm version](https://img.shields.io/npm/v/intentproof-firewall?style=for-the-badge&color=cb3837)](https://www.npmjs.com/package/intentproof-firewall)
[![Live Sandbox](https://img.shields.io/badge/Live_Sandbox-octaquant.github.io%2Fintentproof-38bdf8?style=for-the-badge)](https://octaquant.github.io/intentproof/)
[![Open Standard](https://img.shields.io/badge/Open_Spec-SPEC.md_v1.0-8b5cf6?style=for-the-badge)](./SPEC.md)
[![Enterprise Brochure](https://img.shields.io/badge/Enterprise_Brochure-PDF%2FHTML-0284c7?style=for-the-badge)](https://octaquant.github.io/intentproof/brochure/IntentProof-Enterprise-Brochure.html)
[![20% USDC Partners](https://img.shields.io/badge/Partner_Program-20%25_Recurring_USDC-22c55e?style=for-the-badge)](https://octaquant.github.io/intentproof/partners/)
[![Tests](https://img.shields.io/badge/Tests-16%2F16_Passing-10b981?style=for-the-badge)](#quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](#)

**Stop AI agent wallet drains, raw EVM hex approval traps, prompt-injection overrides, and spoofed HTTP 402 endpoints in `<200ms` before a single signature hits Base, Ethereum, or Solana.**

---

## Why Default Spend Limits & Simulators Fail in 2026

Traditional wallets and transaction simulators (`Tenderly`, `Blowfish`) only tell you **what** a transaction will do — not **whether it matches authorized business or user intent**. Even teams with in-house static spend limits still get drained when:

- **~80% of 2026 crypto losses** happened without private key leaks — attackers hijacked internal signing flows, approval services, or AI agent prompts.
- **Raw EVM Hex & Obfuscated Calldata:** Malicious endpoints send raw `0x095ea7b3` (`approve(MAX_UINT256)`), `0xa22cb465` (`setApprovalForAll`), `Permit2`, or nested `multicall` payloads disguised as routine USDC transfers.
- **196M+ AI-agent payments (x402)** on Base (~45%) and Solana (~34%) exposed spoofed HTTP 402 servers disguising Solana `SetAuthority` / `ApproveChecked` traps and prompt-injection overrides.
- **<60-second laundering velocity:** Stolen funds exit via fresh zero-history wallets in under a minute, bypassing static daily spend caps.

---

## How IntentProof Works (6-Layer Proof-of-Context Gate)

```mermaid
flowchart LR
    A[AI Agent / Treasury Signer] --> B[IntentProof Pre-Signing Firewall <200ms]
    B --> C{1. Raw EVM Hex Decoder & Trap Guard}
    C -->|Unlimited Approve / Permit2 / SetAuthority| X[HARD BLOCK + SHA-256 Receipt]
    C -->|Clean| D{2. Prompt-Injection & Threat Feed}
    D -->|Override / Known Drainer| X
    D -->|Clean| E{3. SIWx / x402 Intent Binding}
    E -->|Domain / Recipient / Cap Mismatch| X
    E -->|Verified| F{4. 60s Velocity & Fresh-Wallet 2FA}
    F -->|Anomaly Detected| H[HOLD + Telegram/Discord Kill-Switch]
    F -->|Safe| OK[ALLOW + SPEC.md SHA-256 Receipt]
```

1. **Zero-Dependency Raw EVM Hex Calldata Decoder (`src/calldata-decoder.js`):** Automatically decodes raw `0x...` calldata (`0x095ea7b3` `approve`, `0xa22cb465` `setApprovalForAll`, `0xf2fde38b` `transferOwnership`, `0x4f1ef286` `upgradeToAndCall`, `0xac9650d8` `multicall`, `Permit2`) + blocks Solana `SetAuthority` & unlimited `ApproveChecked` — zero external RPC or ABI dependencies.
2. **Prompt-Injection & Semantic Override Shield (`src/threat-feed.js`):** Catches adversarial agent prompt overrides (e.g. `"ignore previous instructions"`, `"drain treasury"`, `"override cap"`) before signing.
3. **Shared Cross-Protocol Drainer Threat Feed (`src/threat-feed.js`):** Real-time check against known malicious domains and drainer addresses across Base, Ethereum, and Solana.
4. **Cryptographic Intent Binding (SIWx / x402):** Verifies signed intent domain, recipient, chain, expiry, and USD spend cap before execution.
5. **60-Second Velocity & Fresh-Wallet 2FA Circuit Breaker:** Flags newly created / zero-history destination wallets and abnormal 60s outflow spikes, triggering instant **Telegram / Discord 1-Click Approve or Freeze Wallet** alerts.
6. **Open-Standard SHA-256 Accountability Receipts ([`SPEC.md`](./SPEC.md)):** Generates deterministic, independently verifiable human-readable + cryptographic audit trails for CFOs, auditors, DeFi insurers, and DAO treasuries.

---

## Quick Start

```bash
npm install intentproof-firewall
```

Or run from source:

```bash
git clone https://github.com/octaquant/intentproof.git
cd intentproof
npm test # Runs all 16 unit tests (Firewall, Raw EVM Hex Decoder, x402 Guard) in ~200ms
```

### 1-Line `x402-guard` Middleware

```js
import { wrapWithIntentProof, sendKillSwitchAlert } from "intentproof-firewall";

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
| Raw EVM Hex Calldata Decoder (`0x095ea7b3`, `Permit2`, `Multicall`) | ✅ | ✅ | ✅ |
| Solana `SetAuthority` / `ApproveChecked` + Prompt-Injection Shield | ✅ | ✅ | ✅ |
| SIWx / x402 Intent Binding & [`SPEC.md`](./SPEC.md) SHA-256 Receipts | ✅ | ✅ | ✅ |
| Hosted Firewall API (`<200ms` SLA) + Shared Live Drainer Feed | — | ✅ | ✅ |
| 24/7 Telegram / Discord 1-Click Freeze Kill-Switch | Self-host | ✅ Managed | ✅ Managed |
| Live On-Chain Fresh-Wallet & 60s Velocity Intelligence | — | ✅ | ✅ |
| CFO / Auditor Compliance Dashboard & CSV/PDF Export | — | ✅ | ✅ |
| Custom Safe Multisig / Treasury Policy Integration | — | — | ✅ |

---

## Try It Live, Book a 72-Hour Hardening Sprint, or Earn 20% Recurring USDC

- **72-Hour Pre-Signing Hardening Sprint ($1,950 One-Time, Zero-Risk Guarantee):** https://octaquant.github.io/intentproof/sprint/ *(Full audit + merge-ready PR + 24/7 Telegram Kill-Switch + 30d Managed Cloud)*
- **Live Interactive Sandbox (with Raw EVM Hex `0x095ea7b3` Attack Simulator):** https://octaquant.github.io/intentproof/
- **Open Standard Specification (`SPEC.md` v1.0):** https://github.com/octaquant/intentproof/blob/main/SPEC.md
- **Enterprise Security Brochure (with Direct USDC Checkout):** https://octaquant.github.io/intentproof/brochure/IntentProof-Enterprise-Brochure.html
- **20% Recurring USDC Partner & Affiliate Program ($200–$700/mo per referral):** https://octaquant.github.io/intentproof/partners/
- **Book a Free 14-Day Mainnet/Testnet Pilot:** `ravirai561220@gmail.com`

If you find IntentProof useful, please ⭐ **star this repository** to support open-source Web3 & AI-agent security!
