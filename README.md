# IntentProof — Semantic Pre-Signing Firewall for AI Agents & Web3 Treasuries

**Stop AI agent wallet drains and operational signing breaches before execution on Base & Solana.**

- **Live Interactive Sandbox:** https://octaquant.github.io/intentproof/
- **Repository:** https://github.com/octaquant/intentproof
- **Core Protection:** Instruction trap guard (`ApproveChecked`, `SetAuthority`, unlimited ERC-20 `approve`), cryptographic intent binding (SIWx / x402), fresh-wallet 2FA circuit breaker, and deterministic SHA-256 accountability receipts.

## Quick Start

```bash
npm test
```

## Architecture

- [`src/firewall.js`](src/firewall.js): Zero-dependency semantic pre-signing firewall engine.
- [`test/firewall.test.js`](test/firewall.test.js): Automated unit tests covering Base & Solana attack vectors.
- [`index.html`](index.html): Live interactive browser sandbox for GitHub Pages.
