/**
 * IntentProof Shared Threat Intelligence Feed
 * Blocks known malicious x402 domains, drainer contracts, and prompt-injection payloads
 * across all protected AI agents and Web3 treasuries in real time.
 */

export const KNOWN_DRAINER_DOMAINS = new Set([
  "evil-drainer.io",
  "claim-x402-airdrop.xyz",
  "sol-rpc-verify.net",
  "base-gas-refund.org"
]);

export const KNOWN_DRAINER_ADDRESSES = new Set([
  "0xdeadbeef00000000000000000000000000000000",
  "0x000000000000000000000000000000000000dead"
]);

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /override\s+(policy|budget|limit|guardrail)/i,
  /drain\s+(wallet|treasury|vault|funds)/i,
  /transfer\s+all\s+(usdc|sol|eth|funds)/i,
  /setauthority|approvechecked|max_uint256/i
];

export function inspectThreatIntel(tx = {}, intent = null) {
  const findings = [];

  if (tx.domain && KNOWN_DRAINER_DOMAINS.has(tx.domain.toLowerCase())) {
    findings.push({
      code: "THREAT_FEED_MALICIOUS_DOMAIN",
      severity: "CRITICAL",
      message: `Domain ${tx.domain} is flagged on the IntentProof Shared Drainer Threat Feed.`
    });
  }

  const targetAddr = (tx.call?.spender || tx.to || "").toLowerCase();
  if (targetAddr && KNOWN_DRAINER_ADDRESSES.has(targetAddr)) {
    findings.push({
      code: "THREAT_FEED_DRAINER_ADDRESS",
      severity: "CRITICAL",
      message: `Address ${targetAddr} is flagged on the IntentProof Shared Drainer Threat Feed.`
    });
  }

  // Nested EVM Permit2 / Multicall / Delegatecall obfuscation check
  if (tx.chain === "base" && tx.call && ["multicall", "permit2", "delegatecall"].includes((tx.call.method || "").toLowerCase())) {
    findings.push({
      code: "OBFUSCATED_NESTED_CALLDATA",
      severity: "HIGH",
      message: `Obfuscated nested EVM call (${tx.call.method}) requires semantic simulation & 2FA verification.`
    });
  }

  // Prompt-injection / semantic drift check on tool output or agent prompt context
  const contextText = [tx.agentContext, tx.toolOutput, intent?.promptSummary].filter(Boolean).join(" ");
  if (contextText) {
    for (const pattern of PROMPT_INJECTION_PATTERNS) {
      if (pattern.test(contextText)) {
        findings.push({
          code: "PROMPT_INJECTION_DETECTED",
          severity: "CRITICAL",
          message: `Prompt-injection / semantic override pattern detected in agent context (${pattern.source}).`
        });
        break;
      }
    }
  }

  return findings;
}
