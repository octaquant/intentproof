export {
  DEFAULT_POLICY,
  createAccountabilityReceipt,
  evaluateTransaction
} from "./firewall.js";

export { decodeEvmCalldata } from "./calldata-decoder.js";

export {
  KNOWN_DRAINER_DOMAINS,
  KNOWN_DRAINER_ADDRESSES,
  inspectThreatIntel
} from "./threat-feed.js";

export { wrapWithIntentProof } from "./x402-guard.js";

export { sendKillSwitchAlert } from "./killswitch-bot.js";
