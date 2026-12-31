/**
 * Zero-Dependency Real EVM Raw Hex Calldata Decoder
 * Decodes 4-byte function selectors and ABI-encoded parameters from raw `0x...` transaction calldata
 * for Base, Ethereum, Arbitrum, and Optimism pre-signing inspection.
 */

const SELECTORS = {
  "0x095ea7b3": "approve",
  "0xa22cb465": "setApprovalForAll",
  "0xa9059cbb": "transfer",
  "0x23b872dd": "transferFrom",
  "0xf2fde38b": "transferOwnership",
  "0x4f1ef286": "upgradeToAndCall",
  "0xac9650d8": "multicall",
  "0x30f28b7a": "permit2",
  "0x2b67b570": "permit2"
};

function readWord(hexBody, wordIndex) {
  const start = wordIndex * 64;
  if (hexBody.length < start + 64) return null;
  return hexBody.slice(start, start + 64);
}

function wordToAddress(word) {
  if (!word) return null;
  return "0x" + word.slice(24, 64).toLowerCase();
}

function wordToBigInt(word) {
  if (!word) return 0n;
  return BigInt("0x" + word);
}

/**
 * Decodes raw EVM hex calldata (`0x...`) into a structured call object compatible with IntentProof.
 * @param {string} rawHex
 * @returns {object|null}
 */
export function decodeEvmCalldata(rawHex) {
  if (typeof rawHex !== "string") return null;
  const clean = rawHex.trim().toLowerCase();
  if (!clean.startsWith("0x") || clean.length < 10) return null;

  const selector = clean.slice(0, 10);
  const body = clean.slice(10);
  const method = SELECTORS[selector] || `unknown(${selector})`;

  if (method === "approve") {
    const spender = wordToAddress(readWord(body, 0));
    const amount = wordToBigInt(readWord(body, 1));
    return { selector, method, spender, amount: amount.toString() };
  }

  if (method === "setApprovalForAll") {
    const operator = wordToAddress(readWord(body, 0));
    const approved = wordToBigInt(readWord(body, 1)) !== 0n;
    return { selector, method, operator, approved };
  }

  if (method === "transfer") {
    const to = wordToAddress(readWord(body, 0));
    const amount = wordToBigInt(readWord(body, 1));
    return { selector, method, to, amount: amount.toString() };
  }

  if (method === "transferFrom") {
    const from = wordToAddress(readWord(body, 0));
    const to = wordToAddress(readWord(body, 1));
    const amount = wordToBigInt(readWord(body, 2));
    return { selector, method, from, to, amount: amount.toString() };
  }

  if (method === "transferOwnership") {
    const newOwner = wordToAddress(readWord(body, 0));
    return { selector, method, newOwner };
  }

  return { selector, method };
}
