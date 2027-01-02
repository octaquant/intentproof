"""
IntentProof x Agent Rider Network (ArN) — Reference Pre-Signing Adapter (MIT)
Zero external Python dependencies (stdlib only).

Sits directly below ArN's off-chain `mandate_chain.py` / `governor.py` admission layer
to enforce on-chain last-mile security (Base/EVM Raw Hex Calldata Decoding, Solana
SetAuthority/ApproveChecked guard, Prompt-Injection Shield, Fresh-Wallet 2FA, and
deterministic SPEC.md v1.0 SHA-256 Accountability Receipts) before any wallet signs.
"""

import json
import os
import subprocess
from pathlib import Path


class IntentProofArNAdapter:
    def __init__(self, repo_root: str | None = None):
        if repo_root:
            self.repo_root = Path(repo_root)
        else:
            self.repo_root = Path(__file__).resolve().parents[2]
        self.firewall_entry = self.repo_root / "src" / "index.js"

    def evaluate_pre_sign(self, arn_mandate: dict, tx_payload: dict) -> dict:
        """
        Translates an ArN off-chain mandate/governor decision + candidate on-chain tx
        into an IntentProof pre-signing evaluation (<20ms via local Node ESM engine).
        """
        intent = {
            "id": arn_mandate.get("mandate_id", "arn-mandate-001"),
            "protocol": "x402",
            "chain": tx_payload.get("chain", "base"),
            "allowedDomain": arn_mandate.get("allowed_domain", ""),
            "allowedRecipient": arn_mandate.get("allowed_recipient", ""),
            "maxUsd": arn_mandate.get("budget_usd", 100),
            "expiresAt": arn_mandate.get("expires_at", "2030-01-01T00:00:00.000Z"),
            "signature": arn_mandate.get("ed25519_sig", "0x9f8e7d6c5b4a3210fedcba9876543210"),
        }

        payload = json.dumps({"tx": tx_payload, "intent": intent})
        fw_url = self.firewall_entry.as_uri()
        js_runner = (
            f"import {{ evaluateTransaction }} from '{fw_url}';"
            "let buf='';"
            "process.stdin.on('data', d => buf += d);"
            "process.stdin.on('end', () => {"
            "  const { tx, intent } = JSON.parse(buf);"
            "  const res = evaluateTransaction(tx, intent);"
            "  process.stdout.write(JSON.stringify(res));"
            "});"
        )

        proc = subprocess.run(
            ["node", "--input-type=module", "-e", js_runner],
            input=payload,
            capture_output=True,
            text=True,
            check=True,
            cwd=str(self.repo_root),
        )
        return json.loads(proc.stdout)
