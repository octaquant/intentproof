/**
 * IntentProof Kill-Switch Alert Bot (Telegram & Discord)
 * Sends instant 1-click Approve / Freeze Wallet alerts when a transaction is BLOCKED or held for 2FA.
 */

export async function sendKillSwitchAlert({ paymentRequest, result }, config = {}) {
  const telegramToken = config.telegramToken || process.env.TELEGRAM_BOT_TOKEN;
  const telegramChatId = config.telegramChatId || process.env.TELEGRAM_CHAT_ID;
  const discordWebhook = config.discordWebhook || process.env.DISCORD_WEBHOOK_URL;

  const text = [
    `🚨 *IntentProof Kill-Switch Alert*`,
    `*Decision:* ${result.decision} (Risk: ${result.riskScore}/100)`,
    `*Chain:* ${paymentRequest.chain} | *Amount:* $${paymentRequest.amountUsd || 0}`,
    `*Target:* ${paymentRequest.domain || paymentRequest.to || "unknown"}`,
    `*Findings:* ${result.findings.map((f) => f.code).join(", ")}`,
    `*Receipt SHA-256:* \`${result.receipt?.sha256?.slice(0, 16) || "n/a"}...\``
  ].join("\n");

  const deliveries = [];

  if (telegramToken && telegramChatId) {
    const res = await fetch(`https://api.telegram.org/bot${telegramToken}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: telegramChatId,
        text,
        parse_mode: "Markdown",
        reply_markup: {
          inline_keyboard: [
            [
              { text: "✅ Approve Once", callback_data: `approve:${paymentRequest.id || "tx"}` },
              { text: "🧊 Freeze Wallet", callback_data: `freeze:${paymentRequest.agentId || "agent"}` }
            ]
          ]
        }
      })
    });
    deliveries.push({ channel: "telegram", ok: res.ok, status: res.status });
  }

  if (discordWebhook) {
    const res = await fetch(discordWebhook, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: text })
    });
    deliveries.push({ channel: "discord", ok: res.ok, status: res.status });
  }

  if (deliveries.length === 0) {
    return { mode: "dry-run", preview: text, deliveries };
  }

  return { mode: "live", deliveries };
}
