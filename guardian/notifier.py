"""
Warden Guardian — Notifier
Sends alerts via iMessage and Telegram.
"""
import os
import subprocess
from pathlib import Path

# ── iMessage (macOS) ────────────────────────────────────────────────────────

def notify_imessage(recipient: str, text: str) -> bool:
    """Send via imsg CLI (macOS). recipient = phone number or chat ID."""
    try:
        r = subprocess.run(
            ["imsg", "send", "--to", recipient, "--text", text],
            capture_output=True, text=True, timeout=15
        )
        return r.returncode == 0
    except Exception:
        return False


# ── Telegram ────────────────────────────────────────────────────────────────

def notify_telegram(text: str, chat_id: str = None) -> bool:
    """Send via Hermes send_message tool (backed by Telegram)."""
    try:
        from hermes_tools import send_message
        result = send_message(
            action="send",
            target=f"telegram:{chat_id}" if chat_id else "telegram",
            message=text
        )
        return True
    except Exception:
        return False


# ── Unified notify ─────────────────────────────────────────────────────────

def notify(text: str, severity: str = "alert"):
    """Send alert via all configured channels. Returns number of successes."""
    successes = 0

    # Telegram (Ash's preferred channel)
    tg_chat = os.environ.get("WARDEN_TG_CHAT", "7496470756")
    if notify_telegram(text, tg_chat):
        successes += 1

    # iMessage (optional)
    imsg_recipient = os.environ.get("WARDEN_IMSG_RECIPIENT")
    if imsg_recipient:
        if notify_imessage(imsg_recipient, text):
            successes += 1

    return successes
