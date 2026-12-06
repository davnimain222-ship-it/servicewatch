import asyncio
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta

import httpx

logger = logging.getLogger("servicewatch.notifications")


def _get_recipients(cfg, split_csv_values):
    recipients = split_csv_values(cfg.get("telegram_chat_ids", ""))
    if cfg.get("telegram_chat_id"):
        recipients.append(str(cfg["telegram_chat_id"]))
    try:
        user_chats = json.loads(cfg.get("telegram_user_chats", "{}") or "{}")
        if not isinstance(user_chats, dict):
            user_chats = {}
    except (TypeError, ValueError):
        user_chats = {}
    usernames = [x.lstrip("@").lower() for x in split_csv_values(cfg.get("telegram_usernames", ""))]
    usernames += [x.lstrip("@").lower() for x in split_csv_values(cfg.get("telegram_username", ""))]
    recipients.extend(str(user_chats[u]) for u in usernames if u in user_chats)
    return list(dict.fromkeys(str(x) for x in recipients if str(x)))


async def telegram_send(message, get_settings, split_csv_values, already_delivered=()):
    """Send per recipient and report partial successes for durable deduplication."""
    cfg = get_settings()
    token = cfg.get("telegram_bot_token", "")
    recipients = _get_recipients(cfg, split_csv_values)
    if not cfg.get("telegram_enabled") or not token or not recipients:
        return {"complete": False, "delivered": [], "failed": recipients}

    already = {str(value) for value in already_delivered}
    pending = [recipient for recipient in recipients if recipient not in already]
    delivered, failed = [], []
    if not pending:
        return {"complete": True, "delivered": [], "failed": []}

    async with httpx.AsyncClient(timeout=10, trust_env=True) as client:
        for position, chat_id in enumerate(pending):
            # Stop starting new recipient requests immediately after Telegram is
            # disabled or its bot token is replaced while a batch is running.
            latest = get_settings()
            if not latest.get("telegram_enabled") or latest.get("telegram_bot_token", "") != token:
                failed.extend(pending[position:])
                break
            sent = False
            for attempt in range(3):
                try:
                    response = await client.post(
                        f"https://api.telegram.org/bot{token}/sendMessage",
                        json={"chat_id": chat_id, "text": message},
                    )
                    response.raise_for_status()
                    payload = response.json()
                    if not isinstance(payload, dict) or not payload.get("ok"):
                        raise RuntimeError("Telegram API вернул ok=false")
                    sent = True
                    break
                except (httpx.HTTPError, OSError, ValueError, RuntimeError) as exc:
                    logger.warning(
                        "Telegram delivery failed for recipient %s (attempt %s/3): %s",
                        chat_id, attempt + 1, type(exc).__name__
                    )
                    if attempt < 2:
                        await asyncio.sleep(2 ** attempt)
            if sent:
                delivered.append(chat_id)
            else:
                failed.append(chat_id)
    return {"complete": not failed, "delivered": delivered, "failed": failed}


@asynccontextmanager
async def _no_lock(_target_id):
    yield


async def deliver_outbox(connect, get_settings, split_csv_values, target_lock=None):
    """Persistent delivery worker; successful recipients are not sent duplicates."""
    acquire_target_lock = target_lock or _no_lock
    while True:
        cfg = get_settings()
        if not cfg.get("telegram_enabled"):
            # Disabling notifications discards old pending messages rather than
            # delivering stale outages after notifications are enabled again.
            with connect() as db:
                db.execute(
                    "UPDATE notification_outbox SET state='CANCELLED' "
                    "WHERE state IN ('PENDING','FAILED')"
                )
            await asyncio.sleep(5)
            continue
        if not cfg.get("telegram_bot_token"):
            await asyncio.sleep(5)
            continue

        now = datetime.now(timezone.utc).isoformat()
        with connect() as db:
            rows = [dict(row) for row in db.execute(
                "SELECT * FROM notification_outbox "
                "WHERE state IN ('PENDING','FAILED') AND next_attempt_at<=? "
                "ORDER BY id LIMIT 20", (now,)
            )]
        for row in rows:
            # Use the same per-target lock as the checker and delete endpoint.
            # Delete therefore waits for an in-flight delivery and cancels any
            # not-yet-started row before it returns successfully.
            async with acquire_target_lock(row["target_id"]):
                with connect() as db:
                    fresh = db.execute(
                        "SELECT * FROM notification_outbox WHERE id=?", (row["id"],)
                    ).fetchone()
                    target_exists = db.execute(
                        "SELECT 1 FROM targets WHERE id=?", (row["target_id"],)
                    ).fetchone()
                if not fresh or fresh["state"] not in ("PENDING", "FAILED"):
                    continue
                if not target_exists:
                    with connect() as db:
                        db.execute("UPDATE notification_outbox SET state='CANCELLED' WHERE id=?", (row["id"],))
                    continue
                current_cfg = get_settings()
                if not current_cfg.get("telegram_enabled"):
                    with connect() as db:
                        db.execute(
                            "UPDATE notification_outbox SET state='CANCELLED' WHERE state IN ('PENDING','FAILED')"
                        )
                    break
                if not current_cfg.get("telegram_bot_token"):
                    continue

                try:
                    already = json.loads(fresh["delivered_recipients"] or "[]")
                    if not isinstance(already, list):
                        already = []
                except (TypeError, ValueError):
                    already = []
                result = await telegram_send(fresh["message"], get_settings, split_csv_values, already)
                delivered = list(dict.fromkeys([str(x) for x in already] + result["delivered"]))
                with connect() as db:
                    if result["complete"]:
                        db.execute(
                            "UPDATE notification_outbox SET state='SENT',sent_at=?,last_error=NULL,delivered_recipients=? WHERE id=? AND state IN ('PENDING','FAILED')",
                            (datetime.now(timezone.utc).isoformat(), json.dumps(delivered), row["id"]),
                        )
                    else:
                        attempts = fresh["attempts"] + 1
                        delay = min(3600, 30 * (2 ** min(attempts, 7)))
                        next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
                        db.execute(
                            "UPDATE notification_outbox SET state='FAILED',attempts=?,next_attempt_at=?,last_error=?,delivered_recipients=? WHERE id=? AND state IN ('PENDING','FAILED')",
                            (attempts, next_at,
                             "Не удалось доставить всем получателям; повтор будет выполнен автоматически",
                             json.dumps(delivered), row["id"]),
                        )
        await asyncio.sleep(5)
