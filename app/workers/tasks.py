"""
Celery task definitions for the Email Security Agent.

Scheduling (via Celery Beat):
  - agent-run-cycle      : every 5 minutes  → process_new_emails()
  - agent-heartbeat-ping : every 60 seconds → heartbeat_ping()
  - agent-maintenance    : daily midnight   → maintenance_protocol()
  - agent-briefing       : daily 8 AM UTC   → send_daily_briefing()
"""

import os
import json
import base64
import datetime
import logging
import platform

from celery import Celery
from celery.schedules import crontab

# Setup Logging
logger = logging.getLogger("WORKER")
logging.basicConfig(level=logging.INFO)

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
celery_app = Celery("email_tasks", broker=REDIS_URL)

# ------------------------------------------------------------------
# Beat Schedule — autonomous agent cadence
# ------------------------------------------------------------------
celery_app.conf.beat_schedule = {
    # Core agent loop — every 5 minutes (fail-safe on top of Pub/Sub push)
    "agent-run-cycle": {
        "task": "app.workers.tasks.process_new_emails",
        "schedule": 300.0,
    },
    # Lightweight heartbeat — every 60 s so the dashboard stays live
    "agent-heartbeat-ping": {
        "task": "app.workers.tasks.heartbeat_ping",
        "schedule": 60.0,
    },
    # Daily maintenance — purge expired quarantine items at midnight
    "agent-quarantine-maintenance": {
        "task": "app.workers.tasks.maintenance_protocol",
        "schedule": crontab(hour=0, minute=0),
    },
    # Daily briefing email — 08:00 UTC
    "agent-daily-briefing": {
        "task": "app.workers.tasks.send_daily_briefing",
        "schedule": crontab(hour=8, minute=0),
    },
}
celery_app.conf.timezone = "UTC"

# Windows compatibility: use solo pool to avoid PermissionError [WinError 5]
if platform.system() == "Windows":
    celery_app.conf.update(worker_pool="solo", task_always_eager=False)


# ------------------------------------------------------------------
# Helper
# ------------------------------------------------------------------

def _redis_publish(channel: str, data: dict):
    try:
        import redis
        r = redis.from_url(REDIS_URL)
        r.publish(channel, json.dumps(data, default=str))
    except Exception as exc:
        logger.warning(f"REDIS_PUB_WARN [{channel}]: {exc}")


# ------------------------------------------------------------------
# Tasks
# ------------------------------------------------------------------

@celery_app.task(bind=True, max_retries=3, default_retry_delay=60)
def process_new_emails(self):
    """
    Main agent task — delegates to run_agent_cycle() which processes ALL
    unread emails (not just the latest one) and records every cycle in the
    AgentRun table for full observability.
    """
    logger.info("--- AGENT TASK: process_new_emails triggered ---")
    try:
        from app.agent.loop import run_agent_cycle
        result = run_agent_cycle(max_emails=50)
        logger.info(f"AGENT TASK DONE: {result}")
        return result
    except Exception as exc:
        logger.error(f"AGENT TASK FAILURE: {exc}")
        raise self.retry(exc=exc)


@celery_app.task
def heartbeat_ping():
    """
    Lightweight keepalive task (every 60 s).
    Reads the most recent AgentRun and broadcasts a status ping so the
    dashboard WebSocket stays up-to-date even between full cycles.
    """
    from app.database.models import SessionLocal, AgentRun
    db = SessionLocal()
    try:
        last = db.query(AgentRun).order_by(AgentRun.id.desc()).first()
        payload = {
            "event": "heartbeat",
            "timestamp": str(datetime.datetime.utcnow()),
            "agent_status": last.status if last else "IDLE",
            "last_run_id": last.id if last else None,
            "last_run_at": str(last.started_at) if last else None,
            "last_emails_processed": last.emails_processed if last else 0,
            "last_threats_blocked": last.threats_blocked if last else 0,
        }
        _redis_publish("agent_heartbeat", payload)
        logger.debug(f"HEARTBEAT: {payload}")
        return payload
    except Exception as exc:
        logger.warning(f"HEARTBEAT_WARN: {exc}")
    finally:
        db.close()


@celery_app.task
def maintenance_protocol():
    """Daily autonomous maintenance: archive quarantine items older than 24 h."""
    logger.info("--- AGENT: Daily Maintenance Protocol ---")
    from app.database.models import SessionLocal, ProcessedEmail
    from app.gmail.service import GmailService

    db = SessionLocal()
    try:
        yesterday = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
        expired = db.query(ProcessedEmail).filter(
            ProcessedEmail.classification == "REVIEW",
            ProcessedEmail.processed_at <= yesterday,
        ).all()

        gmail = GmailService()
        gmail.authenticate()

        for item in expired:
            try:
                gmail.delete_message(item.message_id)
                logger.info(f"MAINTENANCE: Purged {item.message_id}")
            except Exception as exc:
                logger.warning(f"MAINTENANCE_WARN {item.message_id}: {exc}")
    finally:
        db.close()


@celery_app.task
def send_daily_briefing():
    """Generates and sends an HTML security briefing to the user's own inbox."""
    from app.database.models import SessionLocal, ProcessedEmail
    from app.gmail.service import GmailService
    from email.mime.text import MIMEText

    db = SessionLocal()
    try:
        gmail = GmailService()
        service = gmail.authenticate()

        today = datetime.datetime.now(datetime.timezone.utc)
        yesterday = today - datetime.timedelta(days=1)

        recent = db.query(ProcessedEmail).filter(
            ProcessedEmail.processed_at >= yesterday
        ).all()

        if not recent:
            return "No activity to report."

        threats = [e for e in recent if e.classification == "THREAT"]
        actionable = [e for e in recent if e.classification == "ACTIONABLE"]
        quarantined = [e for e in recent if e.action_taken == "QUARANTINE"]

        body_html = f"""
        <h2 style="color:#333">&#x1F6E1;&#xFE0F; AI Security Agent &mdash; Daily Briefing</h2>
        <p>Period: <b>{yesterday.strftime('%Y-%m-%d %H:%M')} UTC</b>
           &rarr; <b>{today.strftime('%Y-%m-%d %H:%M')} UTC</b></p>
        <table style="border-collapse:collapse;width:100%">
          <tr><td style="padding:8px;border:1px solid #ddd">&#x1F4EC; Total Scanned</td>
              <td style="padding:8px;border:1px solid #ddd"><b>{len(recent)}</b></td></tr>
          <tr><td style="padding:8px;border:1px solid #ddd">&#x1F6AB; Threats Blocked</td>
              <td style="padding:8px;border:1px solid #ddd;color:red"><b>{len(threats)}</b></td></tr>
          <tr><td style="padding:8px;border:1px solid #ddd">&#x1F512; Quarantined</td>
              <td style="padding:8px;border:1px solid #ddd;color:orange"><b>{len(quarantined)}</b></td></tr>
          <tr><td style="padding:8px;border:1px solid #ddd">&#x2705; Actionable</td>
              <td style="padding:8px;border:1px solid #ddd;color:green"><b>{len(actionable)}</b></td></tr>
        </table>
        <h3>&#x1F534; Blocked Threats</h3>
        <ul>
          {''.join(f"<li><b>{e.sender}</b>: {e.subject}</li>" for e in threats[:10])}
          {f"<li>&hellip;and {len(threats)-10} more</li>" if len(threats) > 10 else ""}
        </ul>
        <p>View full dashboard:
           <a href="http://localhost:8000/dashboard">Security Dashboard</a></p>
        """

        msg = MIMEText(body_html, "html")
        msg["to"] = "me"
        msg["subject"] = (
            f"[Security Briefing] {len(threats)} threats blocked — "
            f"{today.strftime('%Y-%m-%d')}"
        )
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode()
        service.users().messages().send(userId="me", body={"raw": raw}).execute()
        return f"Briefing sent. {len(threats)} threats, {len(recent)} total."

    except Exception as exc:
        logger.error(f"BRIEFING_ERROR: {exc}")
        return f"Failed: {exc}"
    finally:
        db.close()
