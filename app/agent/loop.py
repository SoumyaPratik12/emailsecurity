"""
Autonomous Email Security Agent Loop
======================================
The heart of the system. This module runs a full agent cycle:
  1. Fetches ALL recent/unread emails from Gmail (not just the latest one).
  2. Runs the 5-stage analysis pipeline on each new message.
  3. Takes autonomous actions (quarantine, delete, archive, pass).
  4. Records every cycle in the AgentRun table for observability.
  5. Broadcasts live forensic events and heartbeat signals via Redis.
"""

import os
import base64
import json
import datetime
import logging

from app.database.models import SessionLocal, ProcessedEmail, AgentRun
from app.gmail.service import GmailService
from app.phishing_detection.heuristics import PhishingHeuristics
from app.phishing_detection.virustotal import VirusTotalService
from app.risk_engine.engine import RiskScoreEngine
from app.ai_engine.classifier import EmailClassifier
from app.learning.trust_engine import BehavioralTrustEngine

logger = logging.getLogger("AGENT-LOOP")

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")


# ---------------------------------------------------------------------------
# Redis helpers
# ---------------------------------------------------------------------------

def _redis_publish(channel: str, data: dict):
    """Fire-and-forget Redis publish. Never crashes the agent if Redis is down."""
    try:
        import redis
        r = redis.from_url(REDIS_URL)
        r.publish(channel, json.dumps(data, default=str))
    except Exception as exc:
        logger.warning(f"REDIS_PUB_WARN [{channel}]: {exc}")


def broadcast_forensic_event(event: dict):
    _redis_publish("forensic_events", event)


def broadcast_agent_heartbeat(heartbeat: dict):
    _redis_publish("agent_heartbeat", heartbeat)


# ---------------------------------------------------------------------------
# Body decoder (unchanged from tasks.py, centralised here)
# ---------------------------------------------------------------------------

def _decode_body(payload) -> str:
    """Recursively decode Gmail MIME payload into plain text."""
    try:
        if not payload:
            return ""
        data = payload.get("body", {}).get("data")
        if data:
            return base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")
        for part in payload.get("parts", []):
            text = _decode_body(part)
            if text:
                return text
    except Exception as exc:
        logger.error(f"BODY_DECODE_ERROR: {exc}")
    return ""


# ---------------------------------------------------------------------------
# Single-email pipeline
# ---------------------------------------------------------------------------

def _process_one(
    msg_id: str,
    gmail: GmailService,
    service,
    heuristics: PhishingHeuristics,
    vt: VirusTotalService,
    risk_engine: RiskScoreEngine,
    classifier: EmailClassifier,
    db,
) -> dict:
    """
    Full 5-stage pipeline for one email.
    Returns a result dict.  Raises on hard failure.
    """
    msg = gmail.get_message(msg_id)
    if not msg:
        raise ValueError(f"Gmail returned None for msg_id={msg_id}")

    payload = msg.get("payload", {})
    headers = payload.get("headers", [])
    body = _decode_body(payload)

    def _hdr(name):
        return next(
            (h["value"] for h in headers if h["name"].lower() == name.lower()), ""
        )

    subject = _hdr("subject") or "No Subject"
    sender_raw = _hdr("from") or "Unknown"
    sender_email = sender_raw.split("<")[-1].strip(">")

    # --- Stage 1: Header / authentication checks ---
    auth = heuristics.parse_auth_headers(headers)
    impersonation = heuristics.check_impersonation(headers)
    reply_mismatch = heuristics.check_reply_to_mismatch(headers)

    # --- Stage 2: URL / VirusTotal ---
    urls = heuristics.extract_urls(body)
    vt_hit = any(vt.scan_url(u) for u in urls)

    # --- Stage 3: Attachments ---
    dangerous_attachments = heuristics.check_attachments(payload)

    # --- Stage 4: AI semantic analysis ---
    ai = classifier.classify_content(subject, body)

    # --- Stage 5: Behavioral trust ---
    trust_engine = BehavioralTrustEngine(db, user_id=1)
    trust_adj = trust_engine.get_trust_score(sender_email)
    trust_engine.update_history(sender_email, action="received")

    # --- Risk scoring ---
    factors = {
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "has_impersonation": impersonation or ai.get("impersonation", False),
        "virustotal_malicious": vt_hit,
        "reply_to_mismatch": reply_mismatch,
        "dangerous_attachments": bool(dangerous_attachments),
        "ai_classification": ai.get("classification", "UNKNOWN"),
        "trust_adjustment": trust_adj,
    }
    score, reasons = risk_engine.calculate_score(factors)

    # AI confidence override
    if ai.get("classification") == "DANGEROUS" and score < 70:
        score = 80
        reasons.append("AI_CONFIDENCE_OVERRIDE")

    # --- Autonomous action ---
    action = "SAFE"
    classification = "INFORMATIONAL"

    if score >= 90:
        action = "DELETE"
        classification = "THREAT"
        logger.warning(f"TERMINATE: {msg_id} | score={score} | {sender_raw}")
        gmail.delete_message(msg_id)

    elif score >= 60:
        action = "QUARANTINE"
        classification = "REVIEW"
        label = gmail.create_label("Security Quarantine")
        if label:
            gmail.quarantine_message(msg_id, label["id"])

    elif ai.get("classification") in ("PROMOTION", "SOCIAL"):
        action = "ARCHIVE"
        classification = "NOT REQUIRED"
        try:
            service.users().messages().modify(
                userId="me", id=msg_id,
                body={"removeLabelIds": ["INBOX"]}
            ).execute()
        except Exception as exc:
            logger.warning(f"ARCHIVE_WARN {msg_id}: {exc}")

    # --- Persist to DB ---
    db_email = ProcessedEmail(
        user_id=1,
        message_id=msg_id,
        sender=sender_raw,
        subject=subject,
        risk_score=score,
        classification=classification,
        action_taken=action,
        summary=ai.get("summary", "No summary."),
        risk_reasons=", ".join(reasons),
    )
    db.add(db_email)
    db.commit()

    result = {
        "id": msg_id,
        "sender": sender_raw,
        "subject": subject,
        "risk_score": score,
        "classification": classification,
        "action": action,
        "processed_at": str(datetime.datetime.utcnow()),
    }

    broadcast_forensic_event(result)
    return result


# ---------------------------------------------------------------------------
# Agent cycle – processes ALL unread/recent emails
# ---------------------------------------------------------------------------

def run_agent_cycle(max_emails: int = 50) -> dict:
    """
    Execute one complete agent cycle.

    - Fetches up to `max_emails` recent unread messages.
    - Skips already-processed messages.
    - Runs the 5-stage pipeline on each new one.
    - Persists run stats in AgentRun table.
    - Broadcasts heartbeat and forensic events via Redis.

    Returns a summary dict.
    """
    db = SessionLocal()
    now_utc = datetime.datetime.now(datetime.timezone.utc)

    run = AgentRun(started_at=now_utc, status="RUNNING")
    db.add(run)
    db.commit()
    db.refresh(run)

    logger.info(f"AGENT_CYCLE_START: run_id={run.id}")
    broadcast_agent_heartbeat({
        "event": "cycle_start",
        "run_id": run.id,
        "status": "RUNNING",
        "started_at": str(now_utc),
    })

    processed = threats = errors = skipped = 0

    try:
        gmail = GmailService()
        service = gmail.authenticate()

        heuristics = PhishingHeuristics()
        vt = VirusTotalService()
        risk_engine = RiskScoreEngine()
        classifier = EmailClassifier()

        # Fetch recent unread messages — change query to suit your preference
        messages = gmail.list_messages(user_id="me", query="is:unread") or []
        messages = messages[:max_emails]

        if not messages:
            logger.info("AGENT: Inbox clear — no unread messages.")
        else:
            logger.info(f"AGENT: Found {len(messages)} unread messages to evaluate.")

        for ref in messages:
            msg_id = ref["id"]

            # Skip already-processed
            if db.query(ProcessedEmail).filter(
                ProcessedEmail.message_id == msg_id
            ).first():
                skipped += 1
                continue

            try:
                result = _process_one(
                    msg_id=msg_id,
                    gmail=gmail,
                    service=service,
                    heuristics=heuristics,
                    vt=vt,
                    risk_engine=risk_engine,
                    classifier=classifier,
                    db=db,
                )
                processed += 1
                if result["classification"] == "THREAT":
                    threats += 1

                logger.info(
                    f"AGENT: [{processed}] {msg_id} → {result['classification']} "
                    f"(score={result['risk_score']:.0f}, action={result['action']})"
                )

                # Broadcast live heartbeat every 5 emails
                if processed % 5 == 0:
                    broadcast_agent_heartbeat({
                        "event": "progress",
                        "run_id": run.id,
                        "status": "RUNNING",
                        "emails_processed": processed,
                        "threats_blocked": threats,
                    })

            except Exception as exc:
                errors += 1
                logger.error(f"AGENT: Pipeline error on {msg_id}: {exc}")

        # Finalise run record
        finished = datetime.datetime.now(datetime.timezone.utc)
        run.finished_at = finished
        run.emails_processed = processed
        run.threats_blocked = threats
        run.errors = errors
        run.status = "COMPLETED"
        db.commit()

        summary = {
            "run_id": run.id,
            "status": "COMPLETED",
            "emails_processed": processed,
            "threats_blocked": threats,
            "skipped": skipped,
            "errors": errors,
            "duration_seconds": (finished - now_utc).seconds,
        }

        logger.info(f"AGENT_CYCLE_DONE: {summary}")
        broadcast_agent_heartbeat({
            "event": "cycle_done",
            "run_id": run.id,
            "status": "IDLE",
            **summary,
            "finished_at": str(finished),
        })
        return summary

    except Exception as exc:
        logger.error(f"AGENT_CYCLE_FATAL: {exc}", exc_info=True)
        run.status = "ERROR"
        run.error_msg = str(exc)
        run.finished_at = datetime.datetime.now(datetime.timezone.utc)
        db.commit()

        broadcast_agent_heartbeat({
            "event": "cycle_error",
            "run_id": run.id,
            "status": "ERROR",
            "error": str(exc),
        })
        return {"status": "ERROR", "error": str(exc)}

    finally:
        db.close()
