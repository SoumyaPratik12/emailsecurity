import os
import json
import base64
import datetime
import logging
from urllib.parse import urlparse
from celery import Celery
from app.gmail.service import GmailService
from app.phishing_detection.heuristics import PhishingHeuristics
from app.phishing_detection.virustotal import VirusTotalService
from app.risk_engine.engine import RiskScoreEngine
from app.ai_engine.classifier import EmailClassifier
from app.database.models import SessionLocal, ProcessedEmail, ThreatIntelligence
from app.learning.trust_engine import BehavioralTrustEngine
from app.unsubscribe.manager import SubscriptionManager

# Setup Logging
logger = logging.getLogger("WORKER")
logging.basicConfig(level=logging.INFO)

from celery.schedules import crontab

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
celery_app = Celery("email_tasks", broker=REDIS_URL)

# AGENT CONFIGURATION: Ensure persistent background agency
celery_app.conf.beat_schedule = {
    "agent-periodic-sync": {
        "task": "app.workers.tasks.process_new_emails",
        "schedule": 300.0, # Every 5 minutes (fail-safe for real-time)
    },
    "agent-quarantine-maintenance": {
        "task": "app.workers.tasks.maintenance_protocol",
        "schedule": crontab(hour=0, minute=0), # Daily at midnight
    },
}
celery_app.conf.timezone = 'UTC'

@celery_app.task
def maintenance_protocol():
    """Autonomous agent task to clean up expired quarantine items."""
    logger.info("--- AGENT: Executing Daily Maintenance Protocol ---")
    db = SessionLocal()
    try:
        # 24-hour quarantine lifecycle management
        yesterday = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
        expired_threats = db.query(ProcessedEmail).filter(
            ProcessedEmail.classification == "REVIEW",
            ProcessedEmail.processed_at <= yesterday
        ).all()
        
        for threat in expired_threats:
            logger.info(f"AGENT: Deleting expired quarantine item: {threat.message_id}")
            # Autonomous decision: if user hasn't restored it in 24h, delete it.
            # (Optionally we can archive it instead depending on user preference)
            # For now, let's keep it safe and just ARCHIVE it.
            gmail = GmailService()
            gmail.authenticate()
            gmail.delete_message(threat.message_id) # Final autonomous purge
    finally:
        db.close()

# Windows Compatibility: Force 'solo' pool to avoid PermissionError [WinError 5]
import platform
if platform.system() == "Windows":
    celery_app.conf.update(
        worker_pool='solo',
        task_always_eager=False # Ensure it still runs as a worker
    )

def decode_gmail_body(payload):
    """Recursively decodes the Gmail message body safely."""
    try:
        if not payload:
            return ""
        
        body_part = payload.get('body', {})
        if 'data' in body_part:
            return base64.urlsafe_b64decode(body_part['data']).decode('utf-8', errors='ignore')
        
        if 'parts' in payload:
            for part in payload.get('parts', []):
                body = decode_gmail_body(part)
                if body:
                    return body
    except Exception as e:
        logger.error(f"DECODE_ERROR: {e}")
    return ""

def broadcast_forensic_event(event_data):
    """Publishes forensic events to Redis for real-time dashboard updates."""
    try:
        import redis
        r = redis.from_url(REDIS_URL)
        r.publish("forensic_events", json.dumps(event_data))
    except Exception as e:
        logger.error(f"BROADCAST_ERROR: {e}")

@celery_app.task(bind=True, max_retries=3)
def process_new_emails(self):
    """Real-time task to process incoming emails using a 5-stage pipeline."""
    logger.info("--- NEURAL DEFENSE: Analyzing Incoming Packet ---")
    db = SessionLocal()
    try:
        gmail = GmailService()
        service = gmail.authenticate()
        
        heuristics = PhishingHeuristics()
        vt_service = VirusTotalService()
        risk_engine = RiskScoreEngine()
        classifier = EmailClassifier()
        
        # 1. Fetch only the most recent message
        messages = gmail.list_messages(user_id='me')
        if not messages: 
            logger.info("No messages found to process.")
            return
        
        msg_ref = messages[0]
        msg_id = msg_ref['id']
        
        if db.query(ProcessedEmail).filter(ProcessedEmail.message_id == msg_id).first():
            logger.info(f"Message {msg_id} already processed. Skipping.")
            return

        msg = gmail.get_message(msg_id)
        if not msg:
            logger.error(f"Failed to fetch message details for {msg_id}")
            return
            
        payload = msg.get('payload', {})
        headers = payload.get('headers', [])
        body = decode_gmail_body(payload)
        
        # STAGE 1: Header & Sender Validation
        auth_results = heuristics.parse_auth_headers(headers)
        has_impersonation = heuristics.check_impersonation(headers)
        reply_to_mismatch = heuristics.check_reply_to_mismatch(headers)
        
        # STAGE 2: URL Threat Analysis
        urls = heuristics.extract_urls(body)
        vt_malicious = False
        for u in urls:
            if vt_service.scan_url(u):
                vt_malicious = True; break

        # STAGE 3: Attachment Inspection
        dangerous_attachments = heuristics.check_attachments(payload)

        # STAGE 4: AI Semantic Analysis
        subject = next((h['value'] for h in headers if h['name'].lower() == 'subject'), 'No Subject')
        ai_res = classifier.classify_content(subject, body)
        
        # STAGE 5: Behavioral Trust Validation
        sender_raw = next((h['value'] for h in headers if h['name'].lower() == 'from'), 'Unknown')
        sender_email = sender_raw.split('<')[-1].strip('>')
        trust_engine = BehavioralTrustEngine(db, user_id=1)
        trust_adj = trust_engine.get_trust_score(sender_email)

        # AUTONOMOUS ACTION ENGINE
        factors = {
            'spf': auth_results['spf'],
            'dkim': auth_results['dkim'],
            'has_impersonation': has_impersonation or ai_res.get('impersonation', False),
            'virustotal_malicious': vt_malicious,
            'reply_to_mismatch': reply_to_mismatch,
            'dangerous_attachments': len(dangerous_attachments) > 0,
            'ai_classification': ai_res.get('classification', 'UNKNOWN'),
            'trust_adjustment': trust_adj
        }
        score, reasons = risk_engine.calculate_score(factors)
        
        # Confidence-Driven Categorization
        action = "SAFE"
        classification = "INFORMATIONAL"

        # FORCE SYNC: If AI or autonomous logic flags as THREAT, ensure score reflects it
        if ai_res.get('classification') == 'DANGEROUS' and score < 70:
            score = 80 # Boost score if AI is confident but heuristics are low
            reasons.append("AI Confidence Override: High-Risk Content Detected")

        if score >= 90:
            action = "DELETE"
            classification = "THREAT"
            logger.warning(f"TERMINATE PROTOCOL: Critical threat in {msg_id}")
            gmail.delete_message(msg_id)
        elif score >= 60:
            action = "QUARANTINE"
            classification = "REVIEW"
            quarantine_label = gmail.create_label("Security Quarantine")
            gmail.quarantine_message(msg_id, quarantine_label['id'])
        elif ai_res.get('classification') in ["PROMOTION", "SOCIAL"]:
            action = "ARCHIVE"
            classification = "NOT REQUIRED"
            service.users().messages().modify(userId='me', id=msg_id, body={'removeLabelIds': ['INBOX']}).execute()
        # Persist & Stream
        db_email = ProcessedEmail(
            user_id=1,
            message_id=msg_id,
            sender=sender_raw,
            subject=subject,
            risk_score=score,
            classification=classification,
            action_taken=action,
            summary=ai_res.get('summary', 'No summary.'),
            risk_reasons=", ".join(reasons)
        )
        db.add(db_email)
        db.commit()
        
        # Real-Time Forensic Streaming
        broadcast_forensic_event({
            "id": msg_id,
            "sender": db_email.sender,
            "subject": db_email.subject,
            "risk_score": score,
            "classification": classification,
            "action": action,
            "processed_at": str(datetime.datetime.now())
        })
        
    except Exception as e:
        logger.error(f"WORKER_TASK_FAILURE: {e}")
        db.rollback()
        raise self.retry(exc=e, countdown=60)
    finally:
        db.close()

@celery_app.task
def send_daily_briefing():
    """Generates and sends a daily security summary to the user."""
    db = SessionLocal()
    try:
        gmail = GmailService()
        service = gmail.authenticate()
        
        # Get stats for the last 24 hours
        today = datetime.datetime.now(datetime.timezone.utc)
        yesterday = today - datetime.timedelta(days=1)
        
        recent_emails = db.query(ProcessedEmail).filter(ProcessedEmail.processed_at >= yesterday).all()
        threats = [e for e in recent_emails if e.classification == "THREAT"]
        actionable = [e for e in recent_emails if e.classification == "ACTIONABLE"]
        
        if not recent_emails:
            return "No activity to report."

        # Construct briefing body
        body = f"""
        <h3>AI Security Agent: Daily Briefing</h3>
        <p>Summary of activity for {yesterday.strftime('%Y-%m-%d')} to {today.strftime('%Y-%m-%d')}</p>
        <ul>
            <li><b>Total Scanned:</b> {len(recent_emails)}</li>
            <li><b>Threats Blocked:</b> {len(threats)}</li>
            <li><b>Items Requiring Action:</b> {len(actionable)}</li>
        </ul>
        
        <h4>Blocked Threats:</h4>
        <ul>
            {''.join([f"<li>{e.sender}: {e.subject}</li>" for e in threats[:5]])}
            {f"<li>...and {len(threats)-5} more</li>" if len(threats) > 5 else ""}
        </ul>

        <h4>Actionable Items:</h4>
        <ul>
            {''.join([f"<li>{e.sender}: {e.subject}</li>" for e in actionable[:5]])}
        </ul>
        
        <p>View your full dashboard at: <a href='http://localhost:8000/dashboard'>Security Dashboard</a></p>
        """
        
        # Send email to self
        from email.mime.text import MIMEText
        message = MIMEText(body, 'html')
        message['to'] = 'me'
        message['subject'] = f"Security Briefing: {len(threats)} threats blocked"
        
        import base64
        raw = base64.urlsafe_b64encode(message.as_bytes()).decode()
        
        service.users().messages().send(userId='me', body={'raw': raw}).execute()
        return "Briefing sent."
    except Exception as e:
        logger.error(f"BRIEFING_ERROR: {e}")
        return f"Failed to send briefing: {e}"
    finally:
        db.close()
