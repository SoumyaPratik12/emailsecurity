import os
import json
import asyncio
import logging
import datetime
from typing import List, Optional
from fastapi import FastAPI, Depends, WebSocket, WebSocketDisconnect, Request, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.database.models import ProcessedEmail, SenderTrust, AgentRun, SessionLocal
from app.workers.tasks import process_new_emails

from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

# Setup Structured Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger("NEURAL-GATEWAY")

# Environment Validation
REQUIRED_ENV_VARS = ["OPENAI_API_KEY", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "DATABASE_URL", "REDIS_URL"]
missing_vars = [var for var in REQUIRED_ENV_VARS if not os.getenv(var)]
if missing_vars:
    logger.critical(f"CRITICAL: Missing required environment variables: {', '.join(missing_vars)}")

app = FastAPI(title="GMAIL-SEC // NEURAL-GATEWAY")

# Webhook Payload Schema
class PubSubMessage(BaseModel):
    message: dict
    subscription: Optional[str] = None

# WebSocket Connection Manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WEBSOCKET: New connection established. Active: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"WEBSOCKET: Connection severed. Active: {len(self.active_connections)}")

    async def broadcast(self, message: str):
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception as e:
                logger.error(f"WEBSOCKET_BROADCAST_ERROR: {e}")

manager = ConnectionManager()

# Separate manager for agent heartbeat channel
heartbeat_manager = ConnectionManager()


@app.websocket("/ws/forensics")
async def websocket_endpoint(websocket: WebSocket):
    """Real-time forensic event stream for the dashboard event log."""
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WEBSOCKET_ERROR: {e}")
        manager.disconnect(websocket)


@app.websocket("/ws/agent")
async def agent_ws_endpoint(websocket: WebSocket):
    """Agent heartbeat stream — broadcasts cycle start/done and 60-s pings."""
    await heartbeat_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        heartbeat_manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"AGENT_WS_ERROR: {e}")
        heartbeat_manager.disconnect(websocket)


# Redis Pub/Sub bridge — forensic events
async def _redis_forensic_listener():
    import redis.asyncio as aioredis
    from app.workers.tasks import REDIS_URL
    try:
        r = aioredis.from_url(REDIS_URL)
        pubsub = r.pubsub()
        await pubsub.subscribe("forensic_events")
        logger.info("REDIS_BRIDGE[forensics]: listening")
        while True:
            try:
                msg = await pubsub.get_message(ignore_subscribe_messages=True)
                if msg:
                    await manager.broadcast(msg["data"].decode("utf-8"))
            except Exception as e:
                logger.error(f"REDIS_FORENSIC_ERROR: {e}")
            await asyncio.sleep(0.1)
    except Exception as e:
        logger.critical(f"REDIS_FORENSIC_CRITICAL: {e}")


# Redis Pub/Sub bridge — agent heartbeat
async def _redis_heartbeat_listener():
    import redis.asyncio as aioredis
    from app.workers.tasks import REDIS_URL
    try:
        r = aioredis.from_url(REDIS_URL)
        pubsub = r.pubsub()
        await pubsub.subscribe("agent_heartbeat")
        logger.info("REDIS_BRIDGE[heartbeat]: listening")
        while True:
            try:
                msg = await pubsub.get_message(ignore_subscribe_messages=True)
                if msg:
                    await heartbeat_manager.broadcast(msg["data"].decode("utf-8"))
            except Exception as e:
                logger.error(f"REDIS_HEARTBEAT_ERROR: {e}")
            await asyncio.sleep(0.1)
    except Exception as e:
        logger.critical(f"REDIS_HEARTBEAT_CRITICAL: {e}")


@app.on_event("startup")
async def startup_event():
    asyncio.create_task(_redis_forensic_listener())
    asyncio.create_task(_redis_heartbeat_listener())

# Real-Time Ingestion Webhook
@app.post("/api/gmail/webhook")
async def gmail_webhook(payload: PubSubMessage):
    """Ingests Pub/Sub push notifications from Google with strict validation."""
    try:
        message_data = payload.message.get('data')
        if not message_data:
            raise HTTPException(status_code=400, detail="Invalid Pub/Sub message: missing data")
            
        import base64
        decoded_data = json.loads(base64.b64decode(message_data).decode('utf-8'))
        email_address = decoded_data.get('emailAddress')
        history_id = decoded_data.get('historyId')
        
        logger.info(f"REAL-TIME: Received update for {email_address} (History: {history_id})")
        # Trigger the specialized real-time worker task
        process_new_emails.delay() 
        
        return {"status": "accepted"}
    except Exception as e:
        logger.error(f"WEBHOOK_INGESTION_ERROR: {e}")
        raise HTTPException(status_code=500, detail="Internal ingestion error")

# Mount static files for the dashboard
app.mount("/static", StaticFiles(directory="static"), name="static")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.get("/dashboard")
async def dashboard():
    return FileResponse("static/index.html")

@app.get("/")
async def root():
    return {"message": "Welcome to the AI-Powered Gmail Security Agent API", "dashboard": "/dashboard"}

@app.post("/sync")
async def trigger_sync():
    """
    Manually trigger a full agent cycle (processes ALL unread emails).
    Runs synchronously so it works without Celery/Redis for local testing.
    """
    try:
        logger.info("MANUAL SYNC: triggered via API")
        from app.agent.loop import run_agent_cycle
        result = run_agent_cycle(max_emails=50)
        return {"message": "Agent cycle completed", "result": result}
    except Exception as e:
        import traceback
        error_detail = traceback.format_exc()
        logger.error(f"SYNC ERROR: {error_detail}")
        return {"message": f"Sync failed: {str(e)}", "detail": error_detail}


# ------------------------------------------------------------------
# Agent observability endpoints
# ------------------------------------------------------------------

@app.get("/api/agent/status")
async def get_agent_status(db: Session = Depends(get_db)):
    """
    Returns the live status of the autonomous agent.
    Used by the dashboard to render the Agent Status panel.
    """
    last_run = db.query(AgentRun).order_by(AgentRun.id.desc()).first()
    total_runs = db.query(AgentRun).count()
    total_emails = db.query(ProcessedEmail).count()
    total_threats = db.query(ProcessedEmail).filter(
        ProcessedEmail.classification == "THREAT"
    ).count()

    if last_run:
        # Determine if the agent is "stale" (no run in > 10 min)
        finished = last_run.finished_at or last_run.started_at
        if finished.tzinfo is None:
            finished = finished.replace(tzinfo=datetime.timezone.utc)
        age_seconds = (
            datetime.datetime.now(datetime.timezone.utc) - finished
        ).total_seconds()
        is_stale = age_seconds > 600  # > 10 minutes
        computed_status = (
            "RUNNING" if last_run.status == "RUNNING"
            else ("STALE" if is_stale else last_run.status)
        )
    else:
        age_seconds = None
        is_stale = False
        computed_status = "NOT_STARTED"

    return {
        "agent_status": computed_status,
        "last_run": {
            "id": last_run.id if last_run else None,
            "started_at": str(last_run.started_at) if last_run else None,
            "finished_at": str(last_run.finished_at) if last_run else None,
            "emails_processed": last_run.emails_processed if last_run else 0,
            "threats_blocked": last_run.threats_blocked if last_run else 0,
            "errors": last_run.errors if last_run else 0,
            "status": last_run.status if last_run else None,
            "age_seconds": int(age_seconds) if age_seconds is not None else None,
        },
        "lifetime_stats": {
            "total_runs": total_runs,
            "total_emails_processed": total_emails,
            "total_threats_blocked": total_threats,
        },
        "next_run_in_seconds": max(0, 300 - int(age_seconds)) if age_seconds is not None else 300,
    }


@app.get("/api/agent/logs")
async def get_agent_logs(limit: int = 20, db: Session = Depends(get_db)):
    """Returns the most recent agent run records for the dashboard run history panel."""
    runs = (
        db.query(AgentRun)
        .order_by(AgentRun.id.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "started_at": str(r.started_at),
            "finished_at": str(r.finished_at) if r.finished_at else None,
            "duration_seconds": (
                int((r.finished_at - r.started_at).total_seconds())
                if r.finished_at else None
            ),
            "emails_processed": r.emails_processed,
            "threats_blocked": r.threats_blocked,
            "errors": r.errors,
            "status": r.status,
            "error_msg": r.error_msg,
        }
        for r in runs
    ]

# ------------------------------------------------------------------
# Review Queue endpoints
# ------------------------------------------------------------------

@app.get("/api/review-queue")
async def get_review_queue(db: Session = Depends(get_db)):
    """
    Returns emails queued for human review (action=REVIEW, not yet decided).
    These are moderate-risk emails (score 40-70) the agent wasn't confident about.
    """
    pending = (
        db.query(ProcessedEmail)
        .filter(
            ProcessedEmail.action_taken == "REVIEW",
            ProcessedEmail.reviewed == False,       # noqa: E712
        )
        .order_by(ProcessedEmail.processed_at.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": e.id,
            "message_id": e.message_id,
            "sender": e.sender,
            "subject": e.subject,
            "risk_score": e.risk_score,
            "risk_reasons": e.risk_reasons,
            "summary": e.summary,
            "domain_age_days": e.domain_age_days,
            "attachment_risk": e.attachment_risk,
            "processed_at": str(e.processed_at),
        }
        for e in pending
    ]


@app.get("/api/review-queue/count")
async def get_review_queue_count(db: Session = Depends(get_db)):
    count = (
        db.query(ProcessedEmail)
        .filter(
            ProcessedEmail.action_taken == "REVIEW",
            ProcessedEmail.reviewed == False,       # noqa: E712
        )
        .count()
    )
    return {"pending": count}


@app.post("/api/review-queue/{msg_id}/approve")
async def approve_review(msg_id: str, db: Session = Depends(get_db)):
    """
    Approve a queued email → move to inbox + trust the sender.
    """
    from app.gmail.service import GmailService
    from app.learning.trust_engine import BehavioralTrustEngine

    email = db.query(ProcessedEmail).filter(ProcessedEmail.message_id == msg_id).first()
    if not email:
        raise HTTPException(status_code=404, detail="Email not found")

    try:
        gmail = GmailService()
        gmail.authenticate()
        gmail.move_to_inbox(msg_id)
    except Exception as exc:
        logger.warning(f"APPROVE: Gmail move failed for {msg_id}: {exc}")

    # Boost sender trust
    trust_engine = BehavioralTrustEngine(db)
    trust_engine.update_history(email.sender, action="replied")

    # Update semantic memory
    try:
        from app.memory.semantic_store import get_store
        get_store().add_sender(email=email.sender, trust_score=-40.0, is_trusted=True)
        get_store().save()
    except Exception:
        pass

    email.reviewed         = True
    email.review_decision  = "APPROVED"
    email.reviewed_at      = datetime.datetime.now(datetime.timezone.utc)
    email.classification   = "IMPORTANT"
    email.action_taken     = "RESTORED"
    db.commit()
    return {"message": f"Email approved and moved to inbox. Sender trust updated."}


@app.post("/api/review-queue/{msg_id}/reject")
async def reject_review(msg_id: str, db: Session = Depends(get_db)):
    """
    Reject a queued email → quarantine + blacklist sender domain.
    """
    from app.gmail.service import GmailService
    from app.database.models import ThreatIntelligence

    email = db.query(ProcessedEmail).filter(ProcessedEmail.message_id == msg_id).first()
    if not email:
        raise HTTPException(status_code=404, detail="Email not found")

    try:
        gmail = GmailService()
        gmail.authenticate()
        label = gmail.create_label("Security Quarantine")
        if label:
            gmail.quarantine_message(msg_id, label["id"])
    except Exception as exc:
        logger.warning(f"REJECT: Gmail quarantine failed for {msg_id}: {exc}")

    # Blacklist domain
    sender_domain = email.sender.split("@")[-1].strip(">").strip()
    if not db.query(ThreatIntelligence).filter(ThreatIntelligence.value == sender_domain).first():
        db.add(ThreatIntelligence(type="domain", value=sender_domain, risk_level="HIGH"))

    email.reviewed         = True
    email.review_decision  = "REJECTED"
    email.reviewed_at      = datetime.datetime.now(datetime.timezone.utc)
    email.classification   = "THREAT"
    email.action_taken     = "QUARANTINE"
    db.commit()
    return {"message": f"Email rejected and quarantined. Domain {sender_domain} flagged."}


@app.post("/api/policy/reload")
async def reload_policy():
    """Hot-reload policy.yaml without restarting the server."""
    try:
        from app.policy.engine import PolicyEngine
        from app.agent.loop import _get_policy
        engine = _get_policy()
        engine.reload()
        return {"message": f"Policy reloaded. {len(engine.rules)} rules active."}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/clean-not-required")
async def clean_not_required(db: Session = Depends(get_db)):
    """Archives all processed emails that were marked as NOT REQUIRED."""
    from app.gmail.service import GmailService
    gmail = GmailService()
    service = gmail.authenticate()
    
    targets = db.query(ProcessedEmail).filter(ProcessedEmail.classification == "NOT REQUIRED").all()
    count = 0
    for email in targets:
        try:
            # Archiving in Gmail means removing the INBOX label
            service.users().messages().modify(
                userId='me',
                id=email.message_id,
                body={'removeLabelIds': ['INBOX']}
            ).execute()
            count += 1
        except Exception as e:
            print(f"Failed to archive {email.message_id}: {e}")
            
    return {"message": f"Successfully archived {count} emails"}

@app.get("/emails")
async def get_processed_emails(
    classification: str = None, 
    category: str = None, 
    search: str = None,
    db: Session = Depends(get_db)
):
    query = db.query(ProcessedEmail)
    if classification:
        query = query.filter(ProcessedEmail.classification == classification)
    if category:
        query = query.filter(ProcessedEmail.category == category)
    if search:
        query = query.filter(
            (ProcessedEmail.sender.contains(search)) | 
            (ProcessedEmail.subject.contains(search))
        )
    return query.order_by(ProcessedEmail.processed_at.desc()).limit(50).all()

@app.get("/api/analytics/summary")
async def get_analytics_summary(db: Session = Depends(get_db)):
    """Provides aggregated data for dashboard charts."""
    from sqlalchemy import func
    
    # Classification distribution
    class_dist = db.query(
        ProcessedEmail.classification, 
        func.count(ProcessedEmail.id)
    ).group_by(ProcessedEmail.classification).all()
    
    # Recent trend (last 7 days)
    import datetime
    seven_days_ago = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=7)
    trend = db.query(
        func.date(ProcessedEmail.processed_at).label('date'),
        func.count(ProcessedEmail.id).label('count')
    ).filter(ProcessedEmail.processed_at >= seven_days_ago)\
     .group_by('date')\
     .order_by('date').all()

    return {
        "classifications": {c: count for c, count in class_dist},
        "trend": [{"date": str(t.date), "count": t.count} for t in trend]
    }

@app.get("/trust-graph")
async def get_trust_graph(db: Session = Depends(get_db)):
    return db.query(SenderTrust).all()

@app.post("/send-briefing")
async def trigger_briefing():
    """Manually trigger the daily briefing email."""
    from app.workers.tasks import send_daily_briefing
    result = send_daily_briefing()
    return {"message": result}

@app.post("/emails/{msg_id}/restore")
async def restore_email(msg_id: str, db: Session = Depends(get_db)):
    """Restores an email from Trash or Quarantine back to the Inbox."""
    from app.gmail.service import GmailService
    from app.learning.trust_engine import BehavioralTrustEngine
    
    email = db.query(ProcessedEmail).filter(ProcessedEmail.message_id == msg_id).first()
    if not email:
        return {"error": "Email not found"}, 404
        
    gmail = GmailService()
    gmail.authenticate()
    
    # 1. Untrash if it was deleted
    if email.action_taken == "DANGEROUS":
        gmail.untrash_message(msg_id)
    
    # 2. Move to Inbox and remove Quarantine labels
    quarantine_label = gmail.create_label("Security Quarantine")
    gmail.move_to_inbox(msg_id, remove_labels=[quarantine_label['id']] if quarantine_label else None)
    
    # 3. Update Database
    email.classification = "IMPORTANT"
    email.action_taken = "RESTORED"
    
    # 4. Update Trust (User manually restored this, so trust the sender)
    trust_engine = BehavioralTrustEngine(db)
    trust_engine.update_history(email.sender, action='replied') # Treat as a positive interaction
    
    db.commit()
    return {"message": "Email restored to inbox and sender trust updated"}

@app.post("/emails/{msg_id}/report")
async def report_phishing(msg_id: str, db: Session = Depends(get_db)):
    """Reports an email as phishing, permanently deletes it, and blacklists the domain."""
    from app.gmail.service import GmailService
    from app.database.models import ThreatIntelligence
    
    email = db.query(ProcessedEmail).filter(ProcessedEmail.message_id == msg_id).first()
    if not email:
        return {"error": "Email not found"}, 404
        
    gmail = GmailService()
    gmail.authenticate()
    
    # 1. Permanently delete from Gmail (Total Block)
    gmail.delete_message(msg_id)
    
    # 2. Add to Threat Intelligence (Blacklist Domain)
    sender_domain = email.sender.split('@')[-1]
    if not db.query(ThreatIntelligence).filter(ThreatIntelligence.value == sender_domain).first():
        intel = ThreatIntelligence(type='domain', value=sender_domain, risk_level="CRITICAL")
        db.add(intel)
    
    # 3. Update local record
    email.classification = "THREAT"
    email.action_taken = "PURGED"
    
    db.commit()
    return {"message": f"Message purged and domain {sender_domain} blacklisted permanently"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
