import os
import json
import asyncio
import logging
from typing import List, Optional
from fastapi import FastAPI, Depends, WebSocket, WebSocketDisconnect, Request, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.database.models import ProcessedEmail, SenderTrust, SessionLocal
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
    # In a production environment, we might want to raise an exception here.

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

@app.websocket("/ws/forensics")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text() # Keep alive
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WEBSOCKET_ERROR: {e}")
        manager.disconnect(websocket)

# Redis Pub/Sub Listener for WebSockets
async def redis_listener():
    import redis.asyncio as redis
    from app.workers.tasks import REDIS_URL
    try:
        r = redis.from_url(REDIS_URL)
        pubsub = r.pubsub()
        await pubsub.subscribe("forensic_events")
        logger.info("REDIS_BRIDGE: Connected and listening for forensic events")
        while True:
            try:
                message = await pubsub.get_message(ignore_subscribe_messages=True)
                if message:
                    await manager.broadcast(message['data'].decode('utf-8'))
            except Exception as e:
                logger.error(f"REDIS_BRIDGE_LOOP_ERROR: {e}")
            await asyncio.sleep(0.1)
    except Exception as e:
        logger.critical(f"REDIS_BRIDGE_CRITICAL_FAILURE: {e}")

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(redis_listener())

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
    """Manually trigger the Gmail sync task. 
    Synchronous execution for easy local testing without Redis.
    """
    try:
        print("DEBUG: Sync endpoint triggered.")
        process_new_emails() 
        print("DEBUG: Sync process finished without crash.")
        return {"message": "Sync completed successfully"}
    except Exception as e:
        import traceback
        error_detail = traceback.format_exc()
        print(f"CRITICAL ERROR IN SYNC: {error_detail}")
        return {"message": f"Sync failed: {str(e)}", "detail": error_detail}, 500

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
