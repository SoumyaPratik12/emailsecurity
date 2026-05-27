from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean, DateTime, Text, event
from sqlalchemy.orm import sessionmaker, declarative_base
import datetime
import os
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./email_security.db")

# SQLite does not support pool_size/max_overflow — guard for both backends
_is_sqlite = DATABASE_URL.startswith("sqlite")

if _is_sqlite:
    engine = create_engine(
        DATABASE_URL,
        connect_args={"check_same_thread": False},
    )
else:
    engine = create_engine(
        DATABASE_URL,
        pool_size=10,
        max_overflow=20,
        pool_recycle=3600,
        pool_pre_ping=True,
    )

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    access_token = Column(String, nullable=True)
    refresh_token = Column(String, nullable=True)
    risk_threshold = Column(Float, default=60.0)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))


class SenderTrust(Base):
    __tablename__ = "sender_trust"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    email = Column(String, index=True)
    sent_count = Column(Integer, default=0)
    replied_count = Column(Integer, default=0)
    is_trusted = Column(Boolean, default=False)
    last_seen = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))


class ProcessedEmail(Base):
    __tablename__ = "processed_emails"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    message_id = Column(String, unique=True, index=True)
    sender = Column(String)
    subject = Column(String)
    risk_score = Column(Float)
    classification = Column(String)
    category = Column(String, nullable=True)
    summary = Column(String, nullable=True)
    risk_reasons = Column(String, nullable=True)
    action_taken = Column(String)
    unsubscribe_link = Column(String, nullable=True)
    processed_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))

    # Review queue fields (populated for REVIEW-action emails)
    reviewed = Column(Boolean, default=False, nullable=True)
    review_decision = Column(String, nullable=True)   # APPROVED | REJECTED
    reviewed_at = Column(DateTime, nullable=True)

    # Enhanced metadata
    domain_age_days = Column(Integer, nullable=True)
    attachment_risk = Column(String, nullable=True)   # LOW | MEDIUM | HIGH | CRITICAL


class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    type = Column(String)           # 'domain' or 'url'
    value = Column(String, unique=True, index=True)
    risk_level = Column(String, default="HIGH")
    last_seen = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))


class AgentRun(Base):
    """
    Records every autonomous agent cycle for full observability.
    Each Celery beat execution of `run_agent_cycle()` creates one row.
    """
    __tablename__ = "agent_runs"

    id = Column(Integer, primary_key=True, index=True)
    started_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    finished_at = Column(DateTime, nullable=True)
    emails_processed = Column(Integer, default=0)
    threats_blocked = Column(Integer, default=0)
    errors = Column(Integer, default=0)
    # RUNNING | COMPLETED | ERROR
    status = Column(String, default="RUNNING")
    error_msg = Column(Text, nullable=True)


def init_db():
    Base.metadata.create_all(bind=engine)
