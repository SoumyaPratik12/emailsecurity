import pytest
from app.risk_engine.engine import RiskScoreEngine
from app.phishing_detection.heuristics import PhishingHeuristics
from app.learning.trust_engine import BehavioralTrustEngine
from app.unsubscribe.manager import SubscriptionManager
from app.database.models import Base
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from urllib.parse import urlparse

# Setup in-memory database for testing
engine = create_engine("sqlite:///:memory:")
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base.metadata.create_all(bind=engine)

@pytest.fixture
def db_session():
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()

def test_full_security_pipeline_phishing(db_session):
    # Setup
    risk_engine = RiskScoreEngine()
    heuristics = PhishingHeuristics()
    trust_engine = BehavioralTrustEngine(db_session)
    
    # Simulate a sophisticated phishing email
    # Sender: security@paypaI.com (Lookalike)
    # Body: "Urgent: Your account is locked. Click here: http://paypaI.com/login"
    # Auth: SPF Fail
    
    headers = [{'name': 'Authentication-Results', 'value': 'spf=fail dkim=fail'}]
    body = "Urgent: Your account is locked. Click here: http://paypaI.com/login"
    sender = "security@paypaI.com"
    
    # 1. Check Heuristics
    urls = heuristics.extract_urls(body)
    has_lookalike = any(heuristics.is_lookalike_domain(urlparse(u).netloc) for u in urls)
    auth_results = heuristics.parse_auth_headers(headers)
    
    # 2. Check Trust (New sender = 0 adjustment)
    trust_adj = trust_engine.get_trust_score(sender)
    
    # 3. Calculate Final Risk
    factors = {
        'spf': auth_results['spf'],
        'dkim': auth_results['dkim'],
        'has_lookalike_domain': has_lookalike,
        'ai_classification': 'DANGEROUS', # Mocking AI result
        'trust_adjustment': trust_adj
    }
    
    score, reasons = risk_engine.calculate_score(factors)
    action = risk_engine.get_action(score)
    
    assert score >= 80
    assert action == "DANGEROUS"

def test_trusted_sender_reduction(db_session):
    risk_engine = RiskScoreEngine()
    trust_engine = BehavioralTrustEngine(db_session)
    
    sender = "boss@company.com"
    # Simulate history: we've replied 3 times
    trust_engine.update_history(sender, action='replied')
    trust_engine.update_history(sender, action='replied')
    trust_engine.update_history(sender, action='replied')
    
    trust_adj = trust_engine.get_trust_score(sender)
    
    # Even if AI is suspicious of a "Urgent" keyword, trust should lower it
    factors = {
        'spf': 'pass',
        'ai_classification': 'SUSPICIOUS', # +25
        'trust_adjustment': trust_adj      # -40
    }
    
    score, reasons = risk_engine.calculate_score(factors)
    assert score == 0 # (25 - 40 = -15, normalized to 0)
    assert risk_engine.get_action(score) == "SAFE"

def test_subscription_detection():
    manager = SubscriptionManager()
    headers = [
        {'name': 'List-Unsubscribe', 'value': '<https://unsubscribe.news.com/123>'},
        {'name': 'Precedence', 'value': 'bulk'}
    ]
    body = "Check out our weekly news! Click here to view in browser."
    
    assert manager.is_subscription(headers, body) is True
    assert manager.get_unsubscribe_link(headers, body) == "https://unsubscribe.news.com/123"

def test_advanced_heuristics():
    heuristics = PhishingHeuristics()
    risk_engine = RiskScoreEngine()
    
    # Test Reply-To mismatch
    headers = [
        {'name': 'From', 'value': 'Support <support@legit.com>'},
        {'name': 'Reply-To', 'value': 'scammer@evil.com'}
    ]
    assert heuristics.check_reply_to_mismatch(headers) is True
    
    # Test dangerous attachments
    payload = {
        'parts': [
            {'filename': 'invoice.pdf'},
            {'filename': 'urgent_update.exe'}
        ]
    }
    dangerous = heuristics.check_attachments(payload)
    assert 'urgent_update.exe' in dangerous
    
    # Test Risk Scoring with these factors
    factors = {
        'reply_to_mismatch': True,
        'dangerous_attachments': True,
        'ai_classification': 'SAFE',
        'trust_adjustment': 0
    }
    score, reasons = risk_engine.calculate_score(factors)
    # reply_to (25) + attachments (30) = 55
    assert score == 55
    assert risk_engine.get_action(score) == "REVIEW"
