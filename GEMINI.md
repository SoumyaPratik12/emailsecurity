# AI-Powered Gmail Security & Inbox Management Agent

## Overview
An autonomous email security agent that integrates with Gmail to provide contextual scam detection, automated hygiene, and subscription management using AI-driven risk scoring and behavioral learning.

## Core Features (Phase 1 MVP)
- **Gmail Integration:** OAuth2 authentication and email fetching.
- **Phishing Detection:** AI-driven analysis of email content, headers, and URLs.
- **Risk Scoring:** Weighted scoring system (SPF/DKIM/DMARC + AI Analysis).
- **Automated Actions:** Safe deletion, quarantine, and intelligent categorization.
- **Subscription Cleanup:** Unsubscribe automation and promotional hygiene.

## Tech Stack
- **Backend:** Python 3.11+, FastAPI
- **AI/ML:** OpenAI API, HuggingFace Transformers, Scikit-learn
- **Database:** PostgreSQL (with SQLAlchemy/Tortoise), Redis
- **Queue:** Celery
- **Security:** Google OAuth2, Gmail API

## Architecture
```text
app/
├── api/                # FastAPI routes
├── gmail/              # Gmail API integration logic
├── ai_engine/          # AI classification and risk scoring
├── phishing_detection/ # Specialized phishing detection logic
├── unsubscribe/        # Subscription management
├── risk_engine/        # Risk scoring calculation
├── learning/           # Behavioral learning models
├── database/           # Models and DB configuration
└── workers/            # Celery tasks
```

## Engineering Standards
- **Testing:** Pytest for unit and integration tests.
- **Linting/Formatting:** Ruff for linting and formatting.
- **Documentation:** Google-style docstrings.
- **Security:** Never store raw email bodies longer than necessary; encrypt OAuth tokens.
