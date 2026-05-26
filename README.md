# Gmail Security Agent

AI-powered autonomous agent for Gmail security and inbox management.

## Running with Docker (Recommended)

1.  **Configure Environment:**
    ```bash
    cp .env.example .env
    # Edit .env with your keys and credentials
    ```
2.  **Launch the Stack:**
    ```bash
    docker-compose up --build
    ```
3.  **Access the Dashboard:**
    Open `http://localhost:8000/dashboard` in your browser.

## Manual Setup (Development)

1.  **Initialize DB:** `python init_db.py`
2.  **Run API:** `uvicorn app.main:app --reload`
3.  **Run Worker:** `celery -A app.workers.tasks worker --loglevel=info`

## Features

- **AI Security Gateway:** GPT-powered contextual analysis.
- **Phishing Heuristics:** Levenshtein distance for lookalike domains.
- **Trust Graph:** Self-learning behavioral engine.
- **Subscription Management:** Automatic detection of newsletters.
- **Interactive Dashboard:** Real-time threat visualization.

## Project Structure

- `app/`: Core application logic.
  - `api/`: REST API endpoints.
  - `gmail/`: Gmail API integration.
  - `ai_engine/`: AI models and classification.
  - `phishing_detection/`: Heuristics and specialized checks.
  - `risk_engine/`: Weighted scoring logic.
- `models/`: Saved AI models.
- `tests/`: Unit and integration tests.
