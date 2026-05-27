from app.database.models import init_db, SessionLocal, User, engine
import datetime

if __name__ == "__main__":
    print("Initializing database…")
    init_db()   # Creates all tables declared in models.py

    # Migrate existing processed_emails table (add new columns if absent)
    # This is safe to run on an existing DB — it skips columns that already exist.
    from sqlalchemy import text
    new_columns = [
        ("reviewed",         "BOOLEAN DEFAULT 0"),
        ("review_decision",  "VARCHAR(32)"),
        ("reviewed_at",      "DATETIME"),
        ("domain_age_days",  "INTEGER"),
        ("attachment_risk",  "VARCHAR(16)"),
    ]
    with engine.connect() as conn:
        for col, col_type in new_columns:
            try:
                conn.execute(text(f"ALTER TABLE processed_emails ADD COLUMN {col} {col_type}"))
                conn.commit()
                print(f"  + Column added: processed_emails.{col}")
            except Exception:
                pass   # Already exists

    # Create semantic memory data directory
    import os
    os.makedirs("./data", exist_ok=True)

    # Create default user
    db = SessionLocal()
    if not db.query(User).filter(User.id == 1).first():
        print("Creating default user…")
        db.add(User(id=1, email="default@user.com", risk_threshold=60.0))
        db.commit()
        print("Default user created.")
    db.close()

    print("\nDatabase initialized successfully.")
    print("Tables: users, sender_trust, processed_emails, threat_intelligence, agent_runs")
    print("New columns: reviewed, review_decision, reviewed_at, domain_age_days, attachment_risk")
