from app.database.models import init_db, SessionLocal, User
import datetime

if __name__ == "__main__":
    print("Initializing database…")
    # Creates all tables: users, sender_trust, processed_emails,
    # threat_intelligence, AND agent_runs (new)
    init_db()

    # Create default user for multi-tenancy foundation
    db = SessionLocal()
    if not db.query(User).filter(User.id == 1).first():
        print("Creating default user…")
        default_user = User(
            id=1,
            email="default@user.com",
            risk_threshold=60.0,
        )
        db.add(default_user)
        db.commit()
        print("Default user created.")
    db.close()

    print("Database initialized successfully. Tables: users, sender_trust, processed_emails, threat_intelligence, agent_runs")
