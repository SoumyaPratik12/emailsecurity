from app.database.models import init_db, SessionLocal, User
import datetime

if __name__ == "__main__":
    print("Initializing database...")
    init_db()
    
    # Create default user for multi-tenancy foundation
    db = SessionLocal()
    if not db.query(User).filter(User.id == 1).first():
        print("Creating default user...")
        default_user = User(
            id=1,
            email="default@user.com",
            risk_threshold=60.0
        )
        db.add(default_user)
        db.commit()
        print("Default user created.")
    db.close()
    
    print("Database initialized successfully.")
