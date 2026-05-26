from app.database.models import SenderTrust
import datetime

class BehavioralTrustEngine:
    def __init__(self, db_session, user_id=1):
        self.db = db_session
        self.user_id = user_id

    def update_history(self, sender_email, action='received'):
        """Updates the interaction history for a sender in the database."""
        record = self.db.query(SenderTrust).filter(
            SenderTrust.email == sender_email,
            SenderTrust.user_id == self.user_id
        ).first()
        
        if not record:
            record = SenderTrust(email=sender_email, user_id=self.user_id, sent_count=0, replied_count=0)
            self.db.add(record)
        
        if action == 'received':
            record.sent_count += 1
        elif action == 'replied':
            record.replied_count += 1
            # Auto-trust if we've replied multiple times
            if record.replied_count >= 2:
                record.is_trusted = True
        
        record.last_seen = datetime.datetime.now(datetime.timezone.utc)
        self.db.commit()
        return record

    def get_trust_score(self, sender_email):
        """Returns a trust adjustment based on database history."""
        record = self.db.query(SenderTrust).filter(
            SenderTrust.email == sender_email,
            SenderTrust.user_id == self.user_id
        ).first()
        
        if not record:
            return 0 # Neutral
        
        if record.is_trusted:
            return -40 # Significant risk reduction
        
        if record.sent_count > 5:
            return -20 # Moderate risk reduction
            
        return 0
