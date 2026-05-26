import os
import json
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
from dotenv import load_dotenv

load_dotenv()

# If modifying these scopes, delete the file token.json.
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']

def activate_realtime_watch():
    """Tells Google to start pushing real-time notifications to your webhook."""
    creds = None
    if os.path.exists('token.json'):
        creds = Credentials.from_authorized_user_file('token.json', SCOPES)
    
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.request(Request())
        else:
            print("Error: No valid token.json found. Please run the app first to authenticate.")
            return

    service = build('gmail', 'v1', credentials=creds)
    
    # Replace with your actual project ID and topic name
    # Format: projects/{project_id}/topics/{topic_name}
    topic_name = input("Enter your Google Pub/Sub Topic Name (e.g., projects/my-project/topics/gmail-defense): ")
    
    try:
        request = {
            'labelIds': ['INBOX', 'SPAM', 'PROMOTIONS'],
            'topicName': topic_name
        }
        res = service.users().watch(userId='me', body=request).execute()
        print("\n[ SUCCESS ] Real-time watch activated!")
        print(f"Expiration: {res.get('expiration')}")
        print("Google is now pushing new emails to your webhook autonomously.")
    except Exception as e:
        print(f"\n[ ERROR ] Failed to activate watch: {e}")

if __name__ == "__main__":
    activate_realtime_watch()
