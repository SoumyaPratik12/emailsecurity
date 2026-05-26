import os
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

# If modifying these scopes, delete the file token.json.
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']

class GmailService:
    def __init__(self, credentials_path='credentials.json', token_path='token.json'):
        self.credentials_path = credentials_path
        self.token_path = token_path
        self.creds = None
        self.service = None

    def authenticate(self):
        """Authenticates the user and returns the Gmail API service object."""
        if os.path.exists(self.token_path):
            self.creds = Credentials.from_authorized_user_file(self.token_path, SCOPES)
        
        # If there are no (valid) credentials available, let the user log in.
        if not self.creds or not self.creds.valid:
            if self.creds and self.creds.expired and self.creds.refresh_token:
                self.creds.refresh(Request())
            else:
                flow = InstalledAppFlow.from_client_secrets_file(
                    self.credentials_path, SCOPES)
                self.creds = flow.run_local_server(port=0)
            
            # Save the credentials for the next run
            with open(self.token_path, 'w') as token:
                token.write(self.creds.to_json())

        self.service = build('gmail', 'v1', credentials=self.creds)
        return self.service

    def list_messages(self, user_id='me', query=''):
        """List all Messages of the user's mailbox matching the query."""
        try:
            results = self.service.users().messages().list(userId=user_id, q=query).execute()
            messages = results.get('messages', [])
            return messages
        except Exception as e:
            print(f'An error occurred: {e}')
            return []

    def get_message(self, message_id, user_id='me'):
        """Get a Message with ID."""
        try:
            message = self.service.users().messages().get(userId=user_id, id=message_id).execute()
            return message
        except Exception as e:
            print(f'An error occurred: {e}')
            return None

    def get_attachment(self, message_id, attachment_id, user_id='me'):
        """Get an attachment by ID."""
        try:
            attachment = self.service.users().messages().attachments().get(
                userId=user_id, messageId=message_id, id=attachment_id).execute()
            return attachment.get('data') # Base64 encoded
        except Exception as e:
            print(f'Error fetching attachment: {e}')
            return None

    def create_label(self, label_name, user_id='me'):
        """Creates a new label for the user."""
        try:
            label = {
                'name': label_name,
                'labelListVisibility': 'labelShow',
                'messageListVisibility': 'show'
            }
            return self.service.users().labels().create(userId=user_id, body=label).execute()
        except Exception as e:
            # If label already exists, fetch it
            results = self.service.users().labels().list(userId=user_id).execute()
            for lbl in results.get('labels', []):
                if lbl['name'] == label_name:
                    return lbl
            print(f'Error creating label: {e}')
            return None

    def quarantine_message(self, message_id, label_id, user_id='me'):
        """Moves a message to quarantine by adding the quarantine label and removing INBOX."""
        try:
            self.service.users().messages().modify(
                userId=user_id,
                id=message_id,
                body={
                    'addLabelIds': [label_id],
                    'removeLabelIds': ['INBOX']
                }
            ).execute()
            return True
        except Exception as e:
            print(f'Error quarantining message: {e}')
            return False

    def untrash_message(self, message_id, user_id='me'):
        """Restores a message from the Trash."""
        try:
            self.service.users().messages().untrash(userId=user_id, id=message_id).execute()
            return True
        except Exception as e:
            print(f'Error untrashing message: {e}')
            return False

    def move_to_inbox(self, message_id, remove_labels=None, user_id='me'):
        """Moves a message back to the Inbox and removes other specified labels."""
        try:
            body = {'addLabelIds': ['INBOX']}
            if remove_labels:
                body['removeLabelIds'] = remove_labels
            
            self.service.users().messages().modify(
                userId=user_id,
                id=message_id,
                body=body
            ).execute()
            return True
        except Exception as e:
            print(f'Error moving to Inbox: {e}')
            return False

    def report_spam(self, message_id, user_id='me'):
        """Reports a message as Spam by moving it to the SPAM folder."""
        try:
            self.service.users().messages().modify(
                userId=user_id,
                id=message_id,
                body={
                    'addLabelIds': ['SPAM'],
                    'removeLabelIds': ['INBOX']
                }
            ).execute()
            return True
        except Exception as e:
            print(f'Error reporting spam: {e}')
            return False

    def delete_message(self, message_id, user_id='me'):
        """Permanently deletes a message. BE CAREFUL: This cannot be undone."""
        try:
            self.service.users().messages().delete(userId=user_id, id=message_id).execute()
            return True
        except Exception as e:
            print(f'Error permanently deleting message: {e}')
            return False
