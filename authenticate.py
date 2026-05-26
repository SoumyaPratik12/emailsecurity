from app.gmail.service import GmailService
import os

def run_auth():
    print("--- Gmail Security Agent: Initial Authentication ---")
    if not os.path.exists('credentials.json'):
        print("ERROR: 'credentials.json' not found!")
        print("Please download it from Google Cloud Console and place it in this folder.")
        return

    gmail = GmailService()
    print("Opening browser for authentication...")
    try:
        gmail.authenticate()
        print("\nSUCCESS: Authentication complete.")
        print("A 'token.json' file has been created. You can now run the Docker stack.")
    except Exception as e:
        print(f"\nFAILED: {e}")

if __name__ == "__main__":
    run_auth()
