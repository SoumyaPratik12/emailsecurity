import os
import httpx
from dotenv import load_dotenv

load_dotenv()

class VirusTotalService:
    def __init__(self, api_key=None):
        self.api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY")
        self.base_url = "https://www.virustotal.com/api/v3"

    def scan_url(self, url):
        """Scans a URL using VirusTotal and returns the risk level."""
        if not self.api_key:
            return False
            
        import base64
        # VT requires URLs to be base64 encoded without padding
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        
        headers = {
            "x-apikey": self.api_key
        }
        
        try:
            with httpx.Client() as client:
                response = client.get(f"{self.base_url}/urls/{url_id}", headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    stats = data['data']['attributes']['last_analysis_stats']
                    # Return True if any major engine flags it
                    return stats['malicious'] > 0 or stats['suspicious'] > 0
                return False
        except Exception as e:
            print(f"VirusTotal Error: {e}")
            return False

    def check_domain(self, domain):
        """Checks a domain reputation."""
        if not self.api_key:
            return False
            
        headers = {"x-apikey": self.api_key}
        try:
            with httpx.Client() as client:
                response = client.get(f"{self.base_url}/domains/{domain}", headers=headers)
                if response.status_code == 200:
                    data = response.json()
                    stats = data['data']['attributes']['last_analysis_stats']
                    return stats['malicious'] > 0
                return False
        except Exception as e:
            print(f"VT Domain Error: {e}")
            return False
