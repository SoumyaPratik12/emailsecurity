import re
from urllib.parse import urlparse
from Levenshtein import distance

class PhishingHeuristics:
    def __init__(self):
        # Common high-target domains to check against
        self.target_domains = [
            'paypal.com', 'google.com', 'microsoft.com', 'apple.com', 
            'amazon.com', 'netflix.com', 'facebook.com', 'bankofamerica.com'
        ]
        # Common high-target brands for impersonation detection
        self.protected_brands = {
            'paypal': 'paypal.com',
            'amazon': 'amazon.com',
            'apple': 'apple.com',
            'microsoft': 'microsoft.com',
            'google': 'google.com',
            'netflix': 'netflix.com',
            'wellsfargo': 'wellsfargo.com',
            'chase': 'chase.com',
            'hsbc': 'hsbc.com',
            'binance': 'binance.com',
            'coinbase': 'coinbase.com'
        }

    def check_impersonation(self, headers):
        """Detects if the sender display name claims to be a brand but the domain is different."""
        from_val = next((h['value'] for h in headers if h['name'].lower() == 'from'), '').lower()
        if not from_val:
            return False

        # Extract display name and email
        display_name = ""
        email = from_val
        if '<' in from_val:
            display_name = from_val.split('<')[0].strip()
            email = from_val.split('<')[-1].strip('>')

        domain = email.split('@')[-1]

        for brand, legit_domain in self.protected_brands.items():
            if brand in display_name or brand in email.split('@')[0]:
                if domain != legit_domain and legit_domain not in domain:
                    return True # Flag as impersonation
        return False

    def extract_urls(self, text):
        """Extracts all URLs from the email body."""
        return re.findall(r'(https?://[^\s<>"]+)', text)


    def is_lookalike_domain(self, domain):
        """
        Detects if a domain is a lookalike (typosquatting/homograph).
        Example: paypaI.com (with capital I) vs paypal.com
        """
        domain = domain.lower()
        for target in self.target_domains:
            if domain == target:
                return False # Exact match is fine
            
            # Check Levenshtein distance
            d = distance(domain, target)
            if 0 < d <= 2:
                return True
        return False

    def check_urls(self, urls):
        """Analyzes a list of URLs for suspicious patterns."""
        results = []
        for url in urls:
            parsed = urlparse(url)
            domain = parsed.netloc
            if self.is_lookalike_domain(domain):
                results.append({'url': url, 'reason': 'lookalike_domain'})
            
            # Check for suspicious TLDs or patterns
            if domain.endswith(('.xyz', '.top', '.buzz', '.gq', '.tk')):
                results.append({'url': url, 'reason': 'suspicious_tld'})
        
        return results

    def parse_auth_headers(self, headers):
        """
        Analyzes Gmail headers for SPF, DKIM, and DMARC results.
        Gmail provides these in the 'Authentication-Results' header.
        """
        auth_results = {
            'spf': 'unknown',
            'dkim': 'unknown',
            'dmarc': 'unknown'
        }
        
        for header in headers:
            if header['name'] == 'Authentication-Results':
                value = header['value'].lower()
                if 'spf=pass' in value: 
                    auth_results['spf'] = 'pass'
                elif 'spf=fail' in value: 
                    auth_results['spf'] = 'fail'
                
                if 'dkim=pass' in value: 
                    auth_results['dkim'] = 'pass'
                elif 'dkim=fail' in value: 
                    auth_results['dkim'] = 'fail'
                
                if 'dmarc=pass' in value: 
                    auth_results['dmarc'] = 'pass'
                elif 'dmarc=fail' in value: 
                    auth_results['dmarc'] = 'fail'
        
        return auth_results

    def check_reply_to_mismatch(self, headers):
        """Detects if the Reply-To header differs significantly from the From header."""
        from_email = next((h['value'] for h in headers if h['name'].lower() == 'from'), '').lower()
        reply_to = next((h['value'] for h in headers if h['name'].lower() == 'reply-to'), '').lower()
        
        if not reply_to:
            return False
            
        # Extract email between brackets if present
        def extract(email):
            match = re.search(r'<([^>]+)>', email)
            return match.group(1) if match else email.strip()
            
        from_clean = extract(from_email)
        reply_clean = extract(reply_to)
        
        return from_clean != reply_clean

    def check_attachments(self, payload):
        """Scans message payload for dangerous attachment types."""
        dangerous_exts = ['.exe', '.scr', '.bat', '.vbs', '.js', '.jar', '.docm', '.xlsm']
        found_dangerous = []
        
        def walk_parts(parts):
            for part in parts:
                filename = part.get('filename')
                if filename:
                    ext = '.' + filename.split('.')[-1].lower() if '.' in filename else ''
                    if ext in dangerous_exts:
                        found_dangerous.append(filename)
                if 'parts' in part:
                    walk_parts(part['parts'])
                    
        if 'parts' in payload:
            walk_parts(payload['parts'])
            
        return found_dangerous
