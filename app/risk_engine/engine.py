class RiskScoreEngine:
    def __init__(self):
        # Default weights for different risk factors
        self.weights = {
            'spf_failure': 20,
            'suspicious_url': 35,
            'virustotal_hit': 50,
            'known_scam_keywords': 15,
            'unknown_sender': 10,
            'brand_impersonation': 40,
            'attachment_executable': 30,
            'reply_to_mismatch': 25,
            'user_previously_trusted': -40
        }

    def calculate_score(self, factors):
        """
        Calculates a risk score based on provided factors.
        factors: dict containing results from heuristics, AI, and trust engines.
        Returns (score, reasons)
        """
        score = 0
        reasons = []
        
        # Authentication Failures
        if factors.get('spf') == 'fail': 
            score += self.weights['spf_failure']
            reasons.append("SPF Authentication Failed")
        if factors.get('dkim') == 'fail': 
            score += self.weights['spf_failure']
            reasons.append("DKIM Authentication Failed")
        
        # Heuristic Risks
        if factors.get('has_lookalike_domain'): 
            score += self.weights['suspicious_url']
            reasons.append("Lookalike Domain Detected")
        
        if factors.get('has_impersonation'):
            score += self.weights['brand_impersonation']
            reasons.append("Brand Impersonation Detected")
        
        # External Intel (VirusTotal)
        if factors.get('virustotal_malicious'):
            score += self.weights['virustotal_hit']
            reasons.append("VirusTotal flagged malicious URLs")

        if factors.get('has_suspicious_tld'): 
            score += 15
            reasons.append("Suspicious TLD (.xyz, .top, etc.)")
        if factors.get('reply_to_mismatch'): 
            score += self.weights['reply_to_mismatch']
            reasons.append("Reply-To Mismatch Detected")
        if factors.get('dangerous_attachments'): 
            score += self.weights['attachment_executable']
            reasons.append("Dangerous Attachment Detected")
        
        # AI Classification
        ai_class = factors.get('ai_classification', 'SAFE')
        if ai_class == 'DANGEROUS': 
            score += 50
            reasons.append("AI flagged content as Malicious")
        elif ai_class == 'SUSPICIOUS': 
            score += 25
            reasons.append("AI flagged content as Suspicious")
        
        # Behavioral Trust (Negative weight reduces risk)
        trust_adj = factors.get('trust_adjustment', 0)
        score += trust_adj
        if trust_adj < 0:
            reasons.append(f"Trust Adjustment: {trust_adj} (Trusted Sender)")
        
        # Normalize score between 0 and 100
        return max(0, min(100, score)), reasons

    def get_action(self, score):
        """Determines the action to take based on the risk score."""
        if score <= 30:
            return "SAFE"
        elif score <= 60:
            return "REVIEW"
        else:
            return "DANGEROUS"
