import os
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

class EmailClassifier:
    def __init__(self, api_key=None):
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if self.api_key:
            self.client = OpenAI(api_key=self.api_key)
        else:
            self.client = None

    def _local_classify(self, subject, body):
        """Robust local fallback classification for when AI is unavailable."""
        combined = (subject + " " + body).lower()
        
        # 1. Detect Intent (Actionable vs Informational)
        action_keywords = [
            '?', 'can you', 'please', 'schedule', 'meeting', 'zoom', 'call',
            'action required', 'urgent', 'task', 'review', 'verify', 'feedback',
            'question', 'invoice', 'payment'
        ]
        intent = "INFORMATIONAL"
        if any(kw in combined for kw in action_keywords):
            intent = "ACTIONABLE"
            
        # 2. Detect Security Risk (Phishing/Scams)
        risk_keywords = [
            'verify account', 'unusual activity', 'suspicious login', 
            'reset password', 'gift card', 'crypto', 'bitcoin', 'wire transfer',
            'urgent action', 'immediate attention', 'prize', 'winner'
        ]
        classification = "SAFE"
        confidence = 0.8
        
        if any(kw in combined for kw in risk_keywords):
            classification = "SUSPICIOUS"
            confidence = 0.6
            
        # 3. Simple Summary
        summary = f"Locally analyzed: {subject[:50]}..."
        
        return {
            "classification": classification,
            "confidence": confidence,
            "intent": intent,
            "summary": summary
        }

    def classify_content(self, subject, body, image_data=None):
        """
        Classifies email content using gpt-4o-mini for multi-modal analysis.
        Can analyze both text and base64 encoded image attachments.
        """
        if not self.client:
            return self._local_classify(subject, body)

        try:
            messages = [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"Subject: {subject}\n\nBody: {body}\n\n"
                                "Analyze this email for security risks (phishing, social engineering, impersonation) and intent. "
                                "Pay close attention to urgency, manipulative language, or suspicious requests. "
                                "Return a JSON with:\n"
                                "1. 'classification': (SAFE, SUSPICIOUS, DANGEROUS)\n"
                                "2. 'confidence': (0-1)\n"
                                "3. 'intent': (ACTIONABLE, INFORMATIONAL)\n"
                                "4. 'summary': A 1-sentence summary.\n"
                                "5. 'impersonation_detected': boolean"
                            )
                        }
                    ]
                }
            ]

            if image_data:
                messages[0]["content"].append({
                    "type": "image_url",
                    "image_url": {"url": f"data:image/png;base64,{image_data}"}
                })

            response = self.client.chat.completions.create(
                model="gpt-4o-mini",
                messages=messages,
                response_format={"type": "json_object"},
                timeout=20.0
            )
            import json
            content = response.choices[0].message.content
            if not content:
                raise ValueError("Empty response")
            
            result = json.loads(content)
            return {
                "classification": result.get("classification", "UNKNOWN"),
                "confidence": result.get("confidence", 0.0),
                "intent": result.get("intent", "INFORMATIONAL"),
                "summary": result.get("summary", "Analysis complete."),
                "impersonation": result.get("impersonation_detected", False)
            }
        except Exception as e:
            error_msg = str(e).lower()
            if "quota" in error_msg or "429" in error_msg:
                print("WARNING: OpenAI Quota exceeded. Using Local Engine.")
            else:
                print(f"AI Error: {e}. Using local fallback.")
                
            return self._local_classify(subject, body)
