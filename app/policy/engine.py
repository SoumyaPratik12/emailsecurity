"""
YAML Policy Engine
===================
Evaluates configurable rules from policy.yaml against per-email threat facts.
Replaces the hardcoded score thresholds that were baked into agent/loop.py.

Usage:
    engine = PolicyEngine()
    action, classification, reason = engine.evaluate(facts_dict)

Edit policy.yaml to change thresholds without touching code.
"""

import os
import logging
from typing import Tuple, List, Dict, Any

logger = logging.getLogger("POLICY-ENGINE")

# Resolve path relative to the repo root (two levels up from this file)
_HERE = os.path.dirname(__file__)
DEFAULT_POLICY_PATH = os.path.abspath(os.path.join(_HERE, "../../policy.yaml"))


class PolicyEngine:
    def __init__(self, policy_path: str = None):
        self.policy_path = policy_path or os.getenv("POLICY_PATH", DEFAULT_POLICY_PATH)
        self.rules: List[Dict[str, Any]] = []
        self.load()

    # ── Loading ────────────────────────────────────────────────
    def load(self):
        """Load rules from policy.yaml, fall back to built-in defaults."""
        try:
            import yaml
            with open(self.policy_path, "r") as f:
                config = yaml.safe_load(f)
            self.rules = sorted(
                config.get("rules", []),
                key=lambda r: r.get("priority", 99)
            )
            logger.info(f"POLICY: Loaded {len(self.rules)} rules from {self.policy_path}")
        except FileNotFoundError:
            logger.warning(f"POLICY: policy.yaml not found — using built-in defaults")
            self.rules = self._builtin_defaults()
        except ImportError:
            logger.warning("POLICY: PyYAML not installed — using built-in defaults")
            self.rules = self._builtin_defaults()
        except Exception as exc:
            logger.error(f"POLICY: Failed to load: {exc} — using built-in defaults")
            self.rules = self._builtin_defaults()

    def reload(self):
        """Hot-reload rules from disk (useful without restarting the server)."""
        self.load()

    def _builtin_defaults(self) -> List[Dict]:
        return [
            {"name": "Blacklisted Domain",    "priority": 1,  "conditions": {"domain_blacklisted": True},                     "action": "DELETE",    "classification": "THREAT",       "log_reason": "Domain blacklisted"},
            {"name": "VirusTotal Hit",         "priority": 2,  "conditions": {"virustotal_malicious": True},                   "action": "DELETE",    "classification": "THREAT",       "log_reason": "VirusTotal confirmed malicious"},
            {"name": "Critical Score",         "priority": 3,  "conditions": {"risk_score_gte": 90},                           "action": "DELETE",    "classification": "THREAT",       "log_reason": "Risk score >= 90"},
            {"name": "Macro Attachment",       "priority": 4,  "conditions": {"has_macros": True},                             "action": "QUARANTINE","classification": "REVIEW",       "log_reason": "VBA macros detected"},
            {"name": "High Score",             "priority": 5,  "conditions": {"risk_score_gte": 70},                           "action": "QUARANTINE","classification": "REVIEW",       "log_reason": "Risk score >= 70"},
            {"name": "Moderate Score - Review","priority": 6,  "conditions": {"risk_score_gte": 40, "risk_score_lt": 70},      "action": "REVIEW",    "classification": "REVIEW",       "log_reason": "Moderate risk — needs review"},
            {"name": "Promotional",            "priority": 7,  "conditions": {"ai_classification_in": ["PROMOTION","SOCIAL"],
                                                                               "risk_score_lt": 40},                            "action": "ARCHIVE",   "classification": "NOT REQUIRED", "log_reason": "Promotional content"},
            {"name": "Safe",                   "priority": 99, "conditions": {},                                                "action": "SAFE",      "classification": "INFORMATIONAL","log_reason": "No threats"},
        ]

    # ── Condition matching ─────────────────────────────────────
    def _match(self, conditions: dict, facts: dict) -> bool:
        for key, expected in conditions.items():
            actual = facts.get(key)
            if key == "risk_score_gte":
                if (facts.get("risk_score") or 0) < expected:
                    return False
            elif key == "risk_score_lt":
                if (facts.get("risk_score") or 0) >= expected:
                    return False
            elif key == "domain_age_days_lt":
                age = facts.get("domain_age_days")
                if age is None or age >= expected:
                    return False
            elif key == "ai_classification_in":
                if facts.get("ai_classification", "") not in expected:
                    return False
            elif key == "ai_classification":
                if facts.get("ai_classification", "") != expected:
                    return False
            else:
                # Boolean / generic equality check
                if bool(actual) != bool(expected):
                    return False
        return True

    # ── Public API ─────────────────────────────────────────────
    def evaluate(self, facts: dict) -> Tuple[str, str, str]:
        """
        Evaluate all rules against facts dict.

        facts keys:
            risk_score          float  0–100
            ai_classification   str    SAFE | SUSPICIOUS | DANGEROUS | PROMOTION | SOCIAL
            domain_blacklisted  bool
            virustotal_malicious bool
            malwarebazaar_hit   bool
            dangerous_attachment bool
            has_macros          bool
            domain_age_days     int | None

        Returns:
            (action, classification, matched_rule_reason)
            action         : SAFE | ARCHIVE | REVIEW | QUARANTINE | DELETE
            classification : INFORMATIONAL | NOT REQUIRED | REVIEW | THREAT
        """
        for rule in self.rules:
            if self._match(rule.get("conditions", {}), facts):
                action         = rule.get("action", "SAFE")
                classification = rule.get("classification", "INFORMATIONAL")
                reason         = rule.get("log_reason", rule.get("name", "Unknown"))
                logger.debug(f"POLICY MATCH: '{rule['name']}' → {action}")
                return action, classification, reason

        return "SAFE", "INFORMATIONAL", "No rule matched"
