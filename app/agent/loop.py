"""
Autonomous Email Security Agent Loop  — v2.0
=============================================
What's new vs v1:

  ✅ PARALLEL sub-agents  — URL scan, AI, attachment scan, domain age, and
     trust scoring all run concurrently via ThreadPoolExecutor.
     Total latency  ≈  max(slowest stage)  instead of  sum(all stages).

  ✅ YAML Policy Engine  — no more hardcoded if/elif thresholds.
     Edit policy.yaml to change rules without touching code.

  ✅ Enhanced Attachment Scanner  — MalwareBazaar SHA-256 hash lookup,
     VBA macro detection (olefile), YARA rule matching.

  ✅ Semantic Sender Memory  — numpy cosine-similarity store catches
     typosquatting lookalikes and reputation-borrowing attacks.

  ✅ Domain Age Checking  — WHOIS lookup flags brand-new domains (<30 days)
     which is one of the strongest phishing signals.
"""

import os
import base64
import json
import datetime
import logging
import concurrent.futures
from typing import Dict, Any, Optional

from app.database.models import SessionLocal, ProcessedEmail, AgentRun
from app.gmail.service import GmailService
from app.phishing_detection.heuristics import PhishingHeuristics
from app.phishing_detection.virustotal import VirusTotalService
from app.phishing_detection.attachment_scanner import AttachmentScanner
from app.phishing_detection.domain_age import check_domain_age, get_domain_risk_score
from app.risk_engine.engine import RiskScoreEngine
from app.ai_engine.classifier import EmailClassifier
from app.learning.trust_engine import BehavioralTrustEngine
from app.policy.engine import PolicyEngine
from app.memory.semantic_store import get_store

logger = logging.getLogger("AGENT-LOOP")

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

# Singletons initialised once per process
_policy_engine: Optional[PolicyEngine] = None
_attachment_scanner: Optional[AttachmentScanner] = None


def _get_policy() -> PolicyEngine:
    global _policy_engine
    if _policy_engine is None:
        _policy_engine = PolicyEngine()
    return _policy_engine


def _get_scanner() -> AttachmentScanner:
    global _attachment_scanner
    if _attachment_scanner is None:
        _attachment_scanner = AttachmentScanner()
    return _attachment_scanner


# ── Redis helpers ─────────────────────────────────────────────

def _redis_publish(channel: str, data: dict):
    try:
        import redis
        r = redis.from_url(REDIS_URL)
        r.publish(channel, json.dumps(data, default=str))
    except Exception as exc:
        logger.warning(f"REDIS_PUB_WARN [{channel}]: {exc}")


def broadcast_forensic_event(event: dict):
    _redis_publish("forensic_events", event)


def broadcast_agent_heartbeat(heartbeat: dict):
    _redis_publish("agent_heartbeat", heartbeat)


# ── Body decoder ──────────────────────────────────────────────

def _decode_body(payload) -> str:
    try:
        if not payload:
            return ""
        data = payload.get("body", {}).get("data")
        if data:
            return base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")
        for part in payload.get("parts", []):
            text = _decode_body(part)
            if text:
                return text
    except Exception as exc:
        logger.error(f"BODY_DECODE_ERROR: {exc}")
    return ""


# ── Parallel sub-agent stages ─────────────────────────────────

def _stage_headers(heuristics: PhishingHeuristics, headers: list) -> dict:
    """Stage 1: SPF/DKIM/DMARC + impersonation + reply-to mismatch."""
    return {
        "auth":           heuristics.parse_auth_headers(headers),
        "impersonation":  heuristics.check_impersonation(headers),
        "reply_mismatch": heuristics.check_reply_to_mismatch(headers),
    }


def _stage_urls(heuristics: PhishingHeuristics, vt: VirusTotalService, body: str) -> dict:
    """Stage 2: Extract URLs + VirusTotal scan."""
    urls = heuristics.extract_urls(body)
    vt_hit = any(vt.scan_url(u) for u in urls[:10])   # cap at 10 URLs
    url_checks = heuristics.check_urls(urls)
    lookalike = any(u.get("reason") == "lookalike_domain" for u in url_checks)
    suspicious_tld = any(u.get("reason") == "suspicious_tld" for u in url_checks)
    return {
        "vt_malicious":    vt_hit,
        "has_lookalike":   lookalike,
        "has_suspicious_tld": suspicious_tld,
        "url_count":       len(urls),
    }


def _stage_attachments(
    scanner: AttachmentScanner,
    payload: dict,
    service,
    msg_id: str,
) -> dict:
    """Stage 3: Deep attachment analysis (extension + hash + macro + YARA)."""
    results = scanner.scan_all_attachments(payload, service, msg_id)
    agg = AttachmentScanner.aggregate(results)
    return {"results": results, "summary": agg}


def _stage_ai(classifier: EmailClassifier, subject: str, body: str) -> dict:
    """Stage 4: GPT-4o-mini semantic analysis."""
    return classifier.classify_content(subject, body)


def _stage_trust(
    trust_engine: BehavioralTrustEngine,
    semantic_store,
    sender_email: str,
) -> dict:
    """Stage 5: Behavioral trust + semantic memory."""
    sql_adj = trust_engine.get_trust_score(sender_email)
    sem_adj, sem_reason = semantic_store.get_semantic_trust_adjustment(sender_email)
    return {
        "sql_trust_adj":    sql_adj,
        "semantic_adj":     sem_adj,
        "semantic_reason":  sem_reason,
        "total_trust_adj":  sql_adj + sem_adj,
    }


def _stage_domain_age(sender_domain: str) -> dict:
    """Stage 6: WHOIS domain age lookup."""
    age_days, reason = check_domain_age(sender_domain)
    risk_add = get_domain_risk_score(age_days)
    return {"age_days": age_days, "reason": reason, "risk_add": risk_add}


# ── Single-email pipeline ─────────────────────────────────────

def _process_one(
    msg_id: str,
    gmail: GmailService,
    service,
    heuristics: PhishingHeuristics,
    vt: VirusTotalService,
    risk_engine: RiskScoreEngine,
    classifier: EmailClassifier,
    db,
) -> dict:
    """
    Full parallel 6-stage pipeline for one email.
    All independent stages run concurrently in a thread pool.
    """
    msg = gmail.get_message(msg_id)
    if not msg:
        raise ValueError(f"Gmail returned None for msg_id={msg_id}")

    payload = msg.get("payload", {})
    headers = payload.get("headers", [])
    body    = _decode_body(payload)

    def _hdr(name):
        return next(
            (h["value"] for h in headers if h["name"].lower() == name.lower()), ""
        )

    subject      = _hdr("subject") or "No Subject"
    sender_raw   = _hdr("from") or "Unknown"
    sender_email = sender_raw.split("<")[-1].strip(">").strip()
    sender_domain = sender_email.split("@")[-1] if "@" in sender_email else sender_email

    trust_engine   = BehavioralTrustEngine(db, user_id=1)
    semantic_store = get_store()
    scanner        = _get_scanner()
    policy         = _get_policy()

    # ── Run all stages in parallel ────────────────────────────
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        f_headers  = pool.submit(_stage_headers,    heuristics, headers)
        f_urls     = pool.submit(_stage_urls,       heuristics, vt, body)
        f_attach   = pool.submit(_stage_attachments, scanner, payload, service, msg_id)
        f_ai       = pool.submit(_stage_ai,         classifier, subject, body)
        f_trust    = pool.submit(_stage_trust,      trust_engine, semantic_store, sender_email)
        f_domain   = pool.submit(_stage_domain_age, sender_domain)

        # Collect with timeouts so one slow stage can't block forever
        s_headers = f_headers.result(timeout=15)
        s_urls    = f_urls.result(timeout=60)
        s_attach  = f_attach.result(timeout=60)
        s_ai      = f_ai.result(timeout=30)
        s_trust   = f_trust.result(timeout=15)
        s_domain  = f_domain.result(timeout=20)

    # ── Update trust history (write — after read is done) ─────
    trust_engine.update_history(sender_email, action="received")
    semantic_store.add_sender(
        email=sender_email,
        trust_score=s_trust["sql_trust_adj"],
        is_trusted=(s_trust["sql_trust_adj"] < -20),
    )

    # ── Check domain blacklist ────────────────────────────────
    from app.database.models import ThreatIntelligence
    blacklisted = bool(
        db.query(ThreatIntelligence)
        .filter(ThreatIntelligence.value == sender_domain)
        .first()
    )

    attach_summary = s_attach["summary"]

    # ── Compute risk score ────────────────────────────────────
    factors = {
        "spf":                   s_headers["auth"]["spf"],
        "dkim":                  s_headers["auth"]["dkim"],
        "has_impersonation":     s_headers["impersonation"] or s_ai.get("impersonation", False),
        "virustotal_malicious":  s_urls["vt_malicious"],
        "has_lookalike_domain":  s_urls["has_lookalike"],
        "has_suspicious_tld":    s_urls["has_suspicious_tld"],
        "reply_to_mismatch":     s_headers["reply_mismatch"],
        "dangerous_attachments": attach_summary["any_dangerous_extension"],
        "ai_classification":     s_ai.get("classification", "UNKNOWN"),
        "trust_adjustment":      s_trust["total_trust_adj"],
    }
    score, reasons = risk_engine.calculate_score(factors)

    # Add domain age risk on top
    score = min(100, score + s_domain["risk_add"])
    if s_domain["risk_add"] > 0:
        reasons.append(f"Domain age: {s_domain['reason']}")

    # Add semantic memory insight
    if s_trust["semantic_adj"] != 0:
        reasons.append(s_trust["semantic_reason"])

    # ── Policy engine decides action ──────────────────────────
    policy_facts = {
        "risk_score":            score,
        "ai_classification":     s_ai.get("classification", "UNKNOWN"),
        "domain_blacklisted":    blacklisted,
        "virustotal_malicious":  s_urls["vt_malicious"],
        "malwarebazaar_hit":     attach_summary["any_malwarebazaar_hit"],
        "dangerous_attachment":  attach_summary["any_dangerous_extension"],
        "has_macros":            attach_summary["any_macros"],
        "domain_age_days":       s_domain["age_days"],
    }
    action, classification, policy_reason = policy.evaluate(policy_facts)
    reasons.append(f"Policy: {policy_reason}")

    # ── Execute the action in Gmail ───────────────────────────
    try:
        if action == "DELETE":
            logger.warning(f"TERMINATE: {msg_id} | score={score:.0f} | {sender_raw}")
            gmail.delete_message(msg_id)

        elif action == "QUARANTINE":
            label = gmail.create_label("Security Quarantine")
            if label:
                gmail.quarantine_message(msg_id, label["id"])

        elif action == "ARCHIVE":
            service.users().messages().modify(
                userId="me", id=msg_id,
                body={"removeLabelIds": ["INBOX"]},
            ).execute()

        elif action == "REVIEW":
            # Move to a dedicated review label, keep in inbox
            review_label = gmail.create_label("Pending Review")
            if review_label:
                service.users().messages().modify(
                    userId="me", id=msg_id,
                    body={"addLabelIds": [review_label["id"]]},
                ).execute()

    except Exception as exc:
        logger.warning(f"GMAIL_ACTION_WARN {msg_id} ({action}): {exc}")

    # ── Persist to DB ─────────────────────────────────────────
    db_email = ProcessedEmail(
        user_id=1,
        message_id=msg_id,
        sender=sender_raw,
        subject=subject,
        risk_score=score,
        classification=classification,
        action_taken=action,
        summary=s_ai.get("summary", "No summary."),
        risk_reasons=", ".join(reasons),
        domain_age_days=s_domain["age_days"],
        attachment_risk=attach_summary["highest_risk"],
        reviewed=(action != "REVIEW"),          # auto-reviewed unless queued for human
        review_decision=None,
    )
    db.add(db_email)
    db.commit()

    result = {
        "id": msg_id,
        "sender": sender_raw,
        "subject": subject,
        "risk_score": round(score, 1),
        "classification": classification,
        "action": action,
        "domain_age_days": s_domain["age_days"],
        "attachment_risk": attach_summary["highest_risk"],
        "processed_at": str(datetime.datetime.utcnow()),
    }
    broadcast_forensic_event(result)
    return result


# ── Agent cycle ───────────────────────────────────────────────

def run_agent_cycle(max_emails: int = 50) -> dict:
    """
    Execute one complete agent cycle.
    Fetches unread emails, runs the parallel pipeline, persists stats.
    """
    db     = SessionLocal()
    now    = datetime.datetime.now(datetime.timezone.utc)
    run    = AgentRun(started_at=now, status="RUNNING")
    db.add(run)
    db.commit()
    db.refresh(run)

    logger.info(f"AGENT_CYCLE_START: run_id={run.id}")
    broadcast_agent_heartbeat({"event": "cycle_start", "run_id": run.id, "status": "RUNNING", "started_at": str(now)})

    processed = threats = errors = skipped = 0

    try:
        gmail   = GmailService()
        service = gmail.authenticate()

        heuristics  = PhishingHeuristics()
        vt          = VirusTotalService()
        risk_engine = RiskScoreEngine()
        classifier  = EmailClassifier()

        messages = (gmail.list_messages(user_id="me", query="is:unread") or [])[:max_emails]

        if not messages:
            logger.info("AGENT: Inbox clear — no unread messages.")
        else:
            logger.info(f"AGENT: {len(messages)} unread messages to evaluate.")

        for ref in messages:
            msg_id = ref["id"]

            if db.query(ProcessedEmail).filter(ProcessedEmail.message_id == msg_id).first():
                skipped += 1
                continue

            try:
                result = _process_one(
                    msg_id=msg_id, gmail=gmail, service=service,
                    heuristics=heuristics, vt=vt,
                    risk_engine=risk_engine, classifier=classifier, db=db,
                )
                processed += 1
                if result["classification"] == "THREAT":
                    threats += 1

                logger.info(
                    f"AGENT [{processed}] {msg_id} → {result['classification']} "
                    f"score={result['risk_score']} action={result['action']}"
                )

                if processed % 5 == 0:
                    broadcast_agent_heartbeat({
                        "event": "progress", "run_id": run.id,
                        "status": "RUNNING",
                        "emails_processed": processed, "threats_blocked": threats,
                    })

            except Exception as exc:
                errors += 1
                logger.error(f"AGENT: Pipeline error on {msg_id}: {exc}", exc_info=True)

        # Persist semantic store changes to disk
        try:
            get_store().save()
        except Exception:
            pass

        finished = datetime.datetime.now(datetime.timezone.utc)
        run.finished_at      = finished
        run.emails_processed = processed
        run.threats_blocked  = threats
        run.errors           = errors
        run.status           = "COMPLETED"
        db.commit()

        summary = {
            "run_id": run.id, "status": "COMPLETED",
            "emails_processed": processed, "threats_blocked": threats,
            "skipped": skipped, "errors": errors,
            "duration_seconds": (finished - now).seconds,
        }
        logger.info(f"AGENT_CYCLE_DONE: {summary}")
        broadcast_agent_heartbeat({"event": "cycle_done", "run_id": run.id, "status": "IDLE", **summary, "finished_at": str(finished)})
        return summary

    except Exception as exc:
        logger.error(f"AGENT_CYCLE_FATAL: {exc}", exc_info=True)
        run.status    = "ERROR"
        run.error_msg = str(exc)
        run.finished_at = datetime.datetime.now(datetime.timezone.utc)
        db.commit()
        broadcast_agent_heartbeat({"event": "cycle_error", "run_id": run.id, "status": "ERROR", "error": str(exc)})
        return {"status": "ERROR", "error": str(exc)}

    finally:
        db.close()
