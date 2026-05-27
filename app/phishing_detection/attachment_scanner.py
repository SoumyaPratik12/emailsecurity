"""
Enhanced Attachment Scanner
============================
Three-tier deep analysis on every email attachment:

  Tier 1 — Extension blacklist  (always runs, instant)
  Tier 2 — MalwareBazaar SHA-256 hash lookup  (network, ~1s)
  Tier 3 — VBA macro detection via olefile  (CPU, instant)
  Tier 4 — YARA rule matching  (optional, graceful fallback if not installed)

All tiers degrade gracefully — if a library is missing or a network
call fails the scanner still returns a partial result.
"""

import hashlib
import base64
import logging
import os
from typing import List, Dict, Any

import httpx

logger = logging.getLogger("ATTACHMENT-SCANNER")

# ── Optional imports ──────────────────────────────────────────
try:
    import olefile
    _OLEFILE = True
except ImportError:
    _OLEFILE = False
    logger.info("SCANNER: olefile not installed — macro detection disabled")

try:
    import yara
    _YARA = True
except ImportError:
    _YARA = False
    logger.info("SCANNER: yara-python not installed — YARA scanning disabled")

# ── Constants ─────────────────────────────────────────────────
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".vbs", ".js", ".jar",
    ".docm", ".xlsm", ".pptm", ".ps1", ".cmd", ".com",
    ".hta", ".wsf", ".msi", ".dll", ".reg", ".lnk", ".iso",
}

MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"

# Built-in YARA rules (used when no external rules file is present)
_BUILTIN_YARA_SOURCE = r"""
rule SuspiciousCode {
    strings:
        $a = "cmd.exe"         nocase
        $b = "powershell"      nocase
        $c = "CreateObject"    nocase
        $d = "WScript.Shell"   nocase
        $e = "base64_decode"   nocase
        $f = "eval("           nocase
        $g = "ShellExecute"    nocase
    condition:
        2 of them
}
rule PhishingIndicators {
    strings:
        $a = "verify your account"          nocase
        $b = "account will be suspended"    nocase
        $c = "click here to confirm"        nocase
        $d = "update your payment"          nocase
        $e = "unusual sign-in activity"     nocase
    condition:
        any of them
}
"""


class AttachmentScanner:

    def __init__(self):
        self._yara_rules = self._compile_yara() if _YARA else None

    # ── YARA ──────────────────────────────────────────────────
    def _compile_yara(self):
        try:
            rules_path = os.getenv("YARA_RULES_PATH")
            if rules_path and os.path.exists(rules_path):
                return yara.compile(filepath=rules_path)
            return yara.compile(source=_BUILTIN_YARA_SOURCE)
        except Exception as exc:
            logger.warning(f"SCANNER: YARA compile failed: {exc}")
            return None

    def _scan_yara(self, data: bytes) -> List[str]:
        if not self._yara_rules:
            return []
        try:
            return [m.rule for m in self._yara_rules.match(data=data)]
        except Exception as exc:
            logger.warning(f"SCANNER: YARA scan error: {exc}")
            return []

    # ── MalwareBazaar ─────────────────────────────────────────
    def _check_malwarebazaar(self, sha256: str) -> Dict[str, Any]:
        try:
            resp = httpx.post(
                MALWAREBAZAAR_API,
                data={"query": "get_info", "hash": sha256},
                timeout=8.0,
            )
            result = resp.json()
            if result.get("query_status") == "hash_found":
                entry = (result.get("data") or [{}])[0]
                return {
                    "found": True,
                    "signature": entry.get("signature", "unknown"),
                    "malware_family": (entry.get("tags") or ["unknown"])[0],
                    "file_type": entry.get("file_type", "unknown"),
                }
            return {"found": False}
        except Exception as exc:
            logger.warning(f"SCANNER: MalwareBazaar lookup failed: {exc}")
            return {"found": False}

    # ── Macro detection ───────────────────────────────────────
    def _detect_macros(self, data: bytes, filename: str) -> bool:
        if not _OLEFILE:
            return False
        ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
        if ext not in (".doc", ".xls", ".ppt", ".docb", ".xlsb"):
            return False
        try:
            import io
            buf = io.BytesIO(data)
            if not olefile.isOleFile(buf):
                return False
            buf.seek(0)
            ole = olefile.OleFileIO(buf)
            has = (
                ole.exists("Macros")
                or ole.exists("_VBA_PROJECT_CUR")
                or ole.exists("VBA")
            )
            ole.close()
            return has
        except Exception as exc:
            logger.warning(f"SCANNER: Macro detection failed for {filename}: {exc}")
            return False

    # ── Full single-attachment scan ───────────────────────────
    def scan_attachment(self, filename: str, data: bytes) -> Dict[str, Any]:
        sha256 = hashlib.sha256(data).hexdigest()
        ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""

        result: Dict[str, Any] = {
            "filename": filename,
            "size_bytes": len(data),
            "sha256": sha256,
            "dangerous_extension": ext in DANGEROUS_EXTENSIONS,
            "malwarebazaar": {"found": False},
            "has_macros": False,
            "yara_matches": [],
            "risk_level": "LOW",
            "reasons": [],
        }

        if result["dangerous_extension"]:
            result["reasons"].append(f"Dangerous extension: {ext}")

        mb = self._check_malwarebazaar(sha256)
        result["malwarebazaar"] = mb
        if mb.get("found"):
            result["reasons"].append(f"MalwareBazaar: {mb.get('signature','unknown')}")

        if self._detect_macros(data, filename):
            result["has_macros"] = True
            result["reasons"].append("VBA macros detected")

        yara_hits = self._scan_yara(data)
        if yara_hits:
            result["yara_matches"] = yara_hits
            result["reasons"].append(f"YARA: {', '.join(yara_hits)}")

        # Determine overall risk level
        if mb.get("found") or result["dangerous_extension"]:
            result["risk_level"] = "CRITICAL"
        elif result["has_macros"] or yara_hits:
            result["risk_level"] = "HIGH"
        elif result["reasons"]:
            result["risk_level"] = "MEDIUM"

        return result

    # ── Scan all attachments in a Gmail payload ───────────────
    def scan_all_attachments(
        self,
        payload: dict,
        gmail_service=None,
        message_id: str = None,
    ) -> List[Dict[str, Any]]:
        """
        Walk the MIME tree and deep-scan every attachment.
        Falls back to extension-only if attachment bytes can't be fetched.
        """
        results: List[Dict[str, Any]] = []

        def _walk(parts):
            for part in parts:
                filename = part.get("filename")
                if filename:
                    attachment_id = part.get("body", {}).get("attachmentId")
                    data = b""

                    if attachment_id and gmail_service and message_id:
                        try:
                            att = gmail_service.users().messages().attachments().get(
                                userId="me",
                                messageId=message_id,
                                id=attachment_id,
                            ).execute()
                            data = base64.urlsafe_b64decode(att.get("data", ""))
                        except Exception as exc:
                            logger.warning(f"SCANNER: Could not fetch {filename}: {exc}")

                    if data:
                        results.append(self.scan_attachment(filename, data))
                    else:
                        # Extension-only fallback
                        ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
                        dangerous = ext in DANGEROUS_EXTENSIONS
                        results.append({
                            "filename": filename,
                            "dangerous_extension": dangerous,
                            "has_macros": False,
                            "yara_matches": [],
                            "malwarebazaar": {"found": False},
                            "risk_level": "HIGH" if dangerous else "LOW",
                            "reasons": [f"Dangerous extension: {ext}"] if dangerous else [],
                        })

                if "parts" in part:
                    _walk(part["parts"])

        if "parts" in payload:
            _walk(payload["parts"])

        return results

    # ── Convenience aggregator ────────────────────────────────
    @staticmethod
    def aggregate(scan_results: List[Dict]) -> Dict[str, Any]:
        """Roll up list of per-attachment results into a single summary."""
        return {
            "any_dangerous_extension": any(r.get("dangerous_extension") for r in scan_results),
            "any_malwarebazaar_hit":   any(r.get("malwarebazaar", {}).get("found") for r in scan_results),
            "any_macros":              any(r.get("has_macros") for r in scan_results),
            "any_yara_hit":            any(r.get("yara_matches") for r in scan_results),
            "highest_risk":            max((r.get("risk_level","LOW") for r in scan_results),
                                          key=lambda x: {"LOW":0,"MEDIUM":1,"HIGH":2,"CRITICAL":3}.get(x,0),
                                          default="LOW"),
            "count": len(scan_results),
        }
