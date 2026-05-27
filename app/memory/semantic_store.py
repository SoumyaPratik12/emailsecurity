"""
Semantic Sender Memory Store
==============================
Stores every sender as a character n-gram vector and uses cosine similarity
to find lookalike / related senders.  This catches:

  • Typosquatting  ("paypa1.com"  ≈  "paypal.com")
  • Sub-domain spoofs  ("paypal.com.evil.io"  ≈  "paypal.com")
  • Reputation borrowing  (new sender from a trusted org's domain)

Uses pure NumPy — no FAISS required — so it installs cleanly on Windows.
Persists the index to disk as a pickle file so vectors survive restarts.
"""

import os
import pickle
import logging
import datetime
from typing import Optional, List, Tuple, Dict

import numpy as np

logger = logging.getLogger("SEMANTIC-MEM")

STORE_PATH = os.getenv("SEMANTIC_STORE_PATH", "./data/semantic_sender_store.pkl")


# ── Character n-gram helpers ──────────────────────────────────

def _ngrams(text: str, n: int = 3) -> List[str]:
    t = text.lower().strip()
    return [t[i:i + n] for i in range(len(t) - n + 1)]


def _vectorize(text: str, vocab: Dict[str, int]) -> np.ndarray:
    vec = np.zeros(len(vocab), dtype=np.float32)
    for g in _ngrams(text):
        if g in vocab:
            vec[vocab[g]] += 1.0
    norm = np.linalg.norm(vec)
    return vec / norm if norm > 0 else vec


def _cosine(a: np.ndarray, b: np.ndarray) -> float:
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    return float(np.dot(a, b) / (na * nb)) if na > 0 and nb > 0 else 0.0


# ── Store ─────────────────────────────────────────────────────

class SemanticSenderStore:
    """
    In-memory n-gram vector store with pickle persistence.

    Schema per entry:
        key  (str)  : sender email lower-cased
        vec  (ndarray)
        meta (dict) : { trust_score, is_trusted, seen_count, last_seen }
    """

    def __init__(self, store_path: str = STORE_PATH):
        self.store_path = store_path
        self.vocab:    Dict[str, int]      = {}
        self.vectors:  Dict[str, np.ndarray] = {}
        self.metadata: Dict[str, dict]     = {}
        self._load()

    # ── Persistence ───────────────────────────────────────────
    def _load(self):
        try:
            if os.path.exists(self.store_path):
                with open(self.store_path, "rb") as f:
                    state = pickle.load(f)
                self.vocab    = state.get("vocab", {})
                self.vectors  = state.get("vectors", {})
                self.metadata = state.get("metadata", {})
                logger.info(f"SEMANTIC-MEM: Loaded {len(self.vectors)} sender profiles")
        except Exception as exc:
            logger.warning(f"SEMANTIC-MEM: Load failed ({exc}) — starting fresh")

    def save(self):
        try:
            os.makedirs(
                os.path.dirname(self.store_path) if os.path.dirname(self.store_path) else ".",
                exist_ok=True,
            )
            with open(self.store_path, "wb") as f:
                pickle.dump(
                    {"vocab": self.vocab, "vectors": self.vectors, "metadata": self.metadata},
                    f,
                )
        except Exception as exc:
            logger.warning(f"SEMANTIC-MEM: Save failed: {exc}")

    # ── Vocab & vector management ─────────────────────────────
    def _extend_vocab(self, text: str):
        changed = False
        for g in _ngrams(text):
            if g not in self.vocab:
                self.vocab[g] = len(self.vocab)
                changed = True
        if changed:
            # Rebuild all existing vectors with the new vocab
            for k in list(self.vectors.keys()):
                self.vectors[k] = _vectorize(k, self.vocab)

    # ── Core operations ───────────────────────────────────────
    def add_sender(self, email: str, trust_score: float = 0.0, is_trusted: bool = False):
        key = email.lower().strip()
        self._extend_vocab(key)
        self.vectors[key] = _vectorize(key, self.vocab)
        existing_count = self.metadata.get(key, {}).get("seen_count", 0)
        self.metadata[key] = {
            "trust_score": trust_score,
            "is_trusted": is_trusted,
            "seen_count": existing_count + 1,
            "last_seen": str(datetime.datetime.utcnow()),
        }

    def find_similar(
        self,
        email: str,
        top_k: int = 5,
        threshold: float = 0.65,
    ) -> List[Tuple[str, float, dict]]:
        """Return top-k senders with cosine similarity >= threshold (excluding exact match)."""
        if not self.vectors:
            return []

        key = email.lower().strip()
        self._extend_vocab(key)
        q_vec = _vectorize(key, self.vocab)

        hits = []
        for stored_key, vec in self.vectors.items():
            if stored_key == key:
                continue
            if len(vec) != len(q_vec):
                vec = _vectorize(stored_key, self.vocab)
            sim = _cosine(q_vec, vec)
            if sim >= threshold:
                hits.append((stored_key, sim, self.metadata.get(stored_key, {})))

        hits.sort(key=lambda x: x[1], reverse=True)
        return hits[:top_k]

    def get_semantic_trust_adjustment(self, email: str) -> Tuple[float, str]:
        """
        Returns (score_delta, reason).
        Negative delta  → lowers risk  (similar to trusted sender)
        Positive delta  → raises risk  (similar to known malicious sender)
        """
        similar = self.find_similar(email, top_k=3, threshold=0.65)
        if not similar:
            return 0.0, "No similar senders in memory"

        trusted   = [(k, s, m) for k, s, m in similar if m.get("is_trusted")]
        malicious = [(k, s, m) for k, s, m in similar if (m.get("trust_score") or 0) > 60]

        if trusted:
            best_key, best_sim, _ = trusted[0]
            delta = -15.0 * best_sim
            return round(delta, 1), f"Similar to trusted sender {best_key} (sim={best_sim:.2f})"

        if malicious:
            best_key, best_sim, _ = malicious[0]
            delta = +20.0 * best_sim
            return round(delta, 1), f"Lookalike of suspicious sender {best_key} (sim={best_sim:.2f})"

        return 0.0, "No significant pattern found"

    # ── DB sync ───────────────────────────────────────────────
    def sync_from_db(self):
        """Seed the store from the SenderTrust table (run once at startup)."""
        try:
            from app.database.models import SessionLocal, SenderTrust
            db = SessionLocal()
            try:
                rows = db.query(SenderTrust).all()
                for row in rows:
                    self.add_sender(
                        email=row.email,
                        trust_score=-40.0 if row.is_trusted else 0.0,
                        is_trusted=row.is_trusted,
                    )
                logger.info(f"SEMANTIC-MEM: Seeded {len(rows)} senders from DB")
                self.save()
            finally:
                db.close()
        except Exception as exc:
            logger.warning(f"SEMANTIC-MEM: DB sync failed: {exc}")


# ── Singleton ─────────────────────────────────────────────────
_instance: Optional[SemanticSenderStore] = None


def get_store() -> SemanticSenderStore:
    global _instance
    if _instance is None:
        _instance = SemanticSenderStore()
    return _instance
