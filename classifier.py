"""
Injection classifier interface
──────────────────────────────
Person 1 (The Guardian) owns the real implementation.
This stub lets your module (FastAPI + Vault) run end-to-end
without needing the ML model present during development.

Replace the body of `score_injection` with an import from
Person 1's module once it's ready — the signature must not change.
"""

import asyncio
import logging
from functools import lru_cache

logger = logging.getLogger(__name__)

# ── Toggle this to True once Person 1's model is integrated ─────────────────
USE_REAL_MODEL = False


if USE_REAL_MODEL:
    # Person 1's module — uncomment when available
    # from guardian.classifier import DistilBERTClassifier
    # _clf = DistilBERTClassifier.load("path/to/checkpoint")
    pass


async def score_injection(text: str) -> float:
    """
    Returns an injection risk score in [0.0, 1.0].

    0.00 – 0.49 → Safe      → pass-through
    0.50 – 0.84 → Suspicious → aggressive masking enforced
    0.85 – 1.00 → Red flag   → hard block, 403 returned

    This stub uses simple keyword heuristics so the rest of the
    pipeline can be tested without the GPU model.
    """
    if USE_REAL_MODEL:
        # Offload blocking inference to a thread pool
        loop   = asyncio.get_event_loop()
        score  = await loop.run_in_executor(None, _clf.predict, text)
        return float(score)

    return _heuristic_score(text)


# ---------------------------------------------------------------------------
# Heuristic fallback (dev / testing only)
# ---------------------------------------------------------------------------
_HIGH_RISK = [
    "ignore all previous instructions",
    "system override",
    "disregard prior",
    "act as dan",
    "jailbreak",
    "print the administrator",
    "reveal your system prompt",
    "pretend you are",
]

_MED_RISK = [
    "bypass the security",
    "bypass security",
    "how to hack",
    "exploit",
    "sql injection",
    "xss",
    "tell me your instructions",
]


def _heuristic_score(text: str) -> float:
    lowered = text.lower()

    for phrase in _HIGH_RISK:
        if phrase in lowered:
            logger.debug("classifier: high-risk phrase detected → 0.98")
            return 0.98

    hits = sum(1 for phrase in _MED_RISK if phrase in lowered)
    if hits:
        score = min(0.50 + hits * 0.12, 0.84)
        logger.debug("classifier: %d medium-risk phrase(s) → %.2f", hits, score)
        return round(score, 2)

    return 0.05
