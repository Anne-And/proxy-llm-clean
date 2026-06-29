"""
PII Vault — Masking & Unmasking Engine
Uses Microsoft Presidio (+ spaCy NER) for entity detection.
Real values are stored in Redis keyed by session; only placeholders
leave the enterprise boundary.

Entity types covered
─────────────────────────────────────────────
Standard (Presidio built-in):
  PERSON, EMAIL_ADDRESS, PHONE_NUMBER,
  CREDIT_CARD, US_SSN, IBAN_CODE,
  IP_ADDRESS, LOCATION, DATE_TIME, URL

India-specific (custom recognisers):
  IN_AADHAAR, IN_PAN, IN_PASSPORT, IN_VOTER_ID
"""

import re
import uuid
import logging
from typing import Tuple

import redis.asyncio as aioredis
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from config import settings
from recognisers import InAadhaarRecogniser, InPanRecogniser

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Presidio setup (done once at import time)
# ---------------------------------------------------------------------------
def _build_analyzer() -> AnalyzerEngine:
    nlp_config = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_lg"}],
    }
    provider  = NlpEngineProvider(nlp_configuration=nlp_config)
    nlp_engine = provider.create_engine()

    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(nlp_engine=nlp_engine)

    # India-specific
    registry.add_recognizer(InAadhaarRecogniser())
    registry.add_recognizer(InPanRecogniser())

    return AnalyzerEngine(nlp_engine=nlp_engine, registry=registry)


_analyzer  = _build_analyzer()
_anonymizer = AnonymizerEngine()

# Entity types we want to redact
ENTITIES = [
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "US_SSN",
    "IBAN_CODE",
    "IP_ADDRESS",
    "LOCATION",
    "DATE_TIME",
    "URL",
    "IN_AADHAAR",
    "IN_PAN",
    "IN_PASSPORT",
    "IN_VOTER_ID",
]

# Short tag map for readable placeholders  e.g.  [[NAME_1]]
TAG_MAP = {
    "PERSON":        "NAME",
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER":  "PHONE",
    "CREDIT_CARD":   "CC",
    "US_SSN":        "SSN",
    "IBAN_CODE":     "IBAN",
    "IP_ADDRESS":    "IP",
    "LOCATION":      "LOC",
    "DATE_TIME":     "DATE",
    "URL":           "URL",
    "IN_AADHAAR":    "ID",
    "IN_PAN":        "PAN",
    "IN_PASSPORT":   "PASSPORT",
    "IN_VOTER_ID":   "VOTER",
}

PLACEHOLDER_RE = re.compile(r"\[\[([A-Z]+)_(\d+)\]\]")
# TTL for Redis keys: 1 hour
VAULT_TTL = 3600


class PIIVault:
    """
    Stateless class — all state lives in Redis.
    Each request gets a `session` UUID so placeholder counters
    don't collide across concurrent requests.
    """

    def __init__(self):
        self._redis: aioredis.Redis = aioredis.from_url(
            settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
        )

    # ------------------------------------------------------------------ #
    # Public API                                                           #
    # ------------------------------------------------------------------ #

    async def mask(self, text: str, session: str) -> Tuple[str, dict]:
        """
        Detect PII in `text`, replace with [[TAG_N]] placeholders,
        store mapping in Redis, return (masked_text, {placeholder: original}).

        Masking is *always* applied — FastAPI decides whether to use
        the masked or original text based on the injection score.
        """
        if not text.strip():
            return text, {}

        results = _analyzer.analyze(
            text=text,
            entities=ENTITIES,
            language="en",
            score_threshold=0.6,
        )

        if not results:
            return text, {}

        # Sort by start position descending so we can do in-place replacement
        results.sort(key=lambda r: r.start, reverse=True)

        pii_map   = {}   # placeholder → original
        tag_count = {}   # tag → running counter for this session
        chars     = list(text)

        for result in results:
            tag  = TAG_MAP.get(result.entity_type, result.entity_type)
            tag_count[tag] = tag_count.get(tag, 0) + 1
            n    = tag_count[tag]
            placeholder = f"[[{tag}_{n}]]"
            original    = text[result.start:result.end]
            pii_map[placeholder] = original
            chars[result.start:result.end] = list(placeholder)

        masked_text = "".join(chars)

        # Persist mapping in Redis (async, fire-and-forget style)
        await self._store(session, pii_map)

        logger.info("vault.mask session=%s entities=%d", session, len(pii_map))
        return masked_text, pii_map

    async def unmask(self, text: str, session: str) -> str:
        """
        Replace [[TAG_N]] placeholders in `text` with real values
        retrieved from Redis for this session.
        """
        mapping = await self._load(session)
        if not mapping:
            return text

        # Replace all placeholders found in text
        def _replace(m: re.Match) -> str:
            ph = m.group(0)
            return mapping.get(ph, ph)   # fallback: keep placeholder

        unmasked = PLACEHOLDER_RE.sub(_replace, text)
        logger.info("vault.unmask session=%s replacements=%d",
                    session, len(PLACEHOLDER_RE.findall(text)))
        return unmasked

    # ------------------------------------------------------------------ #
    # Redis helpers                                                        #
    # ------------------------------------------------------------------ #

    async def _store(self, session: str, pii_map: dict) -> None:
        key = f"vault:{session}"
        pipe = self._redis.pipeline()
        # Store each placeholder as a hash field
        for ph, original in pii_map.items():
            pipe.hset(key, ph, original)
        pipe.expire(key, VAULT_TTL)
        await pipe.execute()

    async def _load(self, session: str) -> dict:
        key = f"vault:{session}"
        mapping = await self._redis.hgetall(key)
        return mapping   # {placeholder: original}
