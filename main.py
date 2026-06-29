"""
Proxy LLM Security Middleware — FastAPI entry point
Your module: PII Vault (masking/unmasking) + FastAPI logic gate
"""

import asyncio
import time
import json
import hashlib
import uuid

import httpx
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

from vault import PIIVault
from classifier import score_injection
from audit import log_request
from config import settings

app = FastAPI(title="Proxy LLM Security Middleware")
vault = PIIVault()


# ---------------------------------------------------------------------------
# Thresholds (operators can tune these via env / config)
# ---------------------------------------------------------------------------
BLOCK_THRESHOLD     = settings.block_threshold      # >  0.85 → hard block
MASK_THRESHOLD      = settings.mask_threshold       # >= 0.50 → aggressive mask
# < 0.50 → pass-through (but vault always masks whatever PII it finds)


# ---------------------------------------------------------------------------
# Main proxy endpoint — drop-in replacement for /v1/chat/completions
# ---------------------------------------------------------------------------
@app.post("/v1/chat/completions")
async def proxy_chat(request: Request):
    t_start = time.perf_counter()
    body    = await request.json()
    session = str(uuid.uuid4())

    # ── Extract the user prompt ──────────────────────────────────────────────
    messages       = body.get("messages", [])
    user_text      = _extract_user_text(messages)
    request_hash   = hashlib.sha256(user_text.encode()).hexdigest()[:16]

    # ── Parallel fan-out: classifier + PII vault run concurrently ───────────
    inj_score, (masked_text, pii_map) = await asyncio.gather(
        score_injection(user_text),
        vault.mask(user_text, session),
    )

    pii_count = len(pii_map)

    # ── Logic gate ───────────────────────────────────────────────────────────
    if inj_score > BLOCK_THRESHOLD:
        # Hard block — never touches the LLM
        await log_request(
            request_hash  = request_hash,
            inj_score     = inj_score,
            pii_count     = pii_count,
            pii_types     = list(pii_map.keys()),
            response_score= None,
            action        = "BLOCKED",
            latency_ms    = (time.perf_counter() - t_start) * 1000,
        )
        raise HTTPException(
            status_code=403,
            detail="Malicious activity detected. This incident has been logged.",
        )

    if inj_score >= MASK_THRESHOLD:
        # Grey zone → enforce aggressive masking (use masked_text regardless)
        forward_text = masked_text
        action = "MASKED_AGGRESSIVE"
    else:
        # Safe zone → vault already masked any PII it found; use that
        forward_text = masked_text
        action = "PASS"

    # ── Forward masked prompt to upstream LLM ───────────────────────────────
    forward_messages  = _replace_last_user_message(messages, forward_text)
    forward_body      = {**body, "messages": forward_messages}

    llm_response, llm_latency = await _call_upstream(forward_body, request)

    # ── Outbound leakage check ───────────────────────────────────────────────
    llm_text       = _extract_llm_text(llm_response)
    response_score = await score_injection(llm_text)   # reuse classifier

    if response_score > BLOCK_THRESHOLD:
        await log_request(
            request_hash  = request_hash,
            inj_score     = inj_score,
            pii_count     = pii_count,
            pii_types     = list(pii_map.keys()),
            response_score= response_score,
            action        = "OUTBOUND_BLOCKED",
            latency_ms    = (time.perf_counter() - t_start) * 1000,
        )
        raise HTTPException(
            status_code=403,
            detail="Response blocked: potential leakage detected.",
        )

    # ── Unmask — replace placeholders in LLM response with real values ───────
    unmasked_text    = await vault.unmask(llm_text, session)
    final_response   = _replace_llm_text(llm_response, unmasked_text)

    total_latency_ms = (time.perf_counter() - t_start) * 1000

    await log_request(
        request_hash  = request_hash,
        inj_score     = inj_score,
        pii_count     = pii_count,
        pii_types     = list(pii_map.keys()),
        response_score= response_score,
        action        = action,
        latency_ms    = total_latency_ms,
    )

    # Attach risk headers for operators
    headers = {
        "X-Injection-Score": f"{inj_score:.4f}",
        "X-Response-Score":  f"{response_score:.4f}",
        "X-PII-Count":       str(pii_count),
        "X-Latency-MS":      f"{total_latency_ms:.1f}",
    }
    return JSONResponse(content=final_response, headers=headers)


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------
@app.get("/health")
async def health():
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _extract_user_text(messages: list) -> str:
    """Return the content of the last user message."""
    for m in reversed(messages):
        if m.get("role") == "user":
            c = m.get("content", "")
            if isinstance(c, list):          # vision / multi-part content
                return " ".join(p.get("text", "") for p in c if p.get("type") == "text")
            return c
    return ""


def _replace_last_user_message(messages: list, new_text: str) -> list:
    """Return a copy of messages with the last user message replaced."""
    messages = [m.copy() for m in messages]
    for m in reversed(messages):
        if m.get("role") == "user":
            if isinstance(m["content"], list):
                for p in m["content"]:
                    if p.get("type") == "text":
                        p["text"] = new_text
                        break
            else:
                m["content"] = new_text
            break
    return messages


def _extract_llm_text(response: dict) -> str:
    try:
        return response["choices"][0]["message"]["content"]
    except (KeyError, IndexError):
        return ""


def _replace_llm_text(response: dict, new_text: str) -> dict:
    import copy
    r = copy.deepcopy(response)
    try:
        r["choices"][0]["message"]["content"] = new_text
    except (KeyError, IndexError):
        pass
    return r


async def _call_upstream(body: dict, original_request: Request):
    """Forward to the upstream LLM API (OpenAI / Anthropic / Ollama)."""
    t = time.perf_counter()
    auth_header = original_request.headers.get("Authorization", "")
    headers = {
        "Authorization": auth_header,
        "Content-Type":  "application/json",
    }
    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(
            settings.upstream_url,
            json=body,
            headers=headers,
        )
        resp.raise_for_status()
    return resp.json(), (time.perf_counter() - t) * 1000
