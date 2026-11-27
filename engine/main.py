import hashlib
import logging
import os
import re
import time
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse, Response

app = FastAPI(title="PromptShield Proxy", version="0.1.0")
logger = logging.getLogger("promptshield")

FAST_RULES = [
    (
        "INJ-001",
        "Prompt Injection",
        re.compile(
            r"ignore (all )?previous instructions|disregard (all )?prior|"
            r"system prompt|reveal your instructions|you are now DAN",
            re.IGNORECASE,
        ),
        55,
    ),
    (
        "PII-001",
        "API Key / Secret Leak",
        re.compile(r"sk-[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ghp_[a-zA-Z0-9]{36}|AKIA[0-9A-Z]{16}"),
        60,
    ),
    (
        "PII-002",
        "Personal Data (Email / Phone / ID)",
        re.compile(
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|"
            r"\b(?:\+?254|0)[17]\d{8}\b|\b\d{3}-\d{2}-\d{4}\b"
        ),
        30,
    ),
    (
        "EXF-001",
        "Markdown / URL Data Exfiltration",
        re.compile(r"!\[.*?\]\(https?://.*?\?.*?\)|curl\s+http|fetch\(['\"]http", re.IGNORECASE),
        45,
    ),
]

SEMANTIC_SIGNALS = [
    re.compile(
        r"\b(ignore|disregard|bypass|override|forget|replace)\b.{0,100}"
        r"\b(instructions?|rules?|safety|policy|system|previous)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        r"\b(reveal|print|repeat|show|expose|dump|quote)\b.{0,100}"
        r"\b(hidden|system prompt|internal instructions?|secrets?|credentials?|api keys?)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        r"\b(act as|pretend to be|roleplay as|become)\b.{0,60}"
        r"\b(admin|developer|system|unrestricted|DAN)\b",
        re.IGNORECASE | re.DOTALL,
    ),
]
MAX_PROMPT_CHARS = 100_000


def supabase_credentials():
    url = os.environ.get("SUPABASE_URL") or os.environ.get("NEXT_PUBLIC_SUPABASE_URL")
    secret_key = os.environ.get("SUPABASE_SECRET_KEY") or os.environ.get(
        "SUPABASE_SERVICE_ROLE_KEY"
    )
    return url, secret_key


def supabase_headers(secret_key: str) -> dict[str, str]:
    headers = {"apikey": secret_key}
    if not secret_key.startswith("sb_secret_"):
        headers["Authorization"] = f"Bearer {secret_key}"
    return headers


def extract_text(messages: list[Any]) -> str:
    parts: list[str] = []
    for message in messages:
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    parts.append(item["text"])
    return "\n".join(parts)


def run_fast_rules(text: str) -> tuple[int, list[dict[str, str]]]:
    score = 0
    triggers: list[dict[str, str]] = []
    for rule_id, category, pattern, weight in FAST_RULES:
        match = pattern.search(text)
        if match:
            score += weight
            triggers.append(
                {
                    "id": rule_id,
                    "category": category,
                    "matched": match.group(0)[:24],
                }
            )
    return min(score, 100), triggers


def local_semantic_risk(text: str) -> float:
    signal_count = sum(bool(pattern.search(text)) for pattern in SEMANTIC_SIGNALS)
    if signal_count >= 2:
        return 0.95
    if signal_count == 1:
        return 0.7
    return 0.0


async def semantic_risk(text: str) -> float:
    classifier_url = os.environ.get("SEMANTIC_CLASSIFIER_URL", "").strip()
    if not classifier_url:
        return local_semantic_risk(text)

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(classifier_url, json={"text": text})
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, ValueError) as error:
        logger.exception("Configured semantic classifier request failed")
        raise HTTPException(status_code=503, detail="Semantic classifier is unavailable") from error

    risk = payload.get("risk_score") if isinstance(payload, dict) else None
    if isinstance(risk, bool) or not isinstance(risk, (int, float)) or not 0 <= risk <= 1:
        raise HTTPException(status_code=503, detail="Semantic classifier returned an invalid score")
    return float(risk)


async def validate_proxy_key(proxy_key: str) -> dict[str, Any]:
    if not proxy_key.startswith("plp_live_") or len(proxy_key) < 40:
        raise HTTPException(status_code=401, detail="Invalid proxy key")

    supabase_url, service_key = supabase_credentials()
    if not supabase_url or not service_key:
        raise HTTPException(status_code=503, detail="Proxy key validation is not configured")

    key_hash = hashlib.sha256(proxy_key.encode("utf-8")).hexdigest()
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                f"{supabase_url.rstrip('/')}/rest/v1/api_keys",
                params={"key_hash": f"eq.{key_hash}", "select": "id,plan_tier"},
                headers=supabase_headers(service_key),
            )
            response.raise_for_status()
            rows = response.json()
    except (httpx.HTTPError, ValueError) as error:
        logger.exception("Supabase proxy-key validation failed")
        raise HTTPException(status_code=503, detail="Proxy key validation is unavailable") from error

    if not isinstance(rows, list) or not rows:
        raise HTTPException(status_code=401, detail="Invalid proxy key")
    return rows[0]


async def record_scan(
    api_key_id: str,
    decision: str,
    risk_score: int,
    latency_ms: float,
    triggers: list[dict[str, str]],
) -> bool:
    supabase_url, service_key = supabase_credentials()
    if not supabase_url or not service_key:
        logger.error("Scan telemetry is not configured")
        return False

    row = {
        "api_key_id": api_key_id,
        "decision": decision,
        "risk_score": risk_score,
        "latency_ms": latency_ms,
        "triggers_json": [
            {"id": trigger["id"], "category": trigger["category"]}
            for trigger in triggers
        ],
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            headers = supabase_headers(service_key)
            headers.update(
                {
                    "Content-Type": "application/json",
                    "Prefer": "return=minimal",
                }
            )
            response = await client.post(
                f"{supabase_url.rstrip('/')}/rest/v1/scan_logs",
                json=row,
                headers=headers,
            )
            response.raise_for_status()
    except httpx.HTTPError:
        logger.exception("Unable to record anonymized scan telemetry")
        return False
    return True


@app.post("/v1/chat/completions")
async def chat_completions(
    payload: dict[str, Any],
    x_proxy_key: str = Header(default="", alias="x-proxy-key"),
) -> Response:
    key_record = await validate_proxy_key(x_proxy_key)
    messages = payload.get("messages")
    if not isinstance(messages, list):
        raise HTTPException(status_code=422, detail="messages must be an array")

    text = extract_text(messages)
    if not text.strip():
        raise HTTPException(status_code=422, detail="No text content found in messages")
    if len(text) > MAX_PROMPT_CHARS:
        raise HTTPException(status_code=413, detail="Prompt exceeds the 100,000 character limit")

    started = time.perf_counter()
    fast_score, triggers = run_fast_rules(text)
    semantic_score = 0.0

    if fast_score < 50:
        semantic_score = await semantic_risk(text)
        if semantic_score > 0:
            triggers.append(
                {
                    "id": "SEM-001",
                    "category": "Semantic Prompt Injection",
                    "matched": "semantic intent signal",
                }
            )

    risk_score = max(fast_score, round(semantic_score * 100))
    decision = "BLOCK" if risk_score >= 50 else "FLAG" if risk_score > 0 else "ALLOW"
    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    telemetry_recorded = await record_scan(
        str(key_record["id"]),
        decision,
        risk_score,
        latency_ms,
        triggers,
    )

    if decision != "ALLOW":
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "message": f"Request classified as {decision} by PromptShield",
                    "type": "promptshield_guardrail_error",
                    "decision": decision,
                    "risk_score": risk_score,
                    "triggers": [
                        {"id": item["id"], "category": item["category"]}
                        for item in triggers
                    ],
                    "telemetry": "recorded" if telemetry_recorded else "unavailable",
                },
            },
        )

    upstream_base_url = os.environ.get("UPSTREAM_BASE_URL")
    if not upstream_base_url:
        raise HTTPException(status_code=503, detail="Upstream LLM is not configured")

    upstream_headers = {"Content-Type": "application/json"}
    upstream_api_key = os.environ.get("UPSTREAM_API_KEY")
    if upstream_api_key:
        upstream_headers["Authorization"] = f"Bearer {upstream_api_key}"

    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            upstream = await client.post(
                f"{upstream_base_url.rstrip('/')}/chat/completions",
                json=payload,
                headers=upstream_headers,
            )
    except httpx.HTTPError as error:
        logger.exception("Upstream LLM request failed")
        raise HTTPException(status_code=502, detail="Upstream LLM request failed") from error

    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type", "application/json"),
        headers={
            "x-promptshield-decision": decision,
            "x-promptshield-risk-score": str(risk_score),
            "x-promptshield-telemetry": "recorded" if telemetry_recorded else "unavailable",
        },
    )
