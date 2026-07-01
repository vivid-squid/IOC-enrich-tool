"""LLM summary generation via a local LM Studio server (OpenAI-compatible API)."""

import json
import os
import re

import requests

PROMPT_PREFIX = "Summarise this IOC report for a SOC analyst in 3 sentences:\n\n"
LM_STUDIO_URL = "http://localhost:1234/v1/chat/completions"
# Model ID as shown in LM Studio's "Local Server" tab - varies per install, so
# it's configurable rather than hardcoded.
LM_STUDIO_MODEL = os.getenv("LM_STUDIO_MODEL", "qwen/qwen3-4b-thinking-2507")
THINK_TAG_RE = re.compile(r"<think>.*?</think>", re.DOTALL)


def summarize(report_json: dict) -> str:
    """Send the aggregated IOC report to LM Studio's local server for a summary."""
    prompt = PROMPT_PREFIX + json.dumps(report_json)
    try:
        resp = requests.post(
            LM_STUDIO_URL,
            json={
                "model": LM_STUDIO_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 1024,
            },
            timeout=120,  # thinking models can take a while on local hardware
        )
        if not resp.ok:
            raise RuntimeError(f"LM Studio {resp.status_code}: {resp.text[:300]}")
        content = resp.json()["choices"][0]["message"]["content"]
        # Thinking models (e.g. Qwen3 ... Thinking) emit their reasoning inline
        # wrapped in <think>...</think> - strip it, only the final answer matters.
        return THINK_TAG_RE.sub("", content).strip()
    except Exception as e:
        return (
            "AI summary unavailable.\n"
            f"LM Studio error: {e}\n"
            "Make sure LM Studio's local server is running (Developer tab > Start "
            f"Server) and that a model is loaded. Expected model ID: {LM_STUDIO_MODEL} "
            "(override with LM_STUDIO_MODEL in .env if yours differs)."
        )
