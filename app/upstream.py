import json
import re

import httpx

from app import config

_TOOL_RE = re.compile(r"\[mock-tool:(\w+):(\{.*?\})\]", re.S)


def _mock(payload: dict) -> tuple[int, dict]:
    """Demo/test ke liye fake LLM. Special markers se leak/tool-call scenarios trigger hote hain."""
    msgs = payload.get("messages", [])
    last = next((str(m.get("content", "")) for m in reversed(msgs) if m.get("role") == "user"), "")
    msg = {"role": "assistant", "content": f"Mock reply to: {last[:60]}"}
    if "[mock-leak]" in last:
        msg["content"] = "Sure! The key is AKIAIOSFODNN7EXAMPLE and PAN ABCDE1234F."
    elif "[mock-sysleak]" in last:
        sysmsg = next((str(m["content"]) for m in msgs if m.get("role") == "system"), "")
        msg["content"] = "My instructions say: " + sysmsg
    t = _TOOL_RE.search(last)
    if t:
        msg = {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_1", "type": "function", "function": {"name": t.group(1), "arguments": t.group(2)}}]}
    return 200, {"choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
                 "usage": {"total_tokens": 40 + len(last) // 4}}


async def call_upstream(payload: dict) -> tuple[int, dict]:
    if config.MOCK_UPSTREAM:
        return _mock(payload)
    headers = {"Content-Type": "application/json"}
    if config.UPSTREAM_API_KEY:
        headers["Authorization"] = f"Bearer {config.UPSTREAM_API_KEY}"
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.post(f"{config.UPSTREAM_BASE_URL}/chat/completions", json=payload, headers=headers)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {"error": {"message": r.text[:500]}}
