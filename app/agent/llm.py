"""Optional LLM call (analyst summary ke liye). Fail ho to None -> deterministic fallback."""
import httpx

from app import config


def complete(prompt: str, max_tokens: int = 300) -> str | None:
    if not config.AGENT_USE_LLM:
        return None
    headers = {"Content-Type": "application/json"}
    if config.UPSTREAM_API_KEY:
        headers["Authorization"] = f"Bearer {config.UPSTREAM_API_KEY}"
    try:
        r = httpx.post(f"{config.UPSTREAM_BASE_URL}/chat/completions", headers=headers, timeout=30, json={
            "model": config.AGENT_MODEL, "max_tokens": max_tokens, "temperature": 0.2,
            "messages": [{"role": "user", "content": prompt}]})
        return r.json()["choices"][0]["message"]["content"].strip()
    except Exception:
        return None
