"""Security pipeline: request inspect -> (block | redact | allow)."""
import copy
from dataclasses import dataclass, field

from app import config
from app.detectors import injection, pii


@dataclass
class Verdict:
    risk_score: float = 0.0          # 0.0 (safe) -> 1.0 (very risky)
    action: str = "allow"            # allow | block | redact
    rules: list[str] = field(default_factory=list)
    messages: list[dict] | None = None   # redact hone par sanitized messages


def _map_text(msg: dict, fn):
    """Message content (str ya multimodal list) pe fn lagao."""
    c = msg.get("content")
    if isinstance(c, str):
        msg["content"] = fn(c)
    elif isinstance(c, list):
        for part in c:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                part["text"] = fn(part["text"])


def _text(msg: dict) -> str:
    c = msg.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(p.get("text", "") for p in c if isinstance(p, dict))
    return ""


def inspect_request(messages: list[dict], threshold: float | None = None) -> Verdict:
    thr = config.BLOCK_THRESHOLD if threshold is None else threshold
    inj_score, rules_hit = 0.0, []
    cleaned = copy.deepcopy(messages)
    pii_kinds, secret_kinds = [], []

    for orig, new in zip(messages, cleaned):
        if orig.get("role") == "system":      # developer ka system prompt trusted hai
            continue
        s, hits = injection.detect(_text(orig))
        inj_score = max(inj_score, s)
        rules_hit += hits

        def _redact(t):
            out, findings = pii.redact(t)
            for f in findings:
                (secret_kinds if f.category == "secret" else pii_kinds).append(f.kind)
            return out
        _map_text(new, _redact)

    leak_score = 0.7 if secret_kinds else (0.4 if pii_kinds else 0.0)
    risk = round(1 - (1 - inj_score) * (1 - leak_score), 4)
    rules_hit += [f"secret:{k}" for k in sorted(set(secret_kinds))]
    rules_hit += [f"pii:{k}" for k in sorted(set(pii_kinds))]

    if inj_score >= thr:
        return Verdict(risk, "block", rules_hit)
    if secret_kinds or pii_kinds:
        return Verdict(risk, "redact", rules_hit, cleaned)
    return Verdict(risk, "allow", rules_hit)


def inspect_response(text: str) -> Verdict:
    # TODO (Week 3): output scanning / redaction
    return Verdict()
