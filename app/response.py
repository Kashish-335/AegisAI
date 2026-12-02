"""Model response ko process karo: output scan + tool-call policy. Response in-place sanitize hota hai."""
from app import policy
from app.detectors import output_scan

_RANK = {"allow": 0, "redact": 1, "block": 2}


def process_response(data, system_texts: list[str], client_risk: float):
    """Returns (response_action, rules, events). events alerts ke liye hain."""
    action, rules, events = "allow", [], []
    if not isinstance(data, dict):
        return action, rules, events
    for choice in data.get("choices") or []:
        msg = choice.get("message") or {}
        content = msg.get("content")
        if isinstance(content, str) and content:
            v = output_scan.scan_output(content, system_texts)
            if v.action != "allow":
                msg["content"] = v.text
                rules += v.rules
                events.append({"type": "sensitive_data_in_output", "rules": v.rules})
                if _RANK[v.action] > _RANK[action]:
                    action = v.action
        calls = msg.get("tool_calls")
        if calls:
            kept = []
            for c in calls:
                fn = c.get("function") or {}
                d = policy.evaluate_tool_call(fn.get("name"), fn.get("arguments"), client_risk)
                if d.allowed:
                    kept.append(c)
                else:
                    rules.append(f"tool_denied:{fn.get('name')}:{d.rule}")
                    events.append({"type": "tool_policy_violation", "tool": fn.get("name"),
                                   "rule": d.rule, "reason": d.reason, "sensitivity": d.sensitivity})
                    action = "block"
            if len(kept) != len(calls):
                if kept:
                    msg["tool_calls"] = kept
                else:
                    msg.pop("tool_calls", None)
                    if not msg.get("content"):
                        msg["content"] = "[AegisAI] Tool call blocked by security policy."
                    choice["finish_reason"] = "stop"
    return action, rules, events
