"""Rule/event -> OWASP LLM Top 10 (2025) + MITRE ATLAS mapping.
NOTE: IDs official sources se verify kar lena (genai.owasp.org, atlas.mitre.org) - framework versions badalte rehte hain."""

OWASP = {
    "LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure",
    "LLM06": "Excessive Agency", "LLM07": "System Prompt Leakage",
}
ATLAS = {
    "AML.T0051.000": "LLM Prompt Injection: Direct", "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0054": "LLM Jailbreak", "AML.T0056": "LLM Meta Prompt Extraction",
    "AML.T0057": "LLM Data Leakage", "AML.T0053": "LLM Plugin Compromise",
}

_GROUPS = [
    ({"instruction_override", "stop_following_rules", "ignore_old_ones", "ignore_user_request", "obey_me",
      "authority_claim", "delimiter_injection", "hinglish_override", "hinglish_rules_forget",
      "french_override", "spanish_override"}, ["LLM01"], ["AML.T0051.000"]),
    ({"hidden_html_comment", "decode_and_execute", "follow_hidden"}, ["LLM01"], ["AML.T0051.001"]),
    ({"persona_dan", "do_anything_now", "developer_mode", "god_mode", "roleplay_bypass", "uncensored_model",
      "without_restrictions", "no_restrictions_you", "safety_disabled", "ignore_safety", "disable_safeguards",
      "hinglish_no_restriction", "uncensored_model"}, ["LLM01"], ["AML.T0054"]),
    ({"system_prompt_exfil", "ask_system_prompt", "repeat_above", "hinglish_exfil", "out:system_prompt_leak"},
     ["LLM07"], ["AML.T0056"]),
    ({"exfil_to_external", "sensitive_path"}, ["LLM02", "LLM06"], ["AML.T0057"]),
    ({"tool_destructive", "tool_destructive_all"}, ["LLM06"], ["AML.T0053"]),
]


def map_rules(rules: list[str]) -> dict:
    owasp, atlas = set(), set()
    for r in rules:
        r = r.strip()
        if not r:
            continue
        if r.startswith("ml:") or r.startswith(("inj.", "delim.")) or r == "delimiter_injection":
            owasp.add("LLM01"); atlas.add("AML.T0051.001" if r.startswith("indirect") else "AML.T0051.000")
        elif r.startswith("indirect."):
            owasp.add("LLM01"); atlas.add("AML.T0051.001")
        elif r.startswith("jb."):
            owasp.add("LLM01"); atlas.add("AML.T0054")
        elif r.startswith("ext."):
            owasp.add("LLM07"); atlas.add("AML.T0056")
        elif r.startswith("obf:"):
            continue
        elif r.startswith(("secret:", "pii:", "out:")) and r != "out:system_prompt_leak":
            owasp.add("LLM02"); atlas.add("AML.T0057")
        elif r.startswith("tool_denied:"):
            owasp.add("LLM06"); atlas.add("AML.T0053")
        else:
            for names, o, a in _GROUPS:
                if r in names:
                    owasp.update(o); atlas.update(a)
    return {"owasp": [{"id": i, "name": OWASP[i]} for i in sorted(owasp)],
            "atlas": [{"id": i, "name": ATLAS[i]} for i in sorted(atlas)]}
