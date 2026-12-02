"""SIEM-agnostic helpers: sanitization, risk/severity scale, event classification, fingerprints."""
import hashlib
import ipaddress
import re
import unicodedata

from app.detectors import pii

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u2028\u2029\ufeff]")
_HOST_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")


def clean_text(value, max_len: int = 500, scrub: bool = True) -> str:
    """Untrusted text ko safe banao: control chars hatao, whitespace normalize, secrets redact, truncate."""
    if value is None:
        return ""
    s = unicodedata.normalize("NFKC", str(value))
    s = _CTRL.sub(" ", s)
    s = re.sub(r"[ \t]+", " ", s).strip()
    if scrub:
        s, _ = pii.redact(s, only=pii.SECRET_KINDS)
    return s[:max_len]


def clean_ip(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def clean_host(value) -> str | None:
    s = clean_text(value, 128, scrub=False)
    return s if s and _HOST_RE.match(s) else None


def clean_user(value) -> str | None:
    s = clean_text(value, 64)
    return s or None


# ---- risk / severity (AegisAI scale: 0-1; low<0.3<=medium<0.6<=high<0.85<=critical) ----
def wazuh_level_to_risk(level: int) -> float:
    """Wazuh rule level 0-15 -> 0-1 (linear)."""
    return round(max(0, min(15, level)) / 15, 3)


def severity_from_risk(risk: float) -> str:
    if risk >= 0.85:
        return "critical"
    if risk >= 0.6:
        return "high"
    if risk >= 0.3:
        return "medium"
    return "low"


# ---- event classification ----
def classify_event(groups: list[str], text: str) -> str:
    g = {x.lower() for x in groups}
    t = text.lower()
    if g & {"virustotal", "malware", "virus", "yara", "clamd"} or re.search(
            r"\b(malware|trojan|ransomware|virus|engines detected)\b", t):
        return "malware"
    if re.search(r"mimikatz|sekurlsa|lsass|ntds\.dit", t):
        return "credential_access"
    if "authentication_failures" in g or re.search(
            r"brute.?force|multiple (failed|authentication)|password spray", t):
        return "brute_force"
    if "privilege_escalation" in g or "privilege escalation" in t:
        return "privilege_escalation"
    if "suspicious_process" in g or re.search(
            r"powershell|pwsh|certutil|bitsadmin|mshta|regsvr32|rundll32", t):
        return "suspicious_process"
    if re.search(r"login session opened|accepted (password|publickey)|logon success", t):
        return "authentication"
    return "other"


def build_dedupe_key(source: str, rule_id: str, host, src_ip, user, dst_ip) -> str:
    raw = "|".join(str(x or "") for x in (source, rule_id, host, src_ip, user, dst_ip))
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def build_fingerprint(source: str, external_id, dedupe_key: str) -> str:
    if external_id:
        return hashlib.sha256(f"{source}|{external_id}".encode()).hexdigest()[:32]
    return dedupe_key
