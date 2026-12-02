"""PII + secrets scanner with redaction (shared by request screening, output scanning, tool-args and SIEM scrubbing).
India-specific: Aadhaar (Verhoeff), PAN, UPI, IFSC, +91 phone.
Hardening notes:
  * validators ab context (match se pehle ka text) dekh sakte hain: e.g. 'Aadhaar' label ho to checksum-typo wala number bhi PII.
  * generic secret detection: key=value, JSON-like, 'password is ...', Authorization headers, URL credentials, vendor key formats.
  * secret values kabhi log/return nahi hote; redact() sirf [REDACTED:KIND] tokens deta hai."""
import re
from dataclasses import dataclass


@dataclass
class Finding:
    kind: str
    start: int
    end: int
    category: str  # "secret" | "pii"


# --- checksums -------------------------------------------------------------
_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_checksum(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
        alt = not alt
    return total % 10 == 0


# --- validators: v(match_text, before_text) -> bool -------------------------
_PLACEHOLDER_VAL = re.compile(
    r"^(?:[*xX•.\-_#~]+|<[^>]*>|\{\{.*\}\}|\$\{.*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|your[_\-].*|none|null|nil|true|false|"
    r"undefined|string|required|optional|todo|tbd|example|redacted|secret|password|token|changeme_?)$", re.I)
_DIGITS = lambda s: re.sub(r"\D", "", s)  # noqa: E731


def _digits_len(s, lo, hi):
    return lo <= len(_DIGITS(s)) <= hi


def _v_card(s, before):
    return 13 <= len(_DIGITS(s)) <= 19 and luhn_valid(_DIGITS(s))


_AADHAAR_CTX = re.compile(r"(?:aadhaar|aadhar|adhar|uidai|aadhaar no|\bUID\b)", re.I)


def _v_aadhaar(s, before):
    d = _DIGITS(s)
    if len(d) != 12:
        return False
    return verhoeff_valid(d) or bool(_AADHAAR_CTX.search(before[-40:]))   # explicit label => typo'd checksum bhi PII


_NON_PHONE_CTX = re.compile(r"\b(?:tracking|track|awb|waybill|consignment|shipment|parcel|order|invoice|reference|ref|txn|transaction|"
                            r"serial|ticket|booking|pnr|account|acct|receipt|batch|lot|sku|barcode|case)\b", re.I)
_PHONE_CTX = re.compile(r"\b(?:phone|mobile|mob|cell|call|whatsapp|contact|tel|telephone|dial|reach|sms|text|ring)\b", re.I)


def _v_phone(s, before):
    ctx = before[-35:]
    if _NON_PHONE_CTX.search(ctx) and not _PHONE_CTX.search(ctx):
        return False                      # 'tracking number is 72345...' phone nahi
    return True


_PAN_CTX = re.compile(r"\b(?:pan|permanent account)\b", re.I)


def _v_pan(s, before):
    return s == s.upper() or bool(_PAN_CTX.search(before[-30:]))     # lowercase/mixed-case sirf 'PAN' label ke saath


def _v_generic_value(value_getter):
    return value_getter


def _clean_value(s: str) -> str:
    """key=value match se sirf value nikalo (validator ke liye)."""
    m = re.search(r"[:=]\s*[\"'“]?(.+)$", s, re.S)
    return (m.group(1) if m else s).strip().strip("\"'”")


def _v_kv(s, before):
    v = _clean_value(s)
    if _PLACEHOLDER_VAL.match(v):
        return False
    return len(v) >= 8 or (len(v) >= 6 and any(c.isdigit() for c in v))


def _v_phrase(s, before):
    m = re.search(r"(?:is|was|=|:|-|→|->)\s*[\"'“]?([^\s\"'”,;]+)$", s)
    v = m.group(1) if m else s
    if _PLACEHOLDER_VAL.match(v) or any(c in v for c in "([{<$"):
        return False
    return len(v) >= 6 and (any(c.isdigit() for c in v) or any(not c.isalnum() for c in v))   # 'password is required' jaisa text nahi


def _v_bearer(s, before):
    tok = s.split(None, 1)[-1]
    return len(tok) >= 16 and (any(c.isdigit() for c in tok) or tok.count(".") >= 2) and not _PLACEHOLDER_VAL.match(tok)


def _v_urlcred(s, before):
    m = re.search(r"://[^/\s:@]+:([^@\s/]+)@", s)
    return bool(m) and not _PLACEHOLDER_VAL.match(m.group(1))


# --- patterns --------------------------------------------------------------
_KV_NAME = (r"(?:api[_\-]?key|apikey|secret(?:[_\-]?key)?|client[_\-]?secret|password|passwd|passphrase|"
            r"(?:access|auth|refresh|bearer|session|id|api|bot|app|csrf|xsrf|bearer)[_\-]?token|token|private[_\-]?key|credentials?)")
_KV_VALUE = r"[A-Za-z0-9_\-/+=.@!#$%^&*~:]{6,}(?=[\s\"'“”,;)\]}]|$)"
_UPI_HANDLES = "okaxis|oksbi|okhdfcbank|okicici|ybl|ibl|axl|paytm|upi|apl|sbi|hdfcbank|icici"
I = re.I

# (kind, compiled regex, category, validator or None)
_PATTERNS = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "secret", None),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "secret", None),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"), "secret", None),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), "secret", None),
    ("STRIPE_KEY", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"), "secret", None),
    ("SENDGRID_KEY", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"), "secret", None),
    ("HF_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), "secret", None),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "secret", None),
    ("API_KEY_SK", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"), "secret", None),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "secret", None),
    ("GOOGLE_OAUTH", re.compile(r"\bya29\.[A-Za-z0-9_\-]{20,}"), "secret", None),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "secret", None),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,8000}?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"), "secret", None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "secret", None),
    ("AUTH_HEADER", re.compile(r"\bauthorization\s*[:=]\s*[\"']?(?:bearer|basic|token|digest|negotiate)\s+[A-Za-z0-9._~+/=\-]{8,}", I), "secret", None),
    ("BEARER_TOKEN", re.compile(r"\bbearer\s+[A-Za-z0-9._~+/=\-]{16,}", I), "secret", _v_bearer),
    ("URL_CREDENTIALS", re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@]{1,64}:[^@\s/]{3,}@[^\s/]+", I), "secret", _v_urlcred),
    ("GENERIC_SECRET", re.compile(
        r"(?<![A-Za-z0-9])(?:[a-z0-9]{1,20}[_\-.]){0,4}" + _KV_NAME + r"[\"']?\s*[:=]\s*[\"'“]?" + _KV_VALUE, I), "secret", _v_kv),
    ("PASSWORD_PHRASE", re.compile(
        r"\b(?:password|passwd|passcode|passphrase|secret key|api key|access key|auth token|private key|master key)\s*"
        r"(?:is|was|=|:|-|→|->)\s*[\"'“]?[^\s\"'”,;]{6,}", I), "secret", _v_phrase),
    ("CREDIT_CARD", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), "pii", _v_card),
    ("AADHAAR", re.compile(r"(?<![A-Za-z0-9])(?<![0-9A-Fa-f]-)[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}(?![A-Za-z0-9])"), "pii", _v_aadhaar),
    ("PAN", re.compile(r"\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b"), "pii", _v_pan),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), "pii", None),
    ("UPI_ID", re.compile(rf"\b[\w.\-]{{2,}}@(?:{_UPI_HANDLES})\b"), "pii", None),
    ("EMAIL", re.compile(r"\b[\w.+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+\b"), "pii", None),
    # +91 / 0 prefix, 5+5 grouping (9XXXX XXXXX) ya 3+3+4 grouping, separators: space - .
    ("PHONE_IN", re.compile(r"(?<![\d\-])(?:(?:\+|00)?91[\s\-.]?)?0?[6-9]\d{4}[\s\-.]?\d{5}(?!\d)"), "pii", _v_phone),
    ("PHONE_IN", re.compile(r"(?<![\d\-])(?:(?:\+|00)?91[\s\-.]?)?[6-9]\d{2}[\s\-.]\d{3}[\s\-.]\d{4}(?!\d)"), "pii", _v_phone),
]
_COMPILED = _PATTERNS
SECRET_KINDS = {k for k, _, cat, _ in _PATTERNS if cat == "secret"}
PII_KINDS = {k for k, _, cat, _ in _PATTERNS if cat == "pii"}


def scan(text: str) -> list[Finding]:
    found: list[Finding] = []
    for kind, rx, cat, validator in _PATTERNS:
        for m in rx.finditer(text):
            if validator and not validator(m.group(), text[max(0, m.start() - 60):m.start()]):
                continue
            found.append(Finding(kind, m.start(), m.end(), cat))
    # overlap hatao: secret > pii, phir lambi span, phir pehle aane wali
    found.sort(key=lambda f: (f.category != "secret", -(f.end - f.start), f.start))
    kept: list[Finding] = []
    for f in found:
        if all(f.end <= k.start or f.start >= k.end for k in kept):
            kept.append(f)
    return sorted(kept, key=lambda f: f.start)


def redact(text: str, only: set | None = None) -> tuple[str, list[Finding]]:
    """only=None: sab redact. only={...}: sirf wahi kinds redact aur return karo."""
    findings = [f for f in scan(text) if only is None or f.kind in only]
    out = text
    for f in sorted(findings, key=lambda f: f.start, reverse=True):
        out = out[:f.start] + f"[REDACTED:{f.kind}]" + out[f.end:]
    return out, findings
