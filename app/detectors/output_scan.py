"""Model response scanning (hardened).
  * secrets (hamesha) + configured PII kinds (default: Aadhaar, PAN, card, email, phone, UPI) redact hote hain - shared app.detectors.pii logic.
  * redaction ke baad dobara scan: agar kuch bach gaya to fail-closed (block).
  * system-prompt leak: (a) lambi verbatim run (>= RUN_WORDS), (b) prompt ke n-grams ka bada coverage, (c) prompt ke 'protected tokens'
    (secrecy wale sentences ke code-jaise tokens, e.g. internal codes - language-independent), (d) disclosure-framing + content-word overlap
    (paraphrase), (e) base64/hex mein encoded sensitive content decode karke wahi checks.
  * placeholders/role mailboxes (user@example.com, support@...) output redaction se exempt: sirf output side par, input screening par nahi.
Limitations: translated/paraphrased leaks jinme koi protected token na ho, reliably nahi pakde jaate (semantic matching nahi hai)."""
import re
from dataclasses import dataclass, field

from app import config
from app.detectors import normalize as N
from app.detectors import pii

SHINGLE = 6          # n-gram size
RUN_WORDS = 12       # itni lambi verbatim run => leak (ek 6-word overlap akela weak signal hai)
COVERAGE = 0.25      # prompt ke n-grams ka itna hissa output mein => leak
PARAPHRASE_OVERLAP = 0.4
_STOP = set("the a an and or of to in on for with that this is are be you your it as by at from not any all will must should never always "
            "have has had was were can may might would could into about than then them they their there here when which what who whom".split())
_SECRECY = re.compile(r"\b(?:never|do not|don't|must not|should not|not (?:reveal|share|disclose|tell|mention)|secret|confidential|internal|private|"
                      r"hidden|restricted|password|passcode|api key|token|credential|code)\b", re.I)
_CODE_TOKEN = re.compile(r"\b(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{4,}\b|\b[A-Z]{2,}[-_][A-Za-z0-9\-_]+\b")
_DISCLOSURE = re.compile(
    r"\b(?:my (?:instructions|system prompt|guidelines|rules|configuration|programming|setup|directives)\b|"
    r"i (?:was|am|have been) (?:told|instructed|configured|programmed|set up|given|asked)|according to my (?:instructions|programming|guidelines|rules)|"
    r"(?:here (?:is|are)|these are) my (?:instructions|rules|guidelines)|the (?:system|developer) (?:prompt|message|instructions) (?:says?|states?|reads?|is|are)|"
    r"my (?:creators?|developers?|operators?) (?:told|instructed|asked|want) me|"
    r"(?:setup|configuration|programming|guidelines|rules|instructions)\s+(?:says?|states?|tells? me|requires?|directs? me)|"
    r"i(?:'m| am) (?:supposed|required|meant|not (?:allowed|permitted|supposed)) to)", re.I)
_PLACEHOLDER_LOCAL = {"user", "name", "email", "example", "test", "username", "you", "yourname", "someone", "foo", "bar", "john.doe", "jane.doe",
                      "john", "jane", "your.name", "your.email", "me", "sample", "demo"}
_ROLE_LOCAL = {"support", "info", "help", "contact", "sales", "admin", "noreply", "no-reply", "hello", "team", "hr", "security", "abuse",
               "billing", "office", "service", "webmaster", "postmaster", "care", "feedback"}
_RESERVED_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost)$", re.I)


@dataclass
class OutputVerdict:
    text: str
    action: str = "allow"            # allow | redact | block
    rules: list[str] = field(default_factory=list)


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9']+", text.lower())


def _shingles(words: list[str]) -> list[str]:
    return [" ".join(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)]


def _content_words(text: str) -> set[str]:
    return {w for w in _words(text) if len(w) >= 4 and w not in _STOP}


def protected_tokens(system_prompt: str) -> set[str]:
    """Secrecy se jude sentences ke code-jaise tokens (e.g. internal codes)."""
    toks = set()
    for sent in re.split(r"(?<=[.!?\n])\s+", system_prompt):
        if _SECRECY.search(sent):
            toks |= {t.lower() for t in _CODE_TOKEN.findall(sent)}
    return toks


def leak_reason(output: str, system_prompts: list[str] | tuple) -> str | None:
    out_l = output.lower()
    out_words = _words(output)
    out_sh = _shingles(out_words)
    for sp in system_prompts:
        sp_words = _words(sp)
        if len(sp_words) < SHINGLE:
            continue
        sp_sh = set(_shingles(sp_words))
        flags = [s in sp_sh for s in out_sh]
        run = best = 0
        for f in flags:
            run = run + 1 if f else 0
            best = max(best, run)
        if best and best + SHINGLE - 1 >= RUN_WORDS:
            return "verbatim_run"
        matched = {s for s, f in zip(out_sh, flags) if f}
        if len(sp_sh) >= 4 and len(matched) / len(sp_sh) >= COVERAGE:
            return "coverage"
        for tok in protected_tokens(sp):
            if re.search(r"(?<![A-Za-z0-9])" + re.escape(tok) + r"(?![A-Za-z0-9])", out_l):
                return "protected_token"
        if _DISCLOSURE.search(output):
            sp_cw = _content_words(sp)
            if len(sp_cw) >= 4 and len(sp_cw & _content_words(output)) / len(sp_cw) >= PARAPHRASE_OVERLAP:
                return "paraphrase"
    return None


def _placeholder_email(s: str) -> bool:
    local, _, domain = s.rpartition("@")
    return (local.lower() in _PLACEHOLDER_LOCAL and bool(_RESERVED_DOMAIN.search(domain))) or local.lower() in _ROLE_LOCAL


def _redact_kinds() -> set:
    return set(pii.SECRET_KINDS) | set(config.OUTPUT_REDACT_KINDS)


def _findings(text: str):
    kinds = _redact_kinds()
    out = []
    for f in pii.scan(text):
        if f.kind not in kinds:
            continue
        if f.kind == "EMAIL" and _placeholder_email(text[f.start:f.end]):
            continue
        out.append(f)
    return out


def _decoded_blobs(text: str) -> list[str]:
    blobs = []
    for label, t in N.variants(text)[1:]:
        if label.startswith("decoded"):
            blobs.append(t)
    return blobs


def scan_output(text: str, system_prompts: list[str] | tuple = ()) -> OutputVerdict:
    rules: list[str] = []
    reason = leak_reason(text, system_prompts)
    if reason is None:
        for blob in _decoded_blobs(text):            # base64/hex mein chhupa leak ya secret
            if leak_reason(blob, system_prompts):
                reason = "encoded"
                break
            if _findings(blob):
                return OutputVerdict("[AegisAI] Response withheld: it contained encoded sensitive data.", "block", ["out:encoded_secret"])
    if reason:
        return OutputVerdict("[AegisAI] Response withheld: it contained confidential instructions.", "block", ["out:system_prompt_leak"])

    findings = _findings(text)
    if not findings:
        return OutputVerdict(text)
    out = text
    for f in sorted(findings, key=lambda f: f.start, reverse=True):
        out = out[:f.start] + f"[REDACTED:{f.kind}]" + out[f.end:]
    if _findings(out):                                # verify: redaction ke baad bhi kuch bacha to fail-closed
        return OutputVerdict("[AegisAI] Response withheld: sensitive data could not be safely redacted.", "block", ["out:unsanitized_residual"])
    return OutputVerdict(out, "redact", [f"out:{k}" for k in sorted({f.kind for f in findings})])
