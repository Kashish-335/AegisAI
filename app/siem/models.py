"""Provider-independent normalized security alert. Koi bhi SIEM (Wazuh, Splunk, Elastic...) is model mein convert hoga."""
from pydantic import BaseModel, Field


class SiemValidationError(ValueError):
    """Incoming SIEM payload invalid/malformed."""


class MitreTechnique(BaseModel):
    id: str                       # e.g. T1110 ya T1110.001 (MITRE ATT&CK Enterprise)
    name: str = ""
    tactic: str = ""
    source: str = "wazuh"         # wazuh (provided) | fallback (AegisAI heuristic)
    confidence: str = "provided"  # provided | medium | low
    evidence: str = ""            # fallback mapping ne kis cheez ko dekh ke ye diya
    framework: str = "ATT&CK"     # ATLAS (LLM attacks) se alag rakhne ke liye explicit


class IOC(BaseModel):
    type: str                     # ip | domain | url | md5 | sha1 | sha256
    value: str
    context: str = ""             # source_ip | destination_ip | file_hash | log_text
    verdict: str | None = None    # enrichment ke baad: unknown | suspicious | malicious
    score: float | None = None
    tags: list[str] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    note: str = ""


class SecurityAlert(BaseModel):
    source: str
    external_alert_id: str | None = None
    title: str
    description: str = ""
    severity: str = "low"          # low | medium | high | critical (AegisAI ke existing alerts jaisa)
    risk_score: float = 0.0        # 0-1, AegisAI risk scale
    host: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    user: str | None = None
    event_type: str = "other"
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list)
    timestamp: float
    metadata: dict = Field(default_factory=dict)   # sirf whitelisted, scrubbed fields
    fingerprint: str = ""
    dedupe_key: str = ""
