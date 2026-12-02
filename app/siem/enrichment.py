"""IOC extraction + provider-independent enrichment.
MockProvider hamesha offline deterministic rehta hai. VirusTotal provider (real API, optional) neeche
EnrichmentProvider subclass ke tor par implement hai aur app.siem.enrichment.PROVIDERS mein register hai;
config SIEM_ENRICHMENT_PROVIDERS se enable/hota hai."""
import base64
import ipaddress
import re
import time

import httpx
from abc import ABC, abstractmethod

from app import cache as _cache_mod
from app import config
from app.siem.models import IOC

MAX_IOCS = 50
TI_CACHE_TTL_SEC = config.TI_CACHE_TTL_SEC
_TI_CACHE_ORG_ID = 1  # Default org; enrichment results are public IOC reputation data

# --- Provider resilience / retry configuration ---
_TI_MAX_RETRIES = 2                      # max retries after first attempt (3 total)
_TI_BASE_BACKOFF_SEC = 0.5               # initial backoff, doubles each retry
_TI_MAX_BACKOFF_SEC = 8.0                # cap backoff
_TI_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


def _ti_backoff_delay(retry_index: int, retry_after: float | None) -> float:
    """Bounded exponential backoff with optional Retry-After override.

    Never exceeds _TI_MAX_BACKOFF_SEC. retry_index is 0-based for the first retry.
    """
    if retry_after is not None and retry_after > 0:
        return min(float(retry_after), _TI_MAX_BACKOFF_SEC)
    return min(_TI_BASE_BACKOFF_SEC * (2 ** retry_index), _TI_MAX_BACKOFF_SEC)


def _ti_should_retry(status_code: int | None, exc: Exception | None) -> bool:
    """True only for safe transient failures worth retrying.

    Retryable: 429 (rate limit), 5xx (server errors), network/timeout errors.
    Not retryable: permanent 4xx (400, 401, 403, 404, etc.) except 429.
    """
    if status_code is not None:
        return status_code in _TI_RETRYABLE_STATUS
    if exc is not None:
        return isinstance(exc, (httpx.TimeoutException, httpx.NetworkError,
                                httpx.ConnectError, httpx.ReadTimeout,
                                httpx.ConnectTimeout, OSError))
    return False


def _ti_cache_key(provider_name: str, ioc_type: str, ioc_value: str) -> str:
    """Build a cache key for threat-intel enrichment results.

    Enrichment results are public IOC reputation data (VirusTotal/AbuseIPDB scores)
    and contain no tenant-specific or secret information, so a single shared
    namespace (org_id=1) is safe and avoids cross-tenant cache misses.
    """
    return f"ti:{provider_name}:{ioc_type}:{ioc_value.lower()}"


def _ti_cache_get(provider_name: str, ioc_type: str, ioc_value: str) -> dict | None:
    """Read a cached enrichment result. Fails open: any error returns None."""
    try:
        result = _cache_mod.cache.get_json(_TI_CACHE_ORG_ID,
                                           _ti_cache_key(provider_name, ioc_type, ioc_value))
        if not isinstance(result, dict):
            return None
        return result
    except Exception:
        return None


def _ti_cache_set(provider_name: str, ioc_type: str, ioc_value: str,
                  result: dict, ttl_sec: int | None = None) -> None:
    """Write a cached enrichment result. Fails open: any error is swallowed."""
    try:
        _cache_mod.cache.set_json(_TI_CACHE_ORG_ID,
                                  _ti_cache_key(provider_name, ioc_type, ioc_value),
                                  result, ttl_sec=ttl_sec or TI_CACHE_TTL_SEC)
    except Exception:
        pass
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4",
    "255.255.255.255/32")]
_NOT_TLD = {"log", "txt", "exe", "dll", "sys", "bat", "cmd", "sh", "py", "conf", "cfg", "json", "xml", "yml", "yaml",
            "php", "js", "ini", "tmp", "dat", "bin", "local", "localdomain", "lan", "internal", "home", "corp",
            "intranet", "ps", "so", "db", "gz", "zip", "pid", "service"}

_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]\\]{1,300}", re.I)
_DOMAIN_RE = re.compile(r"(?<![\w./\\@-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])", re.I)
_HASH_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


def is_internal_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a in n for n in _INTERNAL_NETS if n.version == a.version)


def _valid_domain(d: str) -> bool:
    d = d.lower().rstrip(".")
    tld = d.rsplit(".", 1)[-1]
    return tld not in _NOT_TLD and len(d) <= 253 and not _IP_RE.fullmatch(d)


def extract_iocs(text: str = "", source_ip=None, destination_ip=None, hashes: list[str] | None = None) -> list[IOC]:
    found: dict[tuple, IOC] = {}

    def add(t, v, ctx):
        key = (t, v.lower())
        if key not in found and len(found) < MAX_IOCS:
            found[key] = IOC(type=t, value=v if t in ("url",) else v.lower(), context=ctx)

    for ip, ctx in ((source_ip, "source_ip"), (destination_ip, "destination_ip")):
        if ip and not is_internal_ip(ip):
            add("ip", ip, ctx)
    for h in hashes or []:
        if h and len(h) in _HASH_TYPES and re.fullmatch(r"[0-9a-fA-F]+", h):
            add(_HASH_TYPES[len(h)], h, "file_hash")

    text = (text or "")[:20000]
    for m in _URL_RE.finditer(text):
        url = m.group().rstrip(".,;:!?)")
        add("url", url, "log_text")
        host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0].split("?")[0]
        if _IP_RE.fullmatch(host):
            if not is_internal_ip(host):
                add("ip", host, "log_text")
        elif _valid_domain(host):
            add("domain", host, "log_text")
    for m in _IP_RE.finditer(text):
        ip = m.group()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not is_internal_ip(ip):
            add("ip", ip, "log_text")
    for m in _DOMAIN_RE.finditer(text):
        if _valid_domain(m.group()):
            add("domain", m.group(), "log_text")
    for m in _HASH_RE.finditer(text):
        add(_HASH_TYPES[len(m.group())], m.group(), "log_text")
    return list(found.values())


# ---------------- enrichment ----------------
_ORDER = {"unknown": 0, "suspicious": 1, "malicious": 2}


class EnrichmentProvider(ABC):
    name = "base"

    @abstractmethod
    def enrich(self, ioc: IOC) -> dict | None:
        """Return {"verdict","score","tags","note"} ya None (provider ko IOC ke baare mein kuch nahi pata)."""


class MockProvider(EnrichmentProvider):
    """Offline deterministic 'threat intel'. Sirf synthetic/test indicators jaante hain - koi network call nahi."""
    name = "mock-local"
    INTEL = {
        "203.0.113.45": ("suspicious", 0.6, ["synthetic", "ssh-scanner"], "Synthetic demo indicator (TEST-NET-3 range)"),
        "198.51.100.23": ("malicious", 0.9, ["synthetic", "c2"], "Synthetic demo indicator (TEST-NET-2 range)"),
        "payload.example.net": ("suspicious", 0.6, ["synthetic", "payload-host"], "Synthetic demo domain"),
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":
            ("malicious", 0.95, ["eicar", "test-file"], "EICAR antivirus test file (harmless test signature)"),
        "44d88612fea8a8f36de82e1278abb02f":
            ("malicious", 0.95, ["eicar", "test-file"], "EICAR antivirus test file (harmless test signature)"),
        "3395856ce81f2b7382dee72602f798b642f14140":
            ("malicious", 0.95, ["eicar", "test-file"], "EICAR antivirus test file (harmless test signature)"),
    }

    def enrich(self, ioc: IOC) -> dict | None:
        hit = self.INTEL.get(ioc.value.lower())
        if hit:
            return {"verdict": hit[0], "score": hit[1], "tags": list(hit[2]), "note": hit[3]}
        return None


# ---------------- VirusTotal provider ----------------
_VT_BASE_URL = "https://www.virustotal.com/api/v3"
_VT_SUPPORTED_TYPES = {"ip", "domain", "url", "md5", "sha1", "sha256"}


def _vt_url_for(ioc: IOC) -> str | None:
    """VirusTotal v3 API endpoint for a given IOC type/value. None if type unsupported."""
    t = ioc.type
    v = ioc.value
    if t == "ip":
        return f"{_VT_BASE_URL}/ip_addresses/{v}"
    if t == "domain":
        return f"{_VT_BASE_URL}/domains/{v}"
    if t in ("md5", "sha1", "sha256"):
        return f"{_VT_BASE_URL}/files/{v}"
    if t == "url":
        # VirusTotal v3 URL ID = base64url-encode (no padding) of the full URL
        url_id = base64.urlsafe_b64encode(v.encode()).decode().rstrip("=")
        return f"{_VT_BASE_URL}/urls/{url_id}"
    return None


def _vt_verdict(stats: dict) -> dict | None:
    """Normalize VirusTotal last_analysis_stats into {"verdict","score","tags","note"} or None."""
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total = malicious + suspicious + harmless + undetected

    if malicious > 0:
        score = round(min(0.95, 0.5 + 0.1 * malicious), 2)
        return {
            "verdict": "malicious",
            "score": score,
            "tags": ["virustotal", "malicious"],
            "note": f"{malicious}/{total} engines detected this as malicious",
        }
    if suspicious > 0:
        score = round(min(0.9, 0.3 + 0.1 * suspicious), 2)
        return {
            "verdict": "suspicious",
            "score": score,
            "tags": ["virustotal", "suspicious"],
            "note": f"{suspicious}/{total} engines flagged this as suspicious",
        }
    return {
        "verdict": "unknown",
        "score": 0.0,
        "tags": ["virustotal", "clean"],
        "note": f"No engines detected threats ({total} engines scanned)",
    }


class VirusTotalProvider(EnrichmentProvider):
    """Real VirusTotal v3 API enrichment. Fail-safe: any error -> None (never breaks ingestion)."""

    name = "virustotal"
    _TIMEOUT = httpx.Timeout(10.0, connect=5.0)

    def __init__(self):
        self.api_key = config.VIRUSTOTAL_API_KEY or ""

    def enrich(self, ioc: IOC) -> dict | None:
        # Unsupported IOC type -> no intel (fail safely)
        if ioc.type not in _VT_SUPPORTED_TYPES:
            return None
        # Missing API key -> no intel (never break ingestion)
        if not self.api_key:
            return None

        # Cache hit -> return without calling the provider
        try:
            cached = _ti_cache_get("virustotal", ioc.type, ioc.value)
        except Exception:
            cached = None
        if cached is not None:
            return cached

        url = _vt_url_for(ioc)
        if url is None:
            return None

        # Bounded retry for safe transient failures only
        last_status: int | None = None
        for attempt in range(_TI_MAX_RETRIES + 1):
            try:
                with httpx.Client(timeout=self._TIMEOUT) as client:
                    resp = client.get(url, headers={"x-apikey": self.api_key})
            except (httpx.TimeoutException, httpx.NetworkError, httpx.ConnectError,
                    httpx.ReadTimeout, httpx.ConnectTimeout, OSError) as exc:
                last_status = None
                if attempt < _TI_MAX_RETRIES and _ti_should_retry(None, exc):
                    time.sleep(_ti_backoff_delay(attempt, None))
                    continue
                # Timeout / network failure -> fail safely
                return None

            last_status = resp.status_code

            # 404 = not in VirusTotal dataset -> no intel, not an error (no retry)
            if resp.status_code == 404:
                return None
            # 429 = rate limited -> retry honoring Retry-After, else backoff (not cached)
            if resp.status_code == 429:
                if attempt < _TI_MAX_RETRIES:
                    retry_after = None
                    ra = resp.headers.get("Retry-After")
                    if ra:
                        try:
                            retry_after = float(ra)
                        except ValueError:
                            retry_after = None
                    time.sleep(_ti_backoff_delay(attempt, retry_after))
                    continue
                return None
            # Any other non-2xx -> fail safely (no retry for permanent 4xx)
            if not resp.is_success:
                return None

            # Success path
            try:
                data = resp.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                if not isinstance(stats, dict):
                    return None
                result = _vt_verdict(stats)
                # Cache only valid normalized results (never cache failures/None)
                try:
                    _ti_cache_set("virustotal", ioc.type, ioc.value, result)
                except Exception:
                    pass
                return result
            except (ValueError, KeyError, TypeError, AttributeError):
                # Malformed response -> fail safely (no retry)
                return None

        # Exhausted retries without success
        return None


# ---------------- AbuseIPDB provider ----------------
_ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2/check"
_ABUSEIPDB_SUPPORTED_TYPES = {"ip"}

# Conservative confidence-score thresholds (0-100 scale from AbuseIPDB).
_ABUSEIPDB_MALICIOUS_THRESHOLD = 90
_ABUSEIPDB_SUSPICIOUS_THRESHOLD = 25


def _abuseipdb_verdict(confidence: int, total_reports: int) -> dict:
    """Map AbuseIPDB abuseConfidenceScore to the existing enrichment format."""
    if confidence >= _ABUSEIPDB_MALICIOUS_THRESHOLD:
        score = round(min(0.95, 0.5 + confidence * 0.005), 2)
        return {
            "verdict": "malicious",
            "score": score,
            "tags": ["abuseipdb", "malicious"],
            "note": f"AbuseIPDB confidence {confidence}/100 ({total_reports} reports)",
        }
    if confidence >= _ABUSEIPDB_SUSPICIOUS_THRESHOLD:
        score = round(min(0.8, 0.3 + confidence * 0.002), 2)
        return {
            "verdict": "suspicious",
            "score": score,
            "tags": ["abuseipdb", "suspicious"],
            "note": f"AbuseIPDB confidence {confidence}/100 ({total_reports} reports)",
        }
    if confidence > 0:
        return {
            "verdict": "unknown",
            "score": 0.1,
            "tags": ["abuseipdb", "low-confidence"],
            "note": f"AbuseIPDB confidence {confidence}/100 ({total_reports} reports) - below suspicion threshold",
        }
    return {
        "verdict": "unknown",
        "score": 0.0,
        "tags": ["abuseipdb", "clean"],
        "note": f"AbuseIPDB confidence 0/100 ({total_reports} reports) - no abuse reports",
    }


class AbuseIPDBProvider(EnrichmentProvider):
    """Real AbuseIPDB v2 API enrichment for IP IOCs. Fail-safe: any error -> None."""

    name = "abuseipdb"
    _TIMEOUT = httpx.Timeout(10.0, connect=5.0)

    def __init__(self):
        self.api_key = config.ABUSEIPDB_API_KEY or ""

    def enrich(self, ioc: IOC) -> dict | None:
        # Only IP IOCs are supported by AbuseIPDB.
        if ioc.type not in _ABUSEIPDB_SUPPORTED_TYPES:
            return None
        # Missing API key -> no intel (never break ingestion).
        if not self.api_key:
            return None
        # Private/reserved/invalid IPs are not meaningful for AbuseIPDB.
        try:
            ip = ipaddress.ip_address(ioc.value)
        except ValueError:
            return None
        if is_internal_ip(ip):
            return None

        # Cache hit -> return without calling the provider
        try:
            cached = _ti_cache_get("abuseipdb", ioc.type, ioc.value)
        except Exception:
            cached = None
        if cached is not None:
            return cached

        url = _ABUSEIPDB_BASE_URL
        params = {"ipAddress": ioc.value, "maxAgeInDays": 90}

        # Bounded retry for safe transient failures only
        for attempt in range(_TI_MAX_RETRIES + 1):
            try:
                with httpx.Client(timeout=self._TIMEOUT) as client:
                    resp = client.get(
                        url,
                        params=params,
                        headers={"Key": self.api_key, "Accept": "application/json"},
                    )
            except (httpx.TimeoutException, httpx.NetworkError, httpx.ConnectError,
                    httpx.ReadTimeout, httpx.ConnectTimeout, OSError) as exc:
                if attempt < _TI_MAX_RETRIES and _ti_should_retry(None, exc):
                    time.sleep(_ti_backoff_delay(attempt, None))
                    continue
                # Timeout / network failure -> fail safely.
                return None

            # 404 = IP not in AbuseIPDB database -> no intel, not an error (no retry).
            if resp.status_code == 404:
                return None
            # 429 = rate limited -> retry honoring Retry-After, else backoff (not cached).
            if resp.status_code == 429:
                if attempt < _TI_MAX_RETRIES:
                    retry_after = None
                    ra = resp.headers.get("Retry-After")
                    if ra:
                        try:
                            retry_after = float(ra)
                        except ValueError:
                            retry_after = None
                    time.sleep(_ti_backoff_delay(attempt, retry_after))
                    continue
                return None
            # Any other non-2xx -> fail safely (no retry for permanent 4xx).
            if not resp.is_success:
                return None

            try:
                data = resp.json()
                info = data.get("data", {})
                if not isinstance(info, dict):
                    return None
                confidence = int(info.get("abuseConfidenceScore", 0) or 0)
                total_reports = int(info.get("totalReports", 0) or 0)
                result = _abuseipdb_verdict(confidence, total_reports)
                # Cache only valid normalized results (never cache failures/None)
                try:
                    _ti_cache_set("abuseipdb", ioc.type, ioc.value, result)
                except Exception:
                    pass
                return result
            except (ValueError, KeyError, TypeError, AttributeError):
                # Malformed response -> fail safely.
                return None

        # Exhausted retries without success
        return None


PROVIDERS: dict[str, type[EnrichmentProvider]] = {
    "mock": MockProvider,
    "virustotal": VirusTotalProvider,
    "abuseipdb": AbuseIPDBProvider,
}


def get_providers() -> list[EnrichmentProvider]:
    return [PROVIDERS[n]() for n in config.SIEM_ENRICHMENT_PROVIDERS if n in PROVIDERS]


def enrich_iocs(iocs: list[IOC], providers: list[EnrichmentProvider] | None = None,
                org_id: int | None = None) -> list[IOC]:
    providers = providers if providers is not None else get_providers()
    for ioc in iocs:
        ioc.verdict, ioc.score, ioc.tags, ioc.providers, ioc.note = "unknown", 0.0, [], [], ""
        for p in providers:
            r = p.enrich(ioc)
            if not r:
                continue
            ioc.providers.append(p.name)
            if _ORDER[r["verdict"]] > _ORDER[ioc.verdict]:
                ioc.verdict, ioc.score, ioc.note = r["verdict"], r["score"], r.get("note", "")
            ioc.tags = sorted(set(ioc.tags) | set(r.get("tags", [])))
            # Record per-provider enrichment history (fail open)
            if org_id is not None:
                try:
                    from app import db as _db_mod
                    _db_mod.record_ioc_enrichment(
                        org_id=org_id,
                        ioc_type=ioc.type,
                        ioc_value=ioc.value,
                        provider=p.name,
                        verdict=r["verdict"],
                        score=r["score"],
                        tags=r.get("tags", []),
                        note=r.get("note", ""),
                    )
                except Exception:
                    pass  # history failure never breaks enrichment
    return iocs


def risk_boost(iocs: list[IOC]) -> float:
    """Enrichment se risk mein badhotri (max ek baar): malicious +0.2, suspicious +0.1."""
    verdicts = {i.verdict for i in iocs}
    return 0.2 if "malicious" in verdicts else 0.1 if "suspicious" in verdicts else 0.0
