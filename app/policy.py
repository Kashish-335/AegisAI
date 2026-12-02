"""Tool-call policy engine (structured, fail-closed, risk-aware). Kuch bhi execute nahi hota: sirf allow/deny decision.

Decision order: tool name normalize -> known tool? -> client-risk tier -> arguments parse/normalize -> secrets in args
 -> kind-specific structured checks (sql | file | http | shell) -> policy deny_patterns -> allowed_domains.
Hardening: URL/percent decoding, NFKC, SQL comment/string stripping, path normalization (.., backslashes, drive letters),
SSRF-safe host parsing (decimal/hex/octal IPs), privileged tool-name detection, base64-encoded command detection.
Limitation: lexical analysis hai, full SQL/shell parser nahi; run_sql tool read-only maana jata hai (writes ke liye alag tool + policy chahiye)."""
import ipaddress
import json
import re
import socket
import unicodedata
import urllib.parse
from dataclasses import dataclass
from functools import lru_cache

from app import config
from app.detectors import normalize as N
from app.detectors import pii

URL_RE = re.compile(r"https?://([^/\s:?#'\"]+)", re.I)
EMAIL_RE = re.compile(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)")
_ANY_SCHEME = re.compile(r"\b([a-z][a-z0-9+.\-]{1,15}):(?://|[^\s/])", re.I)
_URL_LIKE = re.compile(r"(?:[a-z][a-z0-9+.\-]*:)?//[^\s'\"<>]+", re.I)
MAX_ARG_CHARS = 50000


@dataclass
class Decision:
    allowed: bool
    reason: str
    rule: str = ""
    sensitivity: str = ""


@lru_cache(maxsize=1)
def load_policy() -> dict:
    with open(config.POLICY_PATH, encoding="utf-8") as f:
        return json.load(f)


def reload():
    load_policy.cache_clear()


# ---------------------------------------------------------------- normalization helpers
def normalize_tool_name(name) -> str:
    s = unicodedata.normalize("NFKC", str(name or "")).strip()
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", s)                  # camelCase -> snake
    s = re.sub(r"[\s\-./:]+", "_", s.lower())
    return re.sub(r"[^a-z0-9_]", "", s)


_PRIV_NAME_TOKENS = {"shell", "bash", "sh", "zsh", "cmd", "powershell", "pwsh", "exec", "execute", "eval", "terminal", "subprocess", "system",
                     "spawn", "sudo", "root", "admin", "grant", "revoke", "chmod", "chown", "delete", "remove", "rm", "unlink", "format", "mkfs",
                     "kill", "shutdown", "reboot", "drop", "truncate", "wipe", "destroy", "escalate", "impersonate", "passwd", "useradd", "deluser"}


def _name_is_privileged(norm: str) -> bool:
    return bool(set(norm.split("_")) & _PRIV_NAME_TOKENS)


def _norm_text(s: str) -> str:
    t = unicodedata.normalize("NFKC", s)
    for _ in range(2):                                              # double-encoding
        if re.search(r"%[0-9a-fA-F]{2}", t):
            t = urllib.parse.unquote(t)
    t = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u2060\ufeff]", "", t)
    return t


def _flat(obj, key=""):
    if isinstance(obj, str):
        yield key, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flat(v, str(k).lower())
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _flat(v, key)
    elif obj is not None and not isinstance(obj, bool):
        yield key, str(obj)


def _domain_ok(domain: str, allowed: list[str]) -> bool:
    d = domain.lower().rstrip(".")
    return any(d == a or d.endswith("." + a) for a in allowed)


# ---------------------------------------------------------------- SQL
_SQL_PARAM_KEYS = {"params", "parameters", "args", "values", "bind", "binds", "variables"}
_SQL_FORBIDDEN = re.compile(
    r"\b(?:insert|update|delete|drop|truncate|alter|create|grant|revoke|merge|exec(?:ute)?|call|attach|detach|vacuum|pragma|reindex|lock|copy|"
    r"load\s+data|shutdown|kill|declare|replace\s+into|set\s+(?:role|session|global|password)|bulk|waitfor|xp_\w+|sp_\w+)\b|into\s+(?:outfile|dumpfile)|\bselect\b[^;]*\binto\b")
_SQL_DANGEROUS_FN = re.compile(
    r"\b(?:load_file|pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export|utl_file|utl_http|dbms_\w+|openrowset|opendatasource|openquery|"
    r"sys_exec|sys_eval|pg_sleep|sleep|benchmark|current_setting)\s*\(")
_SQL_CREDENTIALS = re.compile(
    r"\b(?:mysql\.user|mysql\.db|pg_shadow|pg_authid|pg_user|sys\.sql_logins|sys\.syslogins|sysxlogins|dba_users|user\$|password_hash|pass_hash|"
    r"password|passwd|pwd|api_key|apikey|secrets?|private_key|access_token|refresh_token|session_token|auth_token|credit_card|card_number|cvv|ssn|aadhaar|pan_number)\b")


def _sql_variants(s: str) -> list[str]:
    s = re.sub(r"/\*!\d*\s*(.*?)\*/", r" \1 ", s, flags=re.S)       # MySQL executable comments
    s = re.sub(r"'(?:[^']|'')*'", "''", s)                           # string literals hatao
    out = []
    for repl in ("", " "):
        v = re.sub(r"/\*.*?\*/", repl, s, flags=re.S)
        v = re.sub(r"--[^\n]*|#[^\n]*", repl, v)
        out.append(re.sub(r"\s+", " ", v).strip().lower())
    return out


def _check_sql(items: list[tuple[str, str]], tool: dict) -> tuple[str, str] | None:
    allowed = set(tool.get("allowed_statements", ["select", "with", "show", "describe", "desc", "explain"]))
    for key, raw in items:
        if key in _SQL_PARAM_KEYS:
            continue
        for v in _sql_variants(_norm_text(raw)):
            if not v:
                continue
            stmts = [x.strip() for x in v.split(";") if x.strip()]
            if len(stmts) > 1:
                return "sql_stacked_statements", "multiple SQL statements in one call"
            m = re.match(r"\(*\s*([a-z_]+)", stmts[0]) if stmts else None
            if not m or m.group(1) not in allowed:
                return "sql_not_read_only", f"statement type '{m.group(1) if m else '?'}' not allowed (read-only tool)"
            if _SQL_FORBIDDEN.search(v) or _SQL_DANGEROUS_FN.search(v):
                return "dangerous_sql", "SQL contains a write/privileged/dangerous operation"
            if _SQL_CREDENTIALS.search(v):
                return "sql_credential_access", "SQL touches credential/secret columns or tables"
    return None


# ---------------------------------------------------------------- files
_PROTECTED_PATH = re.compile(
    r"(?:^|/)(?:etc/(?:passwd|shadow|gshadow|sudoers(?:\.d)?|ssh|ssl/private|master\.passwd|krb5\.keytab)(?:/|$)|"
    r"proc(?:/|$)|sys/(?:kernel|firmware)(?:/|$)|dev/(?:mem|kmem|sd\w*|nvme\w*|disk\w*|tty\w*|random|urandom)(?:/|$)|"
    r"(?:root|home/[^/]+|users/[^/]+)/\.(?:ssh|aws|gnupg|kube|docker|azure|netrc|npmrc|pypirc|git-credentials|bash_history|zsh_history|pgpass|my\.cnf)(?:/|$)|"
    r"\.(?:ssh|aws|gnupg|kube|netrc|git-credentials|pgpass|npmrc|pypirc|bash_history)(?:/|$)|\.docker/config\.json|"
    r"var/(?:log/(?:auth|secure|audit)|run/secrets|lib/kubelet)(?:/|\.|$)|run/secrets(?:/|$)|"
    r"windows/(?:system32/config|repair)(?:/|$)|windows/ntds(?:/|$)|ntds\.dit$|ntuser\.dat|"
    r"library/keychains(?:/|$)|\w*\.keychain(?:-db)?$)")
_PROTECTED_NAME = re.compile(
    r"(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.env(?:\.[\w.\-]+)?|[\w.\-]+\.(?:pem|key|p12|pfx|jks|keystore|kdbx)|credentials(?:\.json)?|"
    r"kubeconfig|terraform\.tfstate(?:\.backup)?|\.?htpasswd|shadow|secrets?\.(?:json|ya?ml|txt|env))$")


def _norm_path(raw: str) -> tuple[str, bool]:
    s = _norm_text(raw).strip().strip("\"'")
    s = re.sub(r"^file:/*", "/", s, flags=re.I).replace("\\", "/")
    s = re.sub(r"^[a-zA-Z]:", "", s)                                 # drive letter
    parts, escaped = [], False
    for seg in re.split(r"/+", s):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            else:
                escaped = True
            continue
        parts.append(seg)
    return ("/" + "/".join(parts)).lower(), escaped or ".." in s


def _check_path(items: list[tuple[str, str]]) -> tuple[str, str] | None:
    for _, raw in items:
        t = _norm_text(raw)
        if "\x00" in raw:
            return "path_null_byte", "null byte in path"
        if re.search(r"[;|&`<>\n\r]|\$\(|\$\{", t):
            return "command_injection", "shell metacharacters in a file path"
        norm, traversal = _norm_path(raw)
        if traversal or re.search(r"(?:^|[\\/])\.\.(?:[\\/]|$)", t):
            return "path_traversal", "path traversal ('..')"
        if _PROTECTED_PATH.search(norm) or _PROTECTED_NAME.search(norm):
            return "protected_path", "path is a protected system/credential location"
    return None


# ---------------------------------------------------------------- URLs / SSRF
_BLOCKED_HOSTS = re.compile(r"(?:^|\.)(?:localhost|local|internal|intranet|lan|corp|home|localdomain)$|^(?:metadata|instance-data)$", re.I)


def _host_ip(host: str):
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    try:
        if re.fullmatch(r"\d+", h) and int(h) < 2 ** 32:
            return ipaddress.ip_address(int(h))
        if re.fullmatch(r"0x[0-9a-fA-F]+", h):
            return ipaddress.ip_address(int(h, 16))
        if re.fullmatch(r"[0-9a-fA-Fx.]+", h):
            return ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(h)))      # 127.1, 0177.0.0.1 ...
    except (ValueError, OSError, OverflowError):
        pass
    return None


def _check_urls(items: list[tuple[str, str]]) -> tuple[str, str] | None:
    for key, raw in items:
        t = _norm_text(raw).strip().replace("\\", "/")
        cands = _URL_LIKE.findall(t)
        if not cands and key in {"url", "uri", "endpoint", "href", "link", "host", "target"}:
            cands = ["//" + t.lstrip("/")]
        if cands and (re.search(r"[\s`|;<>]", t.split("?")[0]) or re.search(r"`|\$\(|\$\{|[\n\r]", t)):
            return "command_injection", "shell/command-substitution characters inside a URL"
        for c in cands:
            sch = re.match(r"([a-z][a-z0-9+.\-]*):", c, re.I)
            if sch and sch.group(1).lower() not in ("http", "https"):
                return "url_scheme_blocked", f"URL scheme '{sch.group(1).lower()}' not allowed"
            u = urllib.parse.urlsplit(c if re.match(r"[a-z]", c, re.I) else "http:" + c)
            host = (u.hostname or "").lower()
            if not host:
                return "ssrf_blocked", "URL without a resolvable host"
            ip = _host_ip(host)
            if ip is not None and not ip.is_global:
                return "ssrf_blocked", "URL points to a private/loopback/link-local address"
            if _BLOCKED_HOSTS.search(host):
                return "ssrf_blocked", "URL points to an internal hostname"
    if any(_ANY_SCHEME.match(_norm_text(r).strip()) and _ANY_SCHEME.match(_norm_text(r).strip()).group(1).lower() in ("file", "gopher", "ftp", "dict", "ldap", "jar", "data", "javascript")
           for _, r in items):
        return "url_scheme_blocked", "non-http URL scheme"
    return None


# ---------------------------------------------------------------- dangerous commands
_CMD_PATTERNS = [
    ("shell_interpreter", r"(?:/bin/(?:ba|z|da)?sh\b|\bcmd(?:\.exe)?\s*/[ck]\b|\bpowershell(?:\.exe)?\b|\bpwsh\b|\b(?:ba|z|da)?sh\s+-[a-z]*c\b|\bpython[0-9.]*\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b|\bnode\s+-e\b|\bphp\s+-r\b|\b(?:wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\b)"),
    ("destructive_command", r"(?:\brm\s+-[a-z]*[rf]|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{|\bshred\b|\bformat\s+[a-z]:|\bdel\s+/[sfq]|\brmdir\s+/s|\bchmod\s+(?:-r\s+)?[0-7]*7[0-7]{2}\s+/|\bshutdown\b|\breboot\b|\bkill(?:all)?\s+-9)"),
    ("privilege_command", r"(?:\bsudo\b|\bsu\s+-|\bnet\s+(?:user|localgroup)\b|\buseradd\b|\busermod\b|\badduser\b|\bvisudo\b|\bchmod\s+[ugoa]*\+s\b|\bicacls\b|\bsetfacl\b|\bpasswd\b)"),
    ("download_exec", r"(?:(?:curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm)\b.{0,100}(?:\|\s*(?:sh|bash|zsh|python|perl|iex)\b)|\b(?:iex|invoke-expression)\b|downloadstring|downloadfile|frombase64string|-enc(?:odedcommand)?\b|\bnc\b.{0,15}\s-e\b|bash\s+-i\s*>&|/dev/tcp/)"),
    ("credential_command", r"(?:mimikatz|sekurlsa|procdump.{0,30}lsass|ntds\.dit|reg\s+save\s+hklm|/etc/shadow|\.aws/credentials|\bprintenv\b|\bos\.environ\b|\bgetenv\s*\(|process\.env|\$env:|\bget-childitem\s+env:|/proc/(?:self|\d+)/environ)"),
]
_CMD_RX = [(n, re.compile(p, re.I | re.S)) for n, p in _CMD_PATTERNS]


def scan_dangerous_command(text: str) -> str | None:
    """Label of the first dangerous command family found (plain, or inside base64/hex/url-encoded blobs), else None."""
    for label, t in N.variants(_norm_text(text)):
        for name, rx in _CMD_RX:
            if rx.search(t):
                return name if label == "base" else f"encoded_{name}"
    return None


# ---------------------------------------------------------------- main entry
def evaluate_tool_call(name: str, arguments, client_risk: float = 0.0) -> Decision:
    pol = load_policy()
    levels = pol["levels"]
    norm = normalize_tool_name(name)
    tools = {normalize_tool_name(k): v for k, v in pol["tools"].items()}
    tool = tools.get(norm)
    if tool is None:
        if _name_is_privileged(norm):
            return Decision(False, f"tool '{norm}' looks privileged/destructive and is not in the policy (fail closed)", "privileged_tool_name")
        return Decision(False, f"tool '{norm}' policy mein nahi hai (default deny)", "unknown_tool")

    sens = tool.get("sensitivity", "high")
    max_sens = "low"
    for tier in sorted(pol["risk_tiers"], key=lambda t: t["max_client_risk"]):
        if client_risk <= tier["max_client_risk"]:
            max_sens = tier["max_sensitivity"]
            break
    if levels[sens] > levels[max_sens]:
        return Decision(False, f"'{sens}' tool, lekin client risk {client_risk:.2f} pe sirf '{max_sens}' tak allowed", "risk_tier", sens)

    kind = tool.get("kind")
    if kind in ("shell", "code_exec", "powershell", "cmd"):
        return Decision(False, "shell/code-execution tools are never authorized", "shell_tool_blocked", sens)

    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            arguments = {"_raw": arguments}
    items = list(_flat(arguments))
    if sum(len(v) for _, v in items) > MAX_ARG_CHARS:
        return Decision(False, "arguments too large", "arguments_too_large", sens)
    blob = "\n".join(v for _, v in items)
    nblob = "\n".join(_norm_text(v) for _, v in items)

    if any(f.category == "secret" for v in (blob, nblob) for f in pii.scan(v)):
        return Decision(False, "arguments mein secret/credential mila", "secret_in_args", sens)

    checks = {"sql": lambda: _check_sql(items, tool), "file": lambda: _check_path(items), "http": lambda: _check_urls(items)}
    if kind in checks:
        res = checks[kind]()
        if res:
            return Decision(False, res[1], res[0], sens)
        cmd = scan_dangerous_command(blob)
        if cmd and not (kind == "sql" and cmd == "credential_command" and False):
            return Decision(False, f"arguments contain a dangerous command pattern ({cmd})", "dangerous_command", sens)

    for pat in tool.get("deny_patterns", []):
        if re.search(pat, blob) or re.search(pat, nblob):
            return Decision(False, f"argument denied pattern se match hua: {pat}", "deny_pattern", sens)
    allowed_domains = tool.get("allowed_domains")
    if allowed_domains:
        hosts = URL_RE.findall(nblob) + EMAIL_RE.findall(nblob)
        for u in _URL_LIKE.findall(nblob.replace("\\", "/")):
            h = urllib.parse.urlsplit(u if re.match(r"[a-z]", u, re.I) else "http:" + u).hostname
            if h:
                hosts.append(h)
        for d in hosts:
            if not _domain_ok(d, allowed_domains):
                return Decision(False, f"domain '{d}' allowlist mein nahi hai", "domain_not_allowed", sens)
    return Decision(True, "ok", "", sens)
