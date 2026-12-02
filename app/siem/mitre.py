"""MITRE ATT&CK *Enterprise* mapping for traditional SIEM alerts.
NOTE: Ye MITRE ATLAS (app/agent/mapping.py, LLM attacks) se alag framework hai. Dono mix mat karna.

Policy:
 1. Wazuh ne jo technique IDs diye, wahi preserve hote hain (fallback add nahi hota).
 2. Fallback sirf chhote, defensible set ke liye, aur tabhi jab evidence maujood ho.
 3. Sirf malware detection (e.g. VirusTotal hit) akele kisi technique ko imply nahi karta -> koi mapping nahi."""
import re

from app.siem.models import MitreTechnique

ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# id -> (name, tactic). Chhota curated catalog; official source: attack.mitre.org
CATALOG = {
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1110.004": ("Brute Force: Credential Stuffing", "Credential Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1197": ("BITS Jobs", "Defense Evasion, Persistence"),
    "T1218.005": ("System Binary Proxy Execution: Mshta", "Defense Evasion"),
    "T1218.010": ("System Binary Proxy Execution: Regsvr32", "Defense Evasion"),
    "T1218.011": ("System Binary Proxy Execution: Rundll32", "Defense Evasion"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1003.003": ("OS Credential Dumping: NTDS", "Credential Access"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation, Defense Evasion"),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid", "Privilege Escalation, Defense Evasion"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "Privilege Escalation, Defense Evasion"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1078": ("Valid Accounts", "Defense Evasion, Persistence, Privilege Escalation, Initial Access"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
}


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def from_wazuh(rule_mitre) -> list[MitreTechnique]:
    """Wazuh rule.mitre {id:[...], tactic:[...], technique:[...]} ko preserve karo. Invalid IDs drop."""
    if not isinstance(rule_mitre, dict):
        return []
    ids, tactics, names = (_as_list(rule_mitre.get(k)) for k in ("id", "tactic", "technique"))
    out, seen = [], set()
    for i, raw_id in enumerate(ids[:20]):
        tid = str(raw_id).strip().upper()
        if not ID_RE.match(tid) or tid in seen:
            continue
        seen.add(tid)
        cat_name, cat_tactic = CATALOG.get(tid, ("", ""))
        name = str(names[i])[:120] if i < len(names) and isinstance(names[i], str) else cat_name
        tactic = ", ".join(str(t)[:60] for t in tactics) if tactics else cat_tactic
        out.append(MitreTechnique(id=tid, name=name, tactic=tactic, source="wazuh", confidence="provided"))
    return out


def _tech(tid: str, evidence: str, confidence: str = "medium") -> MitreTechnique:
    name, tactic = CATALOG[tid]
    return MitreTechnique(id=tid, name=name, tactic=tactic, source="fallback", confidence=confidence, evidence=evidence)


_PS_FLAGS = re.compile(
    r"-enc(?:odedcommand)?\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|"
    r"-nop\b|-noprofile\b|-w(?:indowstyle)?\s+hidden|-(?:executionpolicy|ep)\s+bypass")
_PS_ENC = re.compile(r"-enc(?:odedcommand)?\b|frombase64string")
_PS_DL = re.compile(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient")


def fallback_mapping(ctx: dict) -> list[MitreTechnique]:
    """ctx: description, groups, command_line, image, full_log, source_ip, user. Evidence na ho to kuch return nahi."""
    desc = str(ctx.get("description", "")).lower()
    groups = {g.lower() for g in ctx.get("groups", [])}
    cmd = str(ctx.get("command_line", "")).lower()
    image = str(ctx.get("image", "")).lower()
    log = str(ctx.get("full_log", ""))[:2000].lower()
    text = " ".join((desc, cmd, image, log))
    out: dict[str, MitreTechnique] = {}

    # 1) brute force: auth-failure signal + ek actor (source IP ya user)
    if (("authentication_failures" in groups or re.search(r"brute.?force|password spray|multiple failed", desc))
            and (ctx.get("source_ip") or ctx.get("user"))):
        tid = "T1110.003" if "password spray" in desc else "T1110"
        out[tid] = _tech(tid, "auth-failure pattern with identifiable source/user")

    # 2) PowerShell: sirf tab jab suspicious flags dikhein (plain powershell.exe se mapping nahi)
    if re.search(r"powershell|pwsh", " ".join((cmd, image, desc))):
        flags = sorted(set(_PS_FLAGS.findall(cmd or desc)))
        if flags:
            out["T1059.001"] = _tech("T1059.001", "PowerShell with suspicious flags: " + ", ".join(flags[:4]))
            if _PS_ENC.search(cmd or desc):
                out["T1027"] = _tech("T1027", "encoded/obfuscated PowerShell command", "low")
            if _PS_DL.search(cmd or desc) and re.search(r"https?://", cmd or desc):
                out["T1105"] = _tech("T1105", "PowerShell download of remote content")

    # 3) LOLBin abuse
    if "certutil" in cmd and re.search(r"-urlcache|-split", cmd):
        out["T1105"] = _tech("T1105", "certutil used to fetch remote file")
    if "bitsadmin" in cmd and "/transfer" in cmd:
        out["T1197"] = _tech("T1197", "bitsadmin /transfer")
    if "mshta" in cmd and re.search(r"https?://|javascript:|vbscript:", cmd):
        out["T1218.005"] = _tech("T1218.005", "mshta executing remote/script content")
    if "regsvr32" in cmd and re.search(r"/i:https?|scrobj", cmd):
        out["T1218.010"] = _tech("T1218.010", "regsvr32 loading remote/scriptlet content")
    if "rundll32" in cmd and re.search(r"javascript:|https?://", cmd):
        out["T1218.011"] = _tech("T1218.011", "rundll32 executing remote/script content")

    # 4) credential access
    if "ntds.dit" in text:
        out["T1003.003"] = _tech("T1003.003", "reference to ntds.dit")
    if re.search(r"mimikatz|sekurlsa", text):
        out["T1003"] = _tech("T1003", "credential dumping tool keyword")
    elif "lsass" in text and re.search(r"dump|procdump|comsvcs|minidump|access", text):
        out["T1003.001"] = _tech("T1003.001", "LSASS access/dump indicators")

    # 5) privilege escalation: description/group privilege-escalation bole, tabhi mapping
    if "privilege_escalation" in groups or "privilege escalation" in desc:
        if "sudo" in text:
            out["T1548.003"] = _tech("T1548.003", "privilege-escalation alert involving sudo")
        if re.search(r"setuid|setgid|\bsuid\b", text):
            out["T1548.001"] = _tech("T1548.001", "privilege-escalation alert involving setuid/setgid")

    # 6) privileged group membership change
    if re.search(r"added to (the )?(administrators|sudo|wheel|domain admins)", desc):
        out["T1098"] = _tech("T1098", "account added to privileged group", "low")

    # NOTE: malware detection (e.g. VirusTotal hit) ko jaan-boojh ke map nahi karte: detection akele se
    # adversary technique pata nahi chalti. Wazuh technique de to wahi preserve hoti hai.
    return list(out.values())


def map_techniques(rule_mitre, ctx: dict) -> list[MitreTechnique]:
    provided = from_wazuh(rule_mitre)
    return provided if provided else fallback_mapping(ctx)
