"""Wazuh alert JSON -> SecurityAlert. Saare fields untrusted maane jaate hain: validate, truncate, scrub.
full_log sirf IOC/MITRE analysis ke liye use hota hai; store NAHI hota."""
import re
from datetime import datetime, timezone

from app.detectors import injection
from app.siem import enrichment, mitre, normalizer
from app.siem.models import SecurityAlert, SiemValidationError

_HASH_KV = re.compile(r"(MD5|SHA1|SHA256)=([0-9a-fA-F]{32,64})")


def _d(x) -> dict:
    return x if isinstance(x, dict) else {}


def _first(*vals):
    for v in vals:
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
            return v
    return None


def parse_timestamp(value) -> float:
    if isinstance(value, str):
        v = value.strip()
        if v.endswith("Z"):
            v = v[:-1] + "+0000"
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return datetime.strptime(v, fmt).timestamp()
            except ValueError:
                continue
    return datetime.now(timezone.utc).timestamp()      # missing/invalid timestamp -> ingest time


def _level(value) -> int:
    if isinstance(value, bool) or value is None:
        raise SiemValidationError("rule.level missing or invalid")
    try:
        lvl = int(value)
    except (TypeError, ValueError):
        raise SiemValidationError("rule.level must be an integer 0-15")
    if not 0 <= lvl <= 15:
        raise SiemValidationError("rule.level must be between 0 and 15")
    return lvl


def parse_wazuh_alert(raw, demo: bool = False) -> SecurityAlert:
    if isinstance(raw, dict) and "rule" not in raw and isinstance(raw.get("_source"), dict):
        raw = raw["_source"]                                  # Wazuh indexer hit format
    if not isinstance(raw, dict):
        raise SiemValidationError("alert must be a JSON object")
    rule = raw.get("rule")
    if not isinstance(rule, dict):
        raise SiemValidationError("missing 'rule' object")
    level = _level(rule.get("level"))
    desc_raw = rule.get("description")
    if not isinstance(desc_raw, (str, int, float)) or isinstance(desc_raw, bool) or not str(desc_raw).strip():
        raise SiemValidationError("rule.description missing or invalid")
    rule_id = normalizer.clean_text(_first(rule.get("id")), 32, scrub=False)
    if not rule_id:
        raise SiemValidationError("rule.id missing")

    data, win = _d(raw.get("data")), _d(_d(raw.get("data")).get("win"))
    evd, wsys = _d(win.get("eventdata")), _d(win.get("system"))
    syscheck, vt = _d(raw.get("syscheck")), _d(_d(raw.get("data")).get("virustotal"))
    vt_src = _d(vt.get("source"))
    agent = _d(raw.get("agent"))

    description = normalizer.clean_text(desc_raw, 500)
    groups = [normalizer.clean_text(g, 40, scrub=False) for g in (rule.get("groups") if isinstance(rule.get("groups"), list) else [])[:10]]
    host = normalizer.clean_host(_first(agent.get("name"), wsys.get("computer"), raw.get("hostname")))
    invalid = []
    src_raw = _first(data.get("srcip"), data.get("src_ip"), evd.get("ipAddress"), evd.get("sourceIp"))
    dst_raw = _first(data.get("dstip"), data.get("dst_ip"), evd.get("destinationIp"))
    src_ip, dst_ip = normalizer.clean_ip(src_raw), normalizer.clean_ip(dst_raw)
    if src_raw and not src_ip: invalid.append("source_ip")
    if dst_raw and not dst_ip: invalid.append("destination_ip")
    # "-" / "::1" jaise placeholder values
    user = normalizer.clean_user(_first(data.get("srcuser"), data.get("dstuser"), evd.get("targetUserName"),
                                        evd.get("user"), data.get("user")))

    command_line = normalizer.clean_text(evd.get("commandLine"), 300) or normalizer.clean_text(data.get("command"), 300)
    image = normalizer.clean_text(evd.get("image"), 260, scrub=False)
    parent = normalizer.clean_text(evd.get("parentImage"), 260, scrub=False)
    file_path = normalizer.clean_text(_first(syscheck.get("path"), evd.get("targetFilename"), vt_src.get("file")), 260, scrub=False)

    hashes = [str(syscheck.get(k)).lower() for k in ("sha256_after", "sha1_after", "md5_after") if isinstance(syscheck.get(k), str)]
    hashes += [str(vt_src.get(k)).lower() for k in ("md5", "sha1", "sha256") if isinstance(vt_src.get(k), str)]
    if isinstance(evd.get("hashes"), str):
        hashes += [h.lower() for _, h in _HASH_KV.findall(evd["hashes"])]
    hashes = list(dict.fromkeys(hashes))

    full_log = str(raw.get("full_log") or "")[:8000]          # sirf analysis ke liye, store nahi
    ext_id = normalizer.clean_text(_first(raw.get("id")), 64, scrub=False) or None

    # untrusted text mein embedded instructions (prompt injection) detect karo
    probe = " ".join((description, command_line, full_log[:2000]))
    inj_score, inj_hits = injection.detect(probe, use_ml=False)
    suspected_injection = inj_score >= 0.7

    ctx = {"description": description, "groups": groups, "command_line": command_line, "image": image,
           "full_log": full_log, "source_ip": src_ip, "user": user}
    techniques = mitre.map_techniques(rule.get("mitre"), ctx)
    event_type = normalizer.classify_event(groups, " ".join((description, command_line, image, full_log[:2000])))
    iocs = enrichment.extract_iocs(" ".join((description, command_line, full_log, str(data.get("url") or ""))),
                                   src_ip, dst_ip, hashes)

    dedupe_key = normalizer.build_dedupe_key("wazuh", rule_id, host, src_ip, user, dst_ip)
    metadata = {
        "rule_id": rule_id, "wazuh_level": level, "rule_groups": groups,
        "firedtimes": rule.get("firedtimes") if isinstance(rule.get("firedtimes"), int) else None,
        "decoder": normalizer.clean_text(_d(raw.get("decoder")).get("name"), 40, scrub=False),
        "agent_id": normalizer.clean_text(agent.get("id"), 16, scrub=False),
        "agent_ip": normalizer.clean_ip(agent.get("ip")),
        "process": image or None, "parent_process": parent or None, "command_line": command_line or None,
        "file_path": file_path or None, "hashes": hashes[:6], "invalid_fields": invalid,
        "synthetic": bool(demo), "embedded_instructions_suspected": suspected_injection,
    }
    title = normalizer.clean_text(description, 200)
    return SecurityAlert(
        source="wazuh", external_alert_id=ext_id, title=("[DEMO] " + title) if demo else title,
        description=description, severity=normalizer.severity_from_risk(normalizer.wazuh_level_to_risk(level)),
        risk_score=normalizer.wazuh_level_to_risk(level), host=host, source_ip=src_ip, destination_ip=dst_ip, user=user,
        event_type=event_type, mitre_techniques=techniques, iocs=iocs, timestamp=parse_timestamp(raw.get("timestamp")),
        metadata=metadata, fingerprint=normalizer.build_fingerprint("wazuh", ext_id, dedupe_key), dedupe_key=dedupe_key)
