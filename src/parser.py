import ipaddress
import json

from pathlib import Path
from typing import Dict, Any, List
from urllib.parse import urlparse
from src.models import urlRecord

fixedKeyword = {
    "sus_chars": set(),
    "common_domains": set(),
    "legitimate_hostname": set()
}

def load_rules(config_path: Path) -> Dict:
    with config_path.open("r", encoding="utf-8") as f:
        return json.load(f)

def is_ipv4(hostname: str):
    try:
        ipaddress.IPv4Address(hostname)
        return True
    except ValueError:
        return False

def setUp(cfg: Dict[str, Any]):
    kws = cfg.get("fixedkws", {})
    fixedKeyword["sus_chars"] = set(kws.get("sus_chars",[]))
    fixedKeyword["common_domains"] = set(kws.get("common_domains",[]))
    fixedKeyword["legitimate_hostname"] = set(kws.get("legitimate_hostname",[]))
    #print(fixedKeyword)

def par_and_ext(id: str, raw_url:str, is_on = "Yes") -> urlRecord:
    record = urlRecord(id, raw_url, is_online = (str(is_on).strip().lower() == "yes"))

    if not raw_url or not isinstance(raw_url, str):
        record.is_valid = False
        record.error_message = "Non-string URL"
        return record

    clean = raw_url.strip()

    fixed = clean if "://" in clean else f"http://{clean}"

    try:
        parsed = urlparse(fixed)
        hostname = (parsed.hostname or "").rstrip(".")
    except ValueError as err:
        record.is_valid  = False
        record.error_message = f"Malformed URL: {err}"
        return record

    if not hostname:
        record.is_valid = False
        record.error_message = "Missing Hostname"
        return record

    ip_flag = 1 if is_ipv4(hostname) else 0
    if(ip_flag):
        record.tld = "IP_ADDRESS"
        subdom = 0
    else:
        spl_host = [s for s in hostname.split(".") if s]
        record.tld = spl_host[-1] if len(spl_host) >= 2 else "UNKNOWN"

        subdom = max(0, len(spl_host) - 2)

    record.host_name = hostname
    url_len = len(clean)
    hostname_len = len(hostname)
    path_len = len(parsed.path or "")
    digit_count = sum(dig.isdigit() for dig in clean)
    digit_ratio = round(digit_count / url_len, 4) if url_len > 0 else 0
    sus_chars = sum(char in fixedKeyword["sus_chars"] for char in clean)
    has_at = 1 if '@' in clean else 0
    is_non_https = 0 if 'https' == parsed.scheme.lower() else 1
    scheme_in_hostname = 1 if ("https" in hostname or "http" in hostname) else 0
    non_pop_domain = 1 if not record.tld in fixedKeyword["common_domains"] else 0
    record.off_host = 1 if hostname in fixedKeyword["legitimate_hostname"] else 0

    record.feats = {
        "url_length": url_len,
        "hostname_length": hostname_len,
        "sub_domain": subdom,
        "path_length": path_len,
        "digit_ratio": digit_ratio,
        "sus_chars": sus_chars,
        "has_at_symbol": has_at,
        "is_ip": ip_flag,
        "is_non_https": is_non_https,
        "scheme_in_hostname": scheme_in_hostname,
        "non_pop_domain": non_pop_domain,
    }
    
    return record
