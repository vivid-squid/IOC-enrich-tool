"""IOC type detection, threat-intel API calls, and scoring."""

import os
import re
import ipaddress
from concurrent.futures import ThreadPoolExecutor

import requests

HASH_RE = {32: "md5", 40: "sha1", 64: "sha256"}


def detect_ioc_type(ioc: str) -> str:
    """Return 'ip', 'domain', 'hash', or 'unknown'."""
    ioc = ioc.strip()
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[a-fA-F0-9]+", ioc) and len(ioc) in HASH_RE:
        return "hash"
    if re.fullmatch(r"(?=.{1,253}$)[a-zA-Z0-9-]{1,63}(\.[a-zA-Z0-9-]{1,63})+", ioc):
        return "domain"
    return "unknown"


def query_abuseipdb(ioc: str, ioc_type: str) -> dict:
    """AbuseIPDB only supports IPs."""
    if ioc_type != "ip":
        return {"skipped": "not an IP"}
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        return {"error": "missing ABUSEIPDB_API_KEY"}
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ioc, "maxAgeInDays": 90},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()["data"]
        return {
            "abuse_confidence_score": data["abuseConfidenceScore"],
            "total_reports": data["totalReports"],
            "isp": data.get("isp"),
        }
    except Exception as e:
        return {"error": str(e)}


def query_otx(ioc: str, ioc_type: str) -> dict:
    """AlienVault OTX supports IPs, domains, and hashes."""
    section_map = {"ip": "IPv4", "domain": "domain", "hash": "file"}
    if ioc_type not in section_map:
        return {"skipped": "unsupported IOC type"}
    key = os.getenv("OTX_API_KEY")
    if not key:
        return {"error": "missing OTX_API_KEY"}
    try:
        resp = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/{section_map[ioc_type]}/{ioc}/general",
            headers={"X-OTX-API-KEY": key},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        return {
            "pulse_count": data.get("pulse_info", {}).get("count", 0),
            "reputation": data.get("reputation", 0),
        }
    except Exception as e:
        return {"error": str(e)}


def query_virustotal(ioc: str, ioc_type: str) -> dict:
    """VirusTotal supports IPs, domains, and hashes."""
    endpoint_map = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}
    if ioc_type not in endpoint_map:
        return {"skipped": "unsupported IOC type"}
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return {"error": "missing VIRUSTOTAL_API_KEY"}
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/{endpoint_map[ioc_type]}/{ioc}",
            headers={"x-apikey": key},
            timeout=10,
        )
        resp.raise_for_status()
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious": stats["malicious"],
            "suspicious": stats["suspicious"],
            "harmless": stats["harmless"],
            "undetected": stats["undetected"],
        }
    except Exception as e:
        return {"error": str(e)}


def gather_reports(ioc: str, ioc_type: str) -> dict:
    """Query all three sources in parallel."""
    calls = {
        "abuseipdb": query_abuseipdb,
        "otx": query_otx,
        "virustotal": query_virustotal,
    }
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(fn, ioc, ioc_type) for name, fn in calls.items()}
        return {name: f.result() for name, f in futures.items()}


def score_report(reports: dict) -> tuple[int, str]:
    """
    Scoring rule: normalize each source that returned usable data to a 0-100
    sub-score, then average across available sources.
      - AbuseIPDB: abuse_confidence_score used as-is (already 0-100)
      - OTX: min(pulse_count * 10, 100)
      - VirusTotal: malicious / total_engines * 100
    Verdict thresholds: <20 Clean, 20-60 Suspicious, >60 Malicious.
    """
    sub_scores = []

    abuse = reports.get("abuseipdb", {})
    if "abuse_confidence_score" in abuse:
        sub_scores.append(abuse["abuse_confidence_score"])

    otx = reports.get("otx", {})
    if "pulse_count" in otx:
        sub_scores.append(min(otx["pulse_count"] * 10, 100))

    vt = reports.get("virustotal", {})
    if "malicious" in vt:
        total = vt["malicious"] + vt["suspicious"] + vt["harmless"] + vt["undetected"]
        if total > 0:
            sub_scores.append(vt["malicious"] / total * 100)

    if not sub_scores:
        return 0, "Unknown"

    score = round(sum(sub_scores) / len(sub_scores))
    if score < 20:
        verdict = "Clean"
    elif score <= 60:
        verdict = "Suspicious"
    else:
        verdict = "Malicious"
    return score, verdict
