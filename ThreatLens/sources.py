"""
ThreatLens source integrations.

This module intentionally contains no Streamlit UI code and never imports app.py.
Credentials are configured by app.py through configure_credentials().
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests
import whois


_VIRUSTOTAL_API_KEY = ""
_VIRUSTOTAL_BASE = "https://www.virustotal.com/api/v3"
_REQUEST_TIMEOUT = 15


def configure_credentials(credentials: dict[str, Any]) -> None:
    """Configure source credentials without coupling this module to Streamlit."""
    global _VIRUSTOTAL_API_KEY
    _VIRUSTOTAL_API_KEY = str(credentials.get("VIRUSTOTAL_API_KEY", "") or "").strip()


def _result(
    source: str,
    verdict: str = "Unknown",
    risk_score: int = 0,
    raw_data: dict[str, Any] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "source": source,
        "verdict": verdict,
        "risk_score": max(0, min(100, int(risk_score))),
        "raw_data": raw_data if isinstance(raw_data, dict) else {},
        "error": error,
    }


def detect_ioc_type(ioc: str) -> str | None:
    """Detect IP, Domain, or URL without making external requests."""
    value = (ioc or "").strip()
    if not value:
        return None

    try:
        ipaddress.ip_address(value)
        return "IP"
    except ValueError:
        pass

    candidate = value
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = f"https://{candidate}"

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return None

    hostname = parsed.hostname
    if not hostname:
        return None

    if parsed.scheme.lower() in {"http", "https"} and (
        parsed.path
        or parsed.params
        or parsed.query
        or parsed.fragment
        or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value)
    ):
        return "URL"

    if _valid_domain(hostname):
        return "Domain"

    return None


def is_valid_ioc(ioc: str, ioc_type: str) -> bool:
    """Lightweight dependency-free validation for the selected IOC type."""
    value = (ioc or "").strip()
    if not value:
        return False

    if ioc_type == "IP":
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    if ioc_type == "Domain":
        parsed_value = value
        if "://" in parsed_value or "/" in parsed_value or "?" in parsed_value:
            return False
        return _valid_domain(parsed_value.rstrip("."))

    if ioc_type == "URL":
        try:
            parsed = urlparse(value)
            return (
                parsed.scheme.lower() in {"http", "https"}
                and bool(parsed.hostname)
                and _valid_domain(parsed.hostname) if not _is_ip(parsed.hostname or "") else
                parsed.scheme.lower() in {"http", "https"} and bool(parsed.hostname)
            )
        except ValueError:
            return False

    return False


def _valid_domain(hostname: str) -> bool:
    hostname = hostname.strip().rstrip(".")
    if len(hostname) > 253 or "." not in hostname:
        return False
    labels = hostname.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return False
    return all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in labels
    )


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def extract_domain(ioc: str) -> str:
    """Return the hostname for a domain or HTTP(S) URL."""
    value = (ioc or "").strip()
    if not value:
        return ""

    candidate = value if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value) else f"https://{value}"
    try:
        return (urlparse(candidate).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _api_error_message(response: requests.Response) -> str:
    try:
        payload = response.json()
        message = payload.get("error", {}).get("message")
        if message:
            return str(message)
    except (ValueError, TypeError, AttributeError):
        pass
    return f"VirusTotal returned HTTP {response.status_code}."


def _url_id(url: str) -> str:
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def _vt_request(endpoint: str) -> dict[str, Any]:
    if not _VIRUSTOTAL_API_KEY:
        raise RuntimeError(
            "VirusTotal API key is missing. Add VIRUSTOTAL_API_KEY to .streamlit/secrets.toml."
        )

    response = requests.get(
        f"{_VIRUSTOTAL_BASE}/{endpoint.lstrip('/')}",
        headers={"x-apikey": _VIRUSTOTAL_API_KEY, "Accept": "application/json"},
        timeout=_REQUEST_TIMEOUT,
    )
    if not response.ok:
        raise RuntimeError(_api_error_message(response))
    payload = response.json()
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        raise RuntimeError("VirusTotal returned an unexpected response.")
    return payload


def _vt_detection_score(stats: dict[str, Any]) -> tuple[int, str]:
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total = malicious + suspicious + harmless + undetected

    if total <= 0:
        return 0, "Unknown"

    # Malicious detections are weighted more strongly than suspicious ones.
    score = round(((malicious * 100) + (suspicious * 55)) / total)
    if malicious > 0 and malicious / total >= 0.20:
        verdict = "Malicious"
    elif malicious > 0 or suspicious > 0:
        verdict = "Suspicious"
    else:
        verdict = "Safe"
    return max(0, min(100, score)), verdict


def _vt_reputation_score(reputation: Any) -> tuple[int, str]:
    try:
        rep = float(reputation)
    except (TypeError, ValueError):
        return 0, "Unknown"

    # Reputation is contextual rather than a definitive maliciousness verdict.
    score = round(50 - max(-100, min(100, rep)) * 0.40)
    if rep <= -20:
        verdict = "Suspicious"
    elif rep >= 20:
        verdict = "Safe"
    else:
        verdict = "Unknown"
    return max(0, min(100, score)), verdict


def get_virustotal(ioc: str, ioc_type: str) -> dict[str, Any]:
    """Query the appropriate VirusTotal v3 object endpoint."""
    try:
        if ioc_type == "IP":
            endpoint = f"ip_addresses/{ioc.strip()}"
        elif ioc_type == "Domain":
            endpoint = f"domains/{extract_domain(ioc)}"
        elif ioc_type == "URL":
            endpoint = f"urls/{_url_id(ioc.strip())}"
        else:
            return _result("VirusTotal", error="Unsupported IOC type.")

        payload = _vt_request(endpoint)
        data = payload.get("data", {})
        attrs = data.get("attributes", {}) if isinstance(data, dict) else {}
        if not isinstance(attrs, dict):
            attrs = {}

        stats = attrs.get("last_analysis_stats")
        if isinstance(stats, dict) and sum(int(v or 0) for v in stats.values()) > 0:
            risk_score, verdict = _vt_detection_score(stats)
        else:
            risk_score, verdict = _vt_reputation_score(attrs.get("reputation"))

        raw_data = {
            "type": data.get("type"),
            "id": data.get("id"),
            "attributes": attrs,
        }
        return _result("VirusTotal", verdict, risk_score, raw_data)
    except requests.Timeout:
        return _result("VirusTotal", error="VirusTotal API request timed out.")
    except requests.RequestException as exc:
        return _result("VirusTotal", error=f"VirusTotal network error: {exc}")
    except (ValueError, TypeError) as exc:
        return _result("VirusTotal", error=f"VirusTotal response could not be parsed: {exc}")
    except Exception as exc:
        return _result("VirusTotal", error=str(exc))


def _first_date(value: Any) -> datetime | None:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return None


def _json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _whois_risk(data: Any) -> tuple[int, str, dict[str, Any]]:
    if not data:
        return 0, "Unknown", {}

    creation = _first_date(getattr(data, "creation_date", None))
    expiration = _first_date(getattr(data, "expiration_date", None))
    now = datetime.now(timezone.utc)

    score = 0
    signals: list[str] = []

    if creation:
        age_days = max(0, (now - creation).days)
        if age_days < 30:
            score = max(score, 70)
            signals.append("Very recently registered")
        elif age_days < 90:
            score = max(score, 45)
            signals.append("Recently registered")
        elif age_days < 365:
            score = max(score, 25)
            signals.append("Registration is less than one year old")
        else:
            score = max(score, 10)
            signals.append("Longer registration history")
    else:
        signals.append("Creation date unavailable")

    if expiration and expiration < now:
        score = max(score, 60)
        signals.append("Expiration date appears to be in the past")

    if score >= 60:
        verdict = "Suspicious"
    elif score > 0:
        verdict = "Safe"
    else:
        verdict = "Unknown"

    return score, verdict, {"signals": signals}


def get_whois(ioc: str, ioc_type: str) -> dict[str, Any]:
    """Query WHOIS for a domain/URL hostname or an IP when supported."""
    try:
        target = extract_domain(ioc) if ioc_type in {"Domain", "URL"} else ioc.strip()
        if not target:
            return _result("WHOIS", error="Could not extract a WHOIS target.")

        data = whois.whois(target)
        if not data:
            return _result("WHOIS", error="WHOIS returned no data.")

        risk_score, verdict, signals = _whois_risk(data)
        raw_data = {
            "domain": target,
            "registrar": _json_safe(getattr(data, "registrar", None)),
            "creation_date": _json_safe(getattr(data, "creation_date", None)),
            "expiration_date": _json_safe(getattr(data, "expiration_date", None)),
            "name_servers": _json_safe(getattr(data, "name_servers", None)),
            "status": _json_safe(getattr(data, "status", None)),
            "emails": _json_safe(getattr(data, "emails", None)),
            **signals,
        }
        return _result("WHOIS", verdict, risk_score, raw_data)
    except Exception as exc:
        return _result("WHOIS", error=f"WHOIS lookup failed: {exc}")


SOURCES = {
    "VirusTotal": get_virustotal,
    "WHOIS": get_whois,
}
