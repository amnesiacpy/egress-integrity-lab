"""Opt-in network probes. Importing or testing this module performs no request."""
from __future__ import annotations
import json
import urllib.request

def http_ip_probe(url: str, family: str, timeout: float = 10.0) -> dict:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "egress-integrity-lab/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read(65536).decode("utf-8", "replace")
            content_type = response.headers.get("Content-Type", "")
        if "json" in content_type.lower() or raw.lstrip().startswith("{"):
            obj = json.loads(raw)
            ip = obj.get("ip") if isinstance(obj, dict) else None
            return {"status": "answered" if ip else "parse_error", "family": family, "ip": ip}
        value = raw.strip()
        return {"status": "answered" if value else "parse_error", "family": family, "ip": value}
    except Exception as exc:
        return {"status": "unreachable", "family": family, "error": type(exc).__name__}
