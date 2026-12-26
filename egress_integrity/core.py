"""Pure policy evaluation and redaction; no network or OS mutation."""
from __future__ import annotations
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import ip_address
import secrets
from datetime import datetime, timezone
from typing import Any

SCHEMA = "egress.integrity.v1"

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

def tokenize(value: str | None, salt: str) -> str | None:
    """Pseudonymous stable token for a private value within one run."""
    if value is None:
        return None
    return "sha256:" + sha256((salt + "\0" + value).encode("utf-8")).hexdigest()[:20]

def valid_ip(value: str | None) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ip_address(value)
        return True
    except ValueError:
        return False

@dataclass(frozen=True)
class Policy:
    expected_ipv4: tuple[str, ...] = ()
    forbidden_ipv4: tuple[str, ...] = ()
    forbid_ipv6: bool = False
    expected_asn: tuple[str, ...] = ()
    require_ipv4: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        def s(key: str) -> tuple[str, ...]:
            v = data.get(key, [])
            if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
                raise ValueError(f"{key} must be a list of strings")
            return tuple(v)
        for key in ("expected_ipv4", "forbidden_ipv4"):
            for value in s(key):
                if not valid_ip(value):
                    raise ValueError(f"invalid address in {key}")
        return cls(s("expected_ipv4"), s("forbidden_ipv4"), bool(data.get("forbid_ipv6", False)),
                   s("expected_asn"), bool(data.get("require_ipv4", True)))

@dataclass
class Record:
    event: str
    phase: str
    outcome: str
    message: str
    data: dict[str, Any] = field(default_factory=dict)
    level: str = "INFO"
    schema: str = SCHEMA
    timestamp: str = field(default_factory=utc_now)
    run_id: str = field(default_factory=lambda: secrets.token_hex(16))

    def as_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("schema","timestamp","run_id","level","event","phase","outcome","message","data")}

def redact_probe(probe: dict[str, Any], salt: str, reveal: bool = False) -> dict[str, Any]:
    """Return a minimal safe view. Raw addresses only when explicitly requested."""
    out = {"status": probe.get("status", "unknown"), "family": probe.get("family", "unknown")}
    for key in ("ip", "address"):
        if key in probe:
            out[key] = probe[key] if reveal else tokenize(str(probe[key]), salt)
    if "asn" in probe:
        out["asn"] = probe["asn"]
    if "error" in probe:
        out["error"] = str(probe["error"])[:160]
    return out

def assess_probe(probe: dict[str, Any], policy: Policy, family: str = "ipv4") -> tuple[str, str]:
    """Return (outcome, reason). Never conflates an error with a safe result."""
    status = probe.get("status")
    if status != "answered":
        if family == "ipv6" and policy.forbid_ipv6:
            return "not_run", "IPv6 probe did not answer; absence of route is not proof of blocking"
        return "inconclusive", f"probe status={status}"
    value = probe.get("ip") or probe.get("address")
    if not valid_ip(value):
        return "fail", "probe returned no valid IP address"
    if family == "ipv6":
        return ("fail", "IPv6 egress visible while policy forbids IPv6") if policy.forbid_ipv6 else ("pass", "IPv6 egress visible and not forbidden")
    if policy.forbidden_ipv4 and value in policy.forbidden_ipv4:
        return "fail", "egress matches forbidden address"
    if policy.expected_ipv4:
        if value not in policy.expected_ipv4:
            return "fail", "egress does not match any expected address"
        return "pass", "egress matches expected address"
    return "inconclusive", "no expected IPv4 policy was supplied"

def summarize(assessments: list[tuple[str, str, str]]) -> dict[str, int]:
    out = {"pass": 0, "fail": 0, "inconclusive": 0, "not_run": 0}
    for outcome, _, _ in assessments:
        out[outcome] = out.get(outcome, 0) + 1
    return out
