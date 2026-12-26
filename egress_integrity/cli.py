"""Command line: observe only; never disconnects/changes a VPN or DNS."""
from __future__ import annotations
import argparse, json, os, secrets, sys
from pathlib import Path
from . import __version__
from .core import Policy, Record, assess_probe, redact_probe, summarize, tokenize
from .probes import http_ip_probe

DEFAULT_V4 = "https://api.ipify.org?format=json"
DEFAULT_V6 = "https://api6.ipify.org?format=json"

def emit(rows: list[Record], path: str | None) -> None:
    lines = [json.dumps(r.as_dict(), ensure_ascii=True, separators=(",", ":")) for r in rows]
    if path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive create: never overwrite a previous evidence file.
        with open(p, "x", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
    for row in rows:
        print(f"[{row.level}] {row.phase}/{row.outcome}: {row.message}")

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="egress-integrity", description="Local-first egress integrity observations; never mutates network settings.")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--mode", choices=["observe"], default="observe")
    ap.add_argument("--phase", default="unlabeled", help="operator label, e.g. tunnel-on or baseline")
    ap.add_argument("--policy", help="JSON policy file; if omitted no pass/fail policy is inferred")
    ap.add_argument("--ipv4-url", default=DEFAULT_V4)
    ap.add_argument("--ipv6-url", default=DEFAULT_V6)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--out", help="new JSONL evidence path; existing files refused")
    ap.add_argument("--reveal-addresses", action="store_true", help="write raw addresses to evidence instead of pseudonymous tokens")
    ap.add_argument("--skip-ipv6", action="store_true")
    args = ap.parse_args(argv)
    run_id = secrets.token_hex(16); salt = secrets.token_hex(16)
    rows: list[Record] = []
    rows.append(Record("run.started", args.phase, "started", "Observe-only run; no VPN, route, DNS or proxy changes are performed.", {"version": __version__, "mode": args.mode, "raw_addresses": args.reveal_addresses}, run_id=run_id))
    try:
        policy = Policy.from_dict(json.loads(Path(args.policy).read_text(encoding="utf-8"))) if args.policy else Policy(expected_ipv4=(), require_ipv4=False)
    except Exception as exc:
        rows.append(Record("policy.invalid", args.phase, "fail", f"Policy could not be loaded: {type(exc).__name__}", {}, "ERROR", run_id=run_id)); emit(rows, args.out); return 2
    assessments = []
    for family, url, skip in (("ipv4", args.ipv4_url, False), ("ipv6", args.ipv6_url, args.skip_ipv6)):
        if skip:
            outcome, reason = "not_run", "probe skipped by operator"; probe = {"status": "not_run", "family": family}
        else:
            probe = http_ip_probe(url, family, args.timeout)
            outcome, reason = assess_probe(probe, policy, family)
        assessments.append((outcome, family, reason))
        level = "ERROR" if outcome == "fail" else ("WARN" if outcome in ("inconclusive","not_run") else "INFO")
        rows.append(Record(f"probe.{family}", args.phase, outcome, reason, {"observation": redact_probe(probe, salt, args.reveal_addresses), "endpoint": url}, level, run_id=run_id))
    counts = summarize(assessments)
    status = "FAILED" if counts["fail"] else ("COMPLETE_WITH_LIMITS" if counts["inconclusive"] or counts["not_run"] else "COMPLETED")
    rows.append(Record("run.completed", args.phase, "completed", f"Status {status}; results describe one moment and do not prove anonymity or absence of all leaks.", {"status": status, "counts": counts, "limitations": ["No WebRTC/browser-layer measurement", "No guarantee against split tunnels or kernel compromise", "DNS not altered by this tool"]}, run_id=run_id))
    emit(rows, args.out)
    return 1 if counts["fail"] else 0
