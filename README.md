# Egress Integrity Lab

**Local-first, evidence-producing network egress verification.**  
Version 0.1.0 · MIT License · Author: [@amnesiacpy](https://github.com/amnesiacpy)

> **One honest observation beats a green check that proves nothing.**

Egress Integrity Lab is a small, dependency-free Python companion to the
[TA-1 AEGIS‑7](https://github.com/amnesiacpy/ta1-aegis7-paper-lab) research
series. It replaces ad-hoc “what is my IP?” checks with a conservative,
machine-readable observation format.

## What it does

- Makes an **observe-only** IPv4/IPv6 egress request to operator-selected HTTPS endpoints.
- Evaluates the result against an optional expected/forbidden policy.
- Emits versioned `egress.integrity.v1` JSON Lines with UTC timestamp, run ID,
  phase label, outcome and explicit limitations.
- **Redacts addresses by default** into per-run salted SHA-256 tokens.
- Never disconnects/reconnects a VPN, edits DNS, installs a proxy, or opens browser pages.
- Requires no account, telemetry, API key, or third-party package.

## What it does not do

- It is **not** an anonymity guarantee or a complete leak detector.
- It does not measure WebRTC, browser DNS, split tunneling, or every kernel path.
- A timed-out IPv6 probe is reported as `inconclusive`/`not_run`, **never**
  automatically upgraded to “no leak”.
- A successful IP response does not prove that DNS, WebRTC, or every application
  uses the same path.
- Default echo endpoints (`api.ipify.org`, `api6.ipify.org`) are third parties:
  they necessarily see the connecting address. Supply your own trusted echo
  endpoints for stronger operational privacy.

## Install / test

```bash
git clone https://github.com/amnesiacpy/egress-integrity-lab.git
cd egress-integrity-lab
python -m unittest discover -s tests -v
```

No dependencies are needed beyond Python 3.10+.

## Use

```bash
# Observe without writing a file (redacted tokens only).
python -m egress_integrity --mode observe --phase tunnel-on

# Write new private evidence. Existing paths are refused.
python -m egress_integrity --mode observe --phase tunnel-on --out evidence/run.jsonl

# Evaluate against a private policy you create outside Git.
python -m egress_integrity --mode observe --policy examples/policy.example.json
```

### Policy example

See [`examples/policy.example.json`](examples/policy.example.json). Addresses in
the example are documentation-only. Real policy files may reveal infrastructure
and should be gitignored.

Outcomes:

| Outcome | Meaning |
|---|---|
| `pass` | Observation answered and matched the explicit policy |
| `fail` | Answered but violated policy, returned invalid data, or expected address mismatch |
| `inconclusive` | Probe failed/unknown or no expected policy was supplied |
| `not_run` | Operator skipped, or absence of IPv6 route cannot prove blocking |

Exit code is `1` for any `fail`, `0` otherwise. `inconclusive` is not success
and is preserved in the final status.

## Privacy design

- **Redacted by default.** `--reveal-addresses` writes raw addresses for
  operators who explicitly choose a private full-evidence file.
- No telemetry, auto browser launching, affiliate redirects, or hidden endpoints.
- Evidence files use exclusive-create semantics and are never overwritten.
- The stdout summary contains reasons and tokens, not raw addresses unless the
  operator supplies `--reveal-addresses`.
- Your public IP is still inherently visible to the endpoint you contact.

## Why this exists

An earlier private PowerShell prototype compared three egress snapshots but
printed raw addresses, depended on leak-test pages, gave ambiguous IPv6
“likely no leak” messages and lacked structured evidence. This clean MIT
implementation keeps the useful observation idea and removes the unsafe
inferences. See [`docs/DESIGN.md`](docs/DESIGN.md), [`QC-REPORT.md`](QC-REPORT.md)
and [`SECURITY.md`](SECURITY.md).
