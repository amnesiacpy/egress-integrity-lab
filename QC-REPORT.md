# QC Report — Egress Integrity Lab v0.1.0

**Date:** 2026-12-25 UTC · **License:** MIT

| Check | Result | Detail |
|---|---|---|
| Unit tests | `[PASS]` | 12 tests passed with Python 3.12.14 standard library |
| CLI help/import | `[PASS]` | Import and help perform no network calls |
| Live observe-only smoke | `[PASS — graceful uncertainty]` | IPv4/IPv6 probes were unreachable from the validation process; emitted `inconclusive`, status `COMPLETE_WITH_LIMITS`, did not emit a false pass |
| Redaction behavior | `[PASS]` | Unit tests verify stable per-run tokens, salt separation, explicit reveal only, and no invented IP on failed probes |
| Evidence exclusivity | `[PASS]` | CLI uses exclusive file creation; code review |
| VPN/DNS changes | `[NOT RUN]` | Tool is observe-only by design; no such code path exists |
| WebRTC/browser tests | `[NOT RUN]` | Explicitly outside scope |
| CI | `[PASS]` | GitHub Actions `egress-ci` passed Python 3.10 and 3.12 on commit `07dac86` |

The live probe failure in the build sandbox is not a defect: the tool must not
convert unreachable tests into “no leak.” The endpoint may be blocked by
sandbox/network policy. Real operators should validate from their network.

No real addresses or private evidence are committed. Runtime evidence is ignored.
