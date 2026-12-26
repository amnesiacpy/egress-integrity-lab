# Design and Threat Model

## Why not a green check?

Network “leak tests” often conflate several things: public egress address, DNS
resolvers, browser WebRTC candidates, IPv6 reachability, and transport state.
A difference between two addresses does not prove that traffic is safely
routed, and a failed IPv6 probe does not prove IPv6 is safe.

Egress Integrity Lab therefore records **observations** and **policy
assessments** separately, with explicit uncertainty.

## Data flow

```text
local policy JSON ─┐
                   ▼
HTTPS echo probe → validation → assessment → redaction → JSONL evidence + stdout
       ▲
operator-selected endpoint
```

No VPN/DNS/router API is called. Importing the package performs no networking.
Only the `observe` CLI action sends two read-only HTTPS requests (IPv4 and IPv6).

## Trust boundaries

- Python runtime, standard library TLS trust store, and OS network stack are trusted.
- Echo endpoints are third parties and see connection metadata.
- Local evidence is only as protected as the filesystem/disk where it is stored.
- Redaction uses per-run salted hashing to prevent correlation across files; it is
  pseudonymization, not encryption of a low-entropy address. Raw mode is sensitive.

## Roadmap

Near-term contributions: OS route/DNS/DoH snapshot adapters (read-only),
optional operator-initiated staged phases without automatic network changes,
more granular ASN policy, and synthetic fixtures for each adapter.

Not planned: automated VPN disconnects, browser automation marketed as WebRTC
proof, anonymity guarantees, telemetry or paid redirects.
