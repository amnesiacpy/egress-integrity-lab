# Security Policy

Report vulnerabilities privately through:
<https://github.com/amnesiacpy/egress-integrity-lab/security/advisories/new>

Do not publish real IP addresses, provider policy data, raw private evidence,
or workstation identifiers.

## Scope and safe use

- Observe-only: the tool must never change VPN state, routes, DNS, firewall or proxy settings.
- Default output is pseudonymous. `--reveal-addresses` is explicit and writes sensitive metadata.
- The echo endpoint necessarily observes the connecting address; use endpoints you trust.
- Results are single-moment observations. They do not prove anonymity, absence of WebRTC/DNS leaks, or correctness of a VPN provider's claims.
- Never use this project to test networks you do not own or have authorization to assess.
