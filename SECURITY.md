# Security policy

## Reporting vulnerabilities
Do not open a public issue. Use **GitHub → Security → Report a vulnerability** (private advisory) in this repository. Initial response within 7 days; coordinated disclosure after the fix.

## Threat model (summary)
- All data coming from the remote peer is hostile: parsers with limits, checked arithmetic, protection against decompression bombs, continuous fuzzing.
- RFB without TLS **is not secure** (VNC Auth/DES is weak, traffic in the clear). The client always warns; SSH, VPN or TLS is recommended.
- Invalid certificates are never accepted silently; no downgrade from a modern connection to an insecure one.
- Passwords, keys and screen content never go to logs.
- Dependencies checked by `cargo audit` and `cargo deny` in CI.
- No external service: the server opens no outbound connections and has no telemetry or online account.
- Brute force limited per IP (exponential lockout from 30 s to 15 min).
- Access can be restricted by network (`allowed_networks`, `lan_only`) and authentication can be delegated to the company directory (`auth_command`).
- Every connection, authentication, rejection, lockout and file transfer goes to the audit log (JSON lines).

Details: [docs/security.md](docs/security.md). Corporate use (local network, LDAP/AD, RADIUS, SSO, auditing): [docs/enterprise.md](docs/enterprise.md).
