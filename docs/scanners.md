# Scanners

| Slug | Type | Checks run | Always skipped |
| --- | --- | --- | --- |
| `http-headers` | Passive | strict-transport-security, content-security-policy, x-content-type-options, clickjacking-protection, referrer-policy, server-version-disclosure | — |
| `email-security` | Passive | spf, dmarc, mta-sts | dkim (selector unknown); mta-sts when the domain has no MX, or when the policy host is not public / not resolvable |
| `asset-discovery` | Passive | certificate-transparency (crt.sh + Cert Spotter), dns-resolution | subdomain-bruteforce; a CT source that failed (`certificate-transparency:<source>`) |
| `tls-certificate` | Passive | certificate-expiry, hostname-match, certificate-chain, negotiated-protocol | weak-protocols-and-ciphers (needs testssl.sh, which is **active**) |

Notes:

- `email-security`: SPF and DMARC via `checkdmarc` (DNS only). MTA-STS is
  checked by our own code: `_mta-sts` TXT record first, then the policy file
  through `safe_get` (DNS-pinned, no redirects as RFC 8461 requires, 64 KB cap).
  checkdmarc fetched it with its own resolver, which re-resolved the name after
  our check.
- `tls-certificate`: one handshake to the checked IP on port 443. An expired or
  not-yet-valid certificate is re-verified with dates ignored, so a date
  problem is not also reported as an untrusted chain. Covered by real-handshake
  tests in `tests/test_tls_lab.py`.

Add a scanner: subclass `scanners.base.BaseScanner`, keep the analysis in a
pure function, fetch only through `netguard.safe_get`, register it in
`scanners/__init__.py`, and test it without network access.

Finding codes: every `FindingData` carries a stable `code`
(`<scanner-slug>.<short-kebab-name>`) listed in the module's `FINDING_CODES`.
Report texts (`title`, `technical`, `plain`, `why_it_matters`, `fix`,
`references`) are hand-written in `explanations/findings.yaml` and read with
`explanations.get_explanation(code)`; an unknown code returns a placeholder.
`tests/test_explanations.py` fails if a code is missing from the YAML, the YAML
has an orphan code, or a scanner can emit a code it does not list. Codes are
never renamed once released; add a new code instead.

Try it (PowerShell, stack running, `SCAN_API_REQUIRE_AUTH=False` locally):

```powershell
$b = '{"target":{"kind":"url","value":"https://app.mercuryward.co.uk"},"scanner":"http-headers"}'
$r = Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/scans/ -ContentType 'application/json' -Body $b
Start-Sleep 5; Invoke-RestMethod ("http://localhost:8000/api/scans/" + $r.id + "/") | ConvertTo-Json -Depth 6
```
- `asset-discovery`: discovered hosts are never contacted (DNS only). Both CT
  sources are queried and merged because crt.sh sometimes answers HTTP 200 with
  an empty list under load. Transient errors are retried twice; an oversized
  answer (over 25 MB) fails that source instead of being parsed partially. All
  sources failing marks the scan failed, never "0 hostnames".
