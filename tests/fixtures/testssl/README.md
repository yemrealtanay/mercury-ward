# testssl.sh result fixtures

Flat JSON (`--jsonfile`) written by testssl.sh 3.2.5 (the version in the
Docker image) with the scanner's own test options (`-p -s -f -S`, `--nodns
none`, `--ip`, no `--phone-out`). Generated on 2026-11-28 against throwaway
`openssl s_server` instances on 127.0.0.1 inside a one-off container; no real
site was contacted.

| File | Server |
| --- | --- |
| `good.json` | TLS 1.2 + 1.3, RSA 2048 / SHA-256 certificate for `good.test`, issued by a local test CA that was passed with `--add-ca` (so the chain is "passed"; the scanner never uses `--add-ca`) |
| `expired.json` | same CA, certificate for `expired.test` that expired on 2026-11-08 |
| `mismatch.json` | same CA, certificate for `other.test`, requested as `mismatch.test` |
| `selfsigned.json` | self-signed certificate for `selfsigned.test` |
| `legacy.json` | TLS 1.0/1.1 enabled, TLS 1.3 off, all OpenSSL ciphers at security level 0 (anonymous suites offered), RSA 1024 / SHA-1 certificate for `legacy.test` |

Cleaned after generation: `127.0.0.1` replaced with the documentation address
`203.0.113.10`, the high test ports with `443`, and the certificate PEM,
serial number, fingerprints, cipher lists and the testssl.sh engine warning
removed (not read by the scanner). Everything else is unchanged. The tests
evaluate the dates against 2026-11-28 16:00 UTC.
