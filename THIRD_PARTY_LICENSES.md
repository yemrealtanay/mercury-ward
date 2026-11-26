# Third-party licences

Mercuryward is MIT-licensed. Direct dependencies and how they are used:

| Component | Licence | Use |
| --- | --- | --- |
| Django | BSD-3-Clause | Web framework |
| Celery | BSD-3-Clause | Background scan jobs |
| redis (redis-py) | MIT | Celery broker client |
| psycopg | LGPL-3.0 | PostgreSQL driver, used unmodified as a library |
| gunicorn | MIT | WSGI server |
| python-dotenv | BSD-3-Clause | `.env` loading |
| dj-database-url | BSD-3-Clause | `DATABASE_URL` parsing |
| requests | Apache-2.0 | Transitive / legacy imports |
| urllib3 | MIT | HTTP client used by `netguard` |
| certifi | MPL-2.0 | CA bundle, used unmodified |
| checkdmarc | Apache-2.0 | SPF and DMARC checks |
| cryptography | Apache-2.0 or BSD-3-Clause | Certificate parsing |
| dnspython | ISC | DNS lookups (checkdmarc, ownership verification TXT check) |
| PyYAML | MIT | Loads the explanation library (`explanations/findings.yaml`) |

## Scanning tools in the Docker image

Downloaded at pinned versions from the official releases, checksum-verified in
the `Dockerfile`, and run only as separate processes through `scanners/tools.py`.
None of them is linked into or imported by Mercuryward code.

| Tool | Version | Licence | Notes |
| --- | --- | --- | --- |
| nuclei (ProjectDiscovery) | 3.11.1 | MIT | Release binary. No templates in the image; public template download and update checks disabled |
| httpx (ProjectDiscovery) | 1.12.0 | MIT | Release binary |
| dnsx (ProjectDiscovery) | 1.3.1 | MIT | Release binary |
| subfinder (ProjectDiscovery) | 2.17.0 | MIT | Release binary |
| testssl.sh | 3.2.5 | GPL-2.0 | Unmodified git tag in `/opt/testssl`, run as a separate process; it is not linked into or distributed as part of Mercuryward's code, so the GPL does not extend to it. Its source is the upstream tag |

## Local lab only (not part of the product)

| Component | Version | Licence | Notes |
| --- | --- | --- | --- |
| OWASP Juice Shop (`bkimminich/juice-shop`) | 20.4.0 | MIT | `lab` compose profile, local testing only; not in the application image |

Not used: sslyze (AGPL-3.0).

This table is an engineering summary, not legal advice.
