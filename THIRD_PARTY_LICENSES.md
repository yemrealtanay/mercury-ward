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

Planned, called as separate processes only: nuclei, subfinder, httpx, dnsx
(MIT); testssl.sh (GPL-2.0, never embedded). Not used: sslyze (AGPL-3.0).

This table is an engineering summary, not legal advice.
