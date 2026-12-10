# Third-party licences

Mercury Ward is MIT-licensed. Direct dependencies and how they are used:

| Component | Licence | Use |
| --- | --- | --- |
| Django | BSD-3-Clause | Web framework |
| Celery | BSD-3-Clause | Background scan jobs |
| redis (redis-py) | MIT | Celery broker client |
| psycopg | LGPL-3.0 | PostgreSQL driver, used unmodified as a library |
| gunicorn | MIT | WSGI server |
| python-dotenv | BSD-3-Clause | `.env` loading |
| dj-database-url | BSD-3-Clause | `DATABASE_URL` parsing |
| requests | Apache-2.0 | SendGrid e-mail backend (`apps/core/sendgrid.py`); transitive / legacy imports |
| WhiteNoise 6.12.0 | MIT | Serves the collected static files (CSS, fonts, admin) from the app when DEBUG is False |
| urllib3 | MIT | HTTP client used by `netguard` |
| certifi | MPL-2.0 | CA bundle, used unmodified |
| checkdmarc | Apache-2.0 | SPF and DMARC checks |
| cryptography | Apache-2.0 or BSD-3-Clause | Certificate parsing |
| dnspython | ISC | DNS lookups (checkdmarc, ownership verification TXT check) |
| PyYAML | MIT | Loads the explanation library (`explanations/findings.yaml`) |
| WeasyPrint 70.0 | BSD-3-Clause | PDF technical report from the report HTML (`reports/pdf.py`); URL fetching disabled |
| WeasyPrint dependencies: pydyf, tinycss2, cssselect2, tinyhtml5, fonttools, Pillow, cffi, Pyphen | BSD-3-Clause (pydyf, tinycss2, cssselect2), MIT (tinyhtml5, fonttools), MIT-CMU (Pillow), MIT (cffi), GPL-2.0+ / LGPL-2.1+ / MPL-1.1 tri-licence used under LGPL-2.1+ (Pyphen) | Installed by pip with WeasyPrint, used unmodified as libraries |
| Pango, HarfBuzz, DejaVu fonts (Debian packages) | LGPL-2.1+ (Pango), MIT (HarfBuzz), Bitstream Vera / public domain (DejaVu) | System libraries and fonts for WeasyPrint in the Docker image |
| Playwright for Python 1.65.2 | Apache-2.0 | Drives the headless browser of the privacy scanners (`scanners/browser.py`); its bundled Node.js driver is used unmodified |
| greenlet 3.5.6 | MIT AND PSF-2.0 | Playwright dependency, used unmodified |
| Chrome Headless Shell 159.0.8154.6 (Chrome for Testing) | BSD-3-Clause (Chromium) plus the licences of its bundled components, listed in `LICENSE.headless_shell` next to the binary in `/opt/ms-playwright/` | Downloaded from Google's Chrome for Testing bucket at a pinned version and SHA-256 (`Dockerfile`); run as a separate process |
| Chromium runtime libraries and Liberation fonts (Debian packages: NSS, NSPR, ATK, CUPS, D-Bus, libdrm, GBM, xkbcommon, ALSA, X11/XCB libraries, Cairo, Expat, udev) | MPL-2.0 (NSS, NSPR), LGPL-2.1+ / LGPL-2.0+ (ATK, ALSA lib, Cairo, udev), Apache-2.0 (CUPS libs), AFL-2.1 / GPL-2.0+ (D-Bus lib), MIT (libdrm, Mesa GBM, xkbcommon, X11/XCB, Expat), SIL OFL-1.1 (Liberation fonts) | Shared libraries the browser links against, used unmodified |
| Docker default seccomp profile (moby/profiles `seccomp/v0.3.0`, `4b8214fc4971e06172938a1f1554ccff6647ee80`) | Apache-2.0 | Base of `docker/chromium-seccomp.json` (worker only); one rule added for `clone`/`unshare`/`setns` |

## Web interface assets

Self-hosted in `apps/web/static/web/fonts/` (no third-party font requests, so the
Content-Security-Policy can stay `font-src 'self'`). Latin subsets taken unmodified
from the Fontsource npm packages; each licence text sits next to the files.

| Component | Version | Licence | Notes |
| --- | --- | --- | --- |
| Inter | @fontsource/inter 5.3.0 | OFL-1.1 | Weights 400, 500, 600 (`LICENSE.Inter.txt`) |
| Poppins | @fontsource/poppins 5.3.0 | OFL-1.1 | Weights 500, 600, 700 (`LICENSE.Poppins.txt`) |

## Scanning tools in the Docker image

Downloaded at pinned versions from the official releases, checksum-verified in
the `Dockerfile`, and run only as separate processes through `scanners/tools.py`.
None of them is linked into or imported by Mercury Ward code.

| Tool | Version | Licence | Notes |
| --- | --- | --- | --- |
| nuclei (ProjectDiscovery) | 3.11.1 | MIT | Release binary. Runs only the templates below; template download, update checks and cloud upload disabled |
| nuclei-templates (ProjectDiscovery) | v10.5.2 (`5442582a875f96887bfe403c6de562de460897e7`) | MIT | 13 selected templates copied unmodified to `scanners/nuclei_templates/` with the licence text (`LICENSE.nuclei-templates.md`); list in `docs/scanners.md` |
| httpx (ProjectDiscovery) | 1.12.0 | MIT | Release binary |
| dnsx (ProjectDiscovery) | 1.3.1 | MIT | Release binary |
| subfinder (ProjectDiscovery) | 2.17.0 | MIT | Release binary |
| testssl.sh | 3.2.5 | GPL-2.0 | Unmodified git tag in `/opt/testssl`, run as a separate process; it is not linked into or distributed as part of Mercury Ward's code, so the GPL does not extend to it. Its source is the upstream tag |

## Local lab only (not part of the product)

| Component | Version | Licence | Notes |
| --- | --- | --- | --- |
| OWASP Juice Shop (`bkimminich/juice-shop`) | 20.4.0 | MIT | `lab` compose profile, local testing only; not in the application image |
| nginx (`nginx`, tls-lab and privacy-lab) | 1.28.0 (`sha256:552e7481ca93ffccd046aa658dbbed22caefbc09c66fa7cd247cbb90b8a5c609`) | BSD-2-Clause | `lab` compose profile, local testing only; not in the application image |

## Data sources

Known-vulnerability data for the `software-versions` scanner
(`scanners/data/cve/cve-data.json`, see `scanners/data/cve/README.md`). The data
is local: the scanner never fetches it, only the maintainer command
`manage.py update_cve_data` does.

| Source | Terms | Use |
| --- | --- | --- |
| NVD (NIST) | US government work, not subject to copyright in the US. "This product uses data from the NVD API but is not endorsed or certified by the NVD." | CVE entries, affected version ranges, CVSS base scores |
| CISA Known Exploited Vulnerabilities Catalog | CC0 1.0 | Marks CVEs known to be exploited |

Tracker catalogue for the `privacy-trackers` scanner
(`scanners/data/trackers/trackers.json`): written by hand from each vendor's
own documentation (linked per entry). Not used: DuckDuckGo Tracker Radar and
Disconnect lists (CC BY-NC-SA, non-commercial).

Consent banner data for the `privacy-consent` scanner
(`scanners/data/consent/`) and session cookie names for `cookie-flags`
(`scanners/data/cookies/`), including the strictly necessary cookie list
(`necessary_cookies.json`): written by hand from each vendor's or
framework's own documentation (linked per entry where applicable). No
third-party list (e.g. browser-extension filter lists or cookie databases)
was copied. No new dependency.

First names for the `privacy-names` scanner
(`scanners/data/privacy/first_names.txt`, see `scanners/data/privacy/README.md`):

| Source | Terms | Use |
| --- | --- | --- |
| Office for National Statistics, "Baby names in England and Wales: from 1996" (1996 to 2025) and "Top 100 baby names in England and Wales: historical data" (1904 to 2024) | Open Government Licence v3.0. Attribution: "Contains public sector information licensed under the Open Government Licence v3.0." Source: Office for National Statistics | First names only (no counts or ranks), merged with the Mercury Ward V1 seed list; names that are also common words left out |

Not used: sslyze (AGPL-3.0).

This table is an engineering summary, not legal advice.
