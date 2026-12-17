# Deploying Mercury Ward on Railway

For the **Iceberg administrator** who runs the Railway project. The Mercury
Ward team has no access to Railway and may not see its logs, so every check
after a deploy can be done from the website itself (steps 9 and 10).

Railway facts below are quoted from Railway's documentation as read on
2026-11-30; the source of each is in [Sources](#sources). If the Railway
screen looks different from what is written here, Railway's documentation
wins; please tell the Mercury Ward team so this guide can be corrected.

## What you are setting up

```
GitHub: yemrealtanay/mercury-ward
   develop  <- the Mercury Ward team pushes here
   main     <- Iceberg merges develop into main when it is ready
              |  every push to main runs the tests (GitHub Actions)
              v  Railway waits for the tests ("Wait for CI"), then deploys
Railway project
   web      the website (the existing V1 service, switched to our image)
   worker   runs the checks in the background
   beat     the clock (exactly one): housekeeping and monitoring every 15 min,
            pending ownership re-checks every 5 min
   Postgres the database
   Redis    the queue and the rate-limit counters
```

All three app services are built from the same `Dockerfile` in the
repository. On Railway it builds the **browser-free image** automatically;
web and beat use it. The **worker** builds the **full image** instead
(`MW_IMAGE_VARIANT=full`), because the three privacy checks that open the
website in a browser (privacy-trackers, privacy-consent, privacy-data-leaks)
run there. Mercury Ward never runs the browser without its sandbox, and on
Railway the sandbox works: see [Browser checks on Railway](#browser-checks-on-railway).

Active (deeper) checks stay **switched off** (`ACTIVE_SCANS_ENABLED=False`)
until there is written approval for them. Do not change that value.

## Before you start

You need:

- admin rights on the Railway project that runs the V1 service;
- admin rights on the GitHub repository `yemrealtanay/mercury-ward` (to
  install the Railway GitHub app for that repository);
- the SendGrid API key and the verified sender address that V1 already uses
  (`SENDGRID_API_KEY`, `MAIL_FROM`);
- access to the DNS of `mercuryward.co.uk` (to add two records for
  `app.mercuryward.co.uk`);
- about one hour, and a time when a short interruption of V1 is acceptable.

## Important things Railway's documentation says

| Topic | What Railway says | What it means here |
| --- | --- | --- |
| `railway.json` (config as code) | "Config as Code is deprecated" ... "New services cannot opt into Config as Code. Existing Config as Code files stop being read on **2027-01-01** (hard cutoff)." | The repository's `railway.json` is read only by the **existing** V1 service, and only until 2027-01-01. Enter every value of step 6 in the service settings as well, so nothing changes on that date. The new worker and beat services are set up in the settings only. |
| Health check | "Railway uses the hostname `healthcheck.railway.app` when performing healthchecks" | Mercury Ward answers `/healthz` for that host without an `ALLOWED_HOSTS` entry. Do not add `healthcheck.railway.app` to `ALLOWED_HOSTS`. |
| Pre-deploy command | runs "between building and deploying"; "If your command fails, it will not be retried and the deployment will not proceed." | Database updates run there. If something is wrong (for example a missing variable), the new version does not start and the running one stays. |
| E-mail | "SMTP is only available on the Pro plan and above." Free, Trial and Hobby plans "must use transactional email services with HTTPS APIs". | Mercury Ward sends e-mail through SendGrid's HTTPS API, like V1. |
| Client address | The edge sets `X-Real-IP` "for identifying client's remote IP" and `X-Forwarded-Proto` ("always indicates `https`"). `X-Forwarded-For` is not mentioned. | Step 10 measures what really arrives before the rate limits trust any header. |
| Custom domain | Railway gives "a `CNAME` record ... and a `TXT` record used to verify domain ownership. Both records are required". | Iceberg adds **both** records for `app.mercuryward.co.uk`. |
| Build variables | Railway variables reach a Dockerfile build only when the Dockerfile declares them with `ARG`. | The Dockerfile declares `RAILWAY_ENVIRONMENT_NAME` and `MW_IMAGE_VARIANT` and picks the browser-free image from them, unless `MW_IMAGE_VARIANT=full` (the worker). |

## Step 1 – Connect the repository

Two ways exist. Use **A**.

**A. Railway GitHub app, access to this repository only (recommended).**

1. In GitHub, signed in as the owner of `yemrealtanay/mercury-ward`: for a
   personal account *Settings → Applications → Installed GitHub Apps*, for an
   organisation *Settings → GitHub Apps* → Railway → *Configure*. (If the app
   is not installed yet, Railway offers to install it when you connect a
   repository; choose the same option there.)
2. Under *Repository access* choose **Only select repositories** and select
   `mercury-ward` only. Save.
3. In Railway the web service already deploys from this repository (V1).
   Check in the service's settings (source section) that the repository is
   `yemrealtanay/mercury-ward` and the branch is `main`.

Railway's documentation says autodeploy needs "at least one project member
[with] a connected GitHub account with contributor access to the
repository", and that the Railway GitHub app must have access to the
repository in GitHub's installation settings.

**B. Railway CLI (`railway link`, then `railway up`).** Uploads the current
folder of someone's computer and deploys it. No GitHub access is needed,
but:

| | A. GitHub app | B. CLI |
| --- | --- | --- |
| What is deployed | exactly the commit on `main` | whatever is in the folder of the person who runs it |
| Automatic deploy on every push to `main` | yes | no, someone runs it each time |
| Waits for the tests (Wait for CI) | yes | no |
| Needs | the GitHub app with access to one repository | a Railway token (`RAILWAY_TOKEN`) on that computer |
| Audit trail | the GitHub commit | only Railway's deploy list |

Use B only for an emergency, never as the normal way.

## Step 2 – Turn on "Wait for CI"

The repository's tests (`.github/workflows/tests.yml`) run on every push to
`main`. Railway's documentation: when the workflow qualifies, "you will see
the `Wait for CI` flag in service settings"; with it on, "new deployments
sit in a `WAITING` state until every GitHub Actions check suite on the
commit has finished". A failed run skips the deployment; a run that has not
finished after two hours skips it too.

Turn **Wait for CI** on in the settings of **web, worker and beat** (each
service has its own setting). The flag may appear only after the first push
to `main` that contains the workflow file (step 4).

## Step 3 – Add Postgres and Redis

In the Railway project: **+ New → Database → PostgreSQL**, then **+ New →
Database → Redis**. Keep the names `Postgres` and `Redis` (the references in
step 5 use them). Both are private by default; do not turn on public access.

## Step 4 – Switch the V1 service to Mercury Ward's image

The existing V1 service (Node.js, its `railway.json` says `npm start`)
becomes the **web** service. Its domain and its SendGrid values stay.

Do this in order:

1. **Write down** the V1 service's current variables and its domains.
2. **Add the variables of step 5 to the web service now**, before the new
   code arrives, so the first Docker deploy finds them. Remove Node-only
   variables that Mercury Ward does not use (for example `NODE_ENV`,
   `npm_*`) once V1 is no longer needed.
3. **Enter the web values of step 6** in the service's settings (builder
   Dockerfile, start command, pre-deploy command, health check). Clear any
   custom *build command* that V1 had: the Dockerfile does the build.
4. **Merge `develop` into `main`** in GitHub. That commit replaces V1's
   `railway.json` with Mercury Ward's (builder `DOCKERFILE`, start command,
   pre-deploy command, health check `/healthz`), which the existing service
   still reads until 2027-01-01.
5. Watch the deployment in Railway: *Waiting* (tests) → *Building* →
   *Pre-deploy* → *Deploying*. The first build takes a few minutes.

If the pre-deploy command fails (missing or wrong variable), Railway does
not start the new version and V1 keeps running. The error message names the
variable; see [If a deploy fails](#if-a-deploy-fails).

## Step 5 – Variables

Set the values that all three services need once as **Shared Variables**
(project *Settings → Shared Variables*), and add them to each service as a
reference, `${{shared.NAME}}`. Railway's reference syntax is
`${{SERVICE.VARIABLE}}`.

"Secret" values: mark them **sealed** after entering them. Railway: "When a
variable is sealed, its value is provided to builds and deployments but is
never visible in the UI nor can it be retrieved via the API." A sealed value
cannot be un-sealed; to change it, delete it and create it again.

Everyone below is set by the **Iceberg administrator**. Nobody sends a
secret value to the Mercury Ward team.

| Variable | Services | Value | Secret |
| --- | --- | --- | --- |
| `SECRET_KEY` | all three (shared) | 64 random characters. Make one with `python -c "import secrets; print(secrets.token_urlsafe(64))"` or a password manager. The app refuses to start with a short or example value. | **yes, sealed** |
| `DATABASE_URL` | all three | `${{Postgres.DATABASE_URL}}` | reference (the value is secret, the reference is not) |
| `REDIS_URL` | all three | `${{Redis.REDIS_URL}}` | reference |
| `DEBUG` | all three (shared) | `False` | no |
| `ALLOWED_HOSTS` | all three (shared) | `app.mercuryward.co.uk`. Until the domain works (step 7), also the `….up.railway.app` name Railway shows, comma-separated. No `*`. | no |
| `WEB_CSRF_TRUSTED_ORIGINS` | all three (shared) | `https://app.mercuryward.co.uk` (plus `https://….up.railway.app` while testing) | no |
| `WEB_BEHIND_TLS_PROXY` | all three (shared) | `True` | no |
| `WEB_SSL_REDIRECT` | all three (shared) | `True` | no |
| `WEB_HSTS_SECONDS` | all three (shared) | `3600` for the first week, then delete it (the default is one year). Browsers remember HSTS; a short value first keeps a mistake easy to undo. | no |
| `WEB_HSTS_INCLUDE_SUBDOMAINS` | all three (shared) | `True` (covers only names under `app.mercuryward.co.uk`) | no |
| `ACTIVE_SCANS_ENABLED` | all three (shared) | `False`. Stays `False` until written approval. | no |
| `BROWSER_SCANS` | all three (shared) | `local`: the browser checks are offered and the worker runs them. Unset means `off` in the browser-free image (web and beat), so set it explicitly. Set it only after the worker runs the full image. | no |
| `WEB_TRUSTED_PROXY_HOPS` | all three (shared) | `0` until step 10 says otherwise | no |
| `DIAG_CLIENT_IP_ENABLED` | web | `True` only during steps 9–10, then `False` | no |
| `SENDGRID_API_KEY` | all three (shared) | V1's SendGrid API key | **yes, sealed** |
| `MAIL_FROM` | all three (shared) | V1's verified sender, e.g. `Mercury Ward <no-reply@mercuryward.co.uk>` (must be a verified sender in SendGrid) | no |
| `PUBLIC_SITE_URL` | all three (shared) | `https://app.mercuryward.co.uk`: the only host e-mails of the public check (`/check/`) link to. Never a `….up.railway.app` name (refused). Unset: the public form says the check is not available. | no |
| `WEB_REDIRECT_HOSTS` | web | leave unset: `mercuryward.co.uk` and `www.mercuryward.co.uk` then get a 301 to `PUBLIC_SITE_URL` (path and query kept) before the host check, so they stay out of `ALLOWED_HOSTS`. Set it only to list other names (comma-separated, exact host names, no `*`). `PUBLIC_SITE_URL`'s own host is never redirected; with `PUBLIC_SITE_URL` unset or a `….railway.app` name nothing is redirected. See "Other names of the site" in step 7. | no |
| `WEB_BASE_URL` | all three (shared) | `https://app.mercuryward.co.uk`: the address that links in monitoring and verification e-mails point to. Same rule as `PUBLIC_SITE_URL`: https only, no path, never a `….up.railway.app` name (refused). Unset or refused: those e-mails carry no link. | no |
| `MONITOR_EMAILS_PER_RECIPIENT`, `MONITOR_RUN_TIMEOUT_MINUTES` | – | leave unset (defaults: 10 monitoring summaries per address a day; a run waits up to 180 min for its checks, then the summary goes out anyway) | no |
| `PUBLIC_LEADS_NOTIFY_EMAIL` | worker | optional: address for a short notice per new lead (listed in the admin under *Leads (contact consent)*; no report attached) | no |
| `PUBLIC_PRIVACY_CONTACT_EMAIL` | web | contact address shown on `/privacy/` | no |
| `PUBLIC_FULL_CHECK_CONTACT` | worker | optional: the contact after "Want the full check? Contact Iceberg Digital." at the end of the free check's reports and e-mail; an e-mail address (`mailto:` link) or an `https://` link. Unset or invalid: the sentence is shown without a link. | no |
| `PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION`, `PUBLIC_CONFIRMATION_HOURS`, `PUBLIC_SCAN_TIMEOUT_MINUTES`, `PUBLIC_LEAD_RETENTION_DAYS`, `PUBLIC_UNCONFIRMED_RETENTION_DAYS`, `PUBLIC_LIMIT_*` | – | leave unset (defaults: `True`, 24 h, 30 min, 365 days, 7 days; limits in `.env.example`) | no |
| `MW_IMAGE_VARIANT` | web and beat: `app` · worker: **`full`** | `app` is the browser-free image (also chosen automatically on Railway); the worker needs `full` for the browser checks. Not a shared variable. | no |
| `DJANGO_SUPERUSER_USERNAME`, `DJANGO_SUPERUSER_PASSWORD`, `DJANGO_SUPERUSER_EMAIL` | web, **first deploy only** | the first staff account (step 9). Delete all three after the first login. | password: **yes, sealed** |
| `GUNICORN_WORKERS` | web | `2` (web processes; more needs more memory) | no |
| `GUNICORN_TIMEOUT` | web | `60` (seconds per request) | no |
| `CELERY_CONCURRENCY` | worker | `2` (checks at the same time) | no |

Do **not** set `PORT` (Railway sets it; the web process listens on it),
`SCAN_ALLOW_PRIVATE_TARGETS`, `LAB_TARGETS` or `SCAN_API_REQUIRE_AUTH`
(their production defaults are the safe ones). Variables that V1 used with
other names are not read by Mercury Ward.

## Step 6 – The three services

The web service is the existing V1 service (step 4). Create **worker** and
**beat** with **+ New → GitHub Repo → `yemrealtanay/mercury-ward`**, branch
`main`, then enter their settings. New services do not read `railway.json`
(Railway: "New services cannot opt into Config as Code"), so everything for
them is set here.

| Setting | web | worker | beat |
| --- | --- | --- | --- |
| Builder | Dockerfile | Dockerfile | Dockerfile |
| Dockerfile path | `Dockerfile` | `Dockerfile` | `Dockerfile` |
| Start command | `sh /app/docker/start.sh web` | `sh /app/docker/start.sh worker` | `sh /app/docker/start.sh beat` |
| Pre-deploy command | `sh /app/docker/start.sh predeploy` | none | none |
| Health check path | `/healthz` | none (no website) | none (no website) |
| Health check timeout | `120` | – | – |
| Public domain | yes (step 7) | **no** | **no** |
| Replicas | 1 (more is possible) | 1 (more is possible) | **exactly 1**; two clocks would start every job twice |
| Restart policy | On failure | On failure | On failure |
| Wait for CI | on | on | on |

The pre-deploy command runs on the web service only: Django's deploy check
(it fails on a missing or unsafe setting), the database updates, and the
optional first staff account. Worker and beat use the same database and
need no pre-deploy step of their own.

Check after the first deploy of worker and beat: their deployment must not
show a health check on `/healthz`. If it does, the service is reading
`railway.json`; clear its *Config File* path in the service settings.

## Step 7 – Domain app.mercuryward.co.uk

1. web service → *Settings → Public Networking* → **+ Custom Domain** →
   `app.mercuryward.co.uk`. If the port is asked, choose the one Railway
   shows for the service (`PORT`).
2. Railway shows two records. Iceberg adds **both** at the DNS provider of
   `mercuryward.co.uk`: the **CNAME** for `app` and the **TXT** record for
   verification. Railway: the domain "will not verify with only the `CNAME`
   in place".
3. Wait until Railway shows the domain as active. DNS changes can take up
   to 72 hours; usually minutes. Railway issues the certificate
   automatically ("Let's Encrypt").
4. When `https://app.mercuryward.co.uk/healthz` works, remove the
   `….up.railway.app` name from `ALLOWED_HOSTS` and
   `WEB_CSRF_TRUSTED_ORIGINS`.

**Other names of the site.** `www.mercuryward.co.uk` (and
`mercuryward.co.uk`, which the DNS provider forwards to `www`) can point at
the same web service: add `www.mercuryward.co.uk` as a second custom domain
the same way. Do **not** add these names to `ALLOWED_HOSTS`. The first
middleware (`CanonicalHostRedirectMiddleware`, `apps/core/middleware.py`)
answers them with a 301 to `PUBLIC_SITE_URL` plus the path and query, before
the HTTPS redirect and the host check; the target comes only from
`PUBLIC_SITE_URL`, never from the request. Every other unknown name still
gets 400. Check: `https://www.mercuryward.co.uk/privacy/` must answer 301
with `Location: https://app.mercuryward.co.uk/privacy/`.

## Step 8 – What a successful deploy looks like

- web: *Active*, health check passed.
- worker and beat: *Active* (they have no health check).
- Postgres and Redis: *Active*.

Anyone with Railway access can read the deploy logs; the steps below do not
need them.

## Step 9 – First checks from the website

Do these right after the first deploy, in this order.

1. **Health:** open `https://app.mercuryward.co.uk/healthz`. Expected:
   `{"status": "ok"}`.
2. **First login:** with the three `DJANGO_SUPERUSER_*` variables set on the
   web service, the pre-deploy step created that account (an existing
   account is never changed). Open `https://app.mercuryward.co.uk/login/`
   and log in. Then **delete the three variables**. More accounts are made
   in `https://app.mercuryward.co.uk/admin/`.
3. **Admin pages look right:** `/admin/` shows its normal styling (this
   checks that static files are served).
4. **Deployment check page:** with `DIAG_CLIENT_IP_ENABLED=True`, open
   `https://app.mercuryward.co.uk/ops/client-ip/` while logged in as staff.
   The *This deployment* table must show:

   | Row | Expected |
   | --- | --- |
   | Image | `app` |
   | Browser installed | `no` |
   | DEBUG | `off` |
   | Active scans | `disabled` |
   | HTTPS redirect | `on` |
   | E-mail | `sendgrid.SendGridBackend (API key set)` |
   | Database | `ok` |
   | Redis cache | `ok` |
   | Celery workers | `1 answered` (or more) |
   | Last housekeeping run | a time within the last 15 minutes. Right after the first deploy it may say "not yet"; look again after 15 minutes. A time here shows beat **and** worker work. |

   The page is visible only to staff and only while the setting is on;
   everyone else gets "page not found". It shows only your own request and
   logs nothing.
5. **A passive check:** *Domains* → add a domain you are allowed to check
   (for example `mercuryward.co.uk`) → *Quick check*. The scan must go from
   *Queued* to *Done* within a few minutes. This shows the worker runs
   checks.
6. **Browser checks run:** on the same domain start *Trackers before
   consent*, *Cookie banner check* and *Visitor data shared with other
   companies*. Each must end as *Done*, with checks listed under "What was
   checked". The deployment check page shows *Browser checks: local*. (It
   shows *Image: app* and *Browser installed: no*: that page is answered by
   the web service, which has no browser; the worker has it.)
7. **E-mail:** on a domain's verification panel use *Send to my web
   person* with your own address. The e-mail must arrive (from `MAIL_FROM`).

## Step 10 – Client address (then switch the check page off)

The login and scan limits count per visitor address. Behind Railway's edge
every request comes from Railway's proxy, so the app must know which header
holds the real visitor address. Until this is measured,
`WEB_TRUSTED_PROXY_HOPS=0` (the proxy's address is counted: safe, but all
visitors share one counter for the per-address limits).

1. Find your own public IP address (for example on your router's page or a
   "what is my IP" site).
2. Open `https://app.mercuryward.co.uk/ops/client-ip/` and look at *Your
   request*:
   - `X-Forwarded-For`: the list of addresses, if any;
   - `X-Real-IP`;
   - `REMOTE_ADDR` (the connection, normally Railway's proxy).
3. Send the Mercury Ward team a screenshot of the page (it contains only
   your own address and fixed settings), or note the three values. The team
   decides with you:
   - if your address is the **last** entry of `X-Forwarded-For`: set
     `WEB_TRUSTED_PROXY_HOPS=1`, reload the page and check that
     `client_ip()` now shows your address;
   - if your address is the **second-to-last** entry, followed by one more
     address (Railway's own proxy): set `WEB_TRUSTED_PROXY_HOPS=2`. This is
     what the first Railway deployment showed on 2026-12-01 (`X-Forwarded-For:
     <visitor>, <Railway proxy>`, `X-Real-IP: <visitor>`). Check once more
     from a second network (for example a phone on mobile data): the list must
     again end with one Railway address and `client_ip()` must show the
     phone's address;
   - if `X-Forwarded-For` is missing and only `X-Real-IP` shows your
     address: keep `0`; the team adds support for that header in a
     follow-up change.
4. **Switch the page off:** set `DIAG_CLIENT_IP_ENABLED=False` (or delete
   it). Check that `/ops/client-ip/` now says "page not found".

## Browser checks on Railway

The three browser checks run Chromium with its sandbox in the worker. Docker
hosts need a custom seccomp profile for that (`docker/chromium-seccomp.json`,
used locally and in CI), which Railway services cannot set. Railway does not
need it: each replica runs in its own virtual machine, user namespaces are
enabled, and Chromium sets up both layers of its sandbox there.

Measured on 2026-12-01 with `docker/browser_sandbox_check.py` (Chrome Headless
Shell 159.0.8154.6, kernel `6.18.60-railway`):

| Check | Result |
| --- | --- |
| Chromium starts with `chromium_sandbox=True` | yes |
| Renderer in its own PID namespaces (`NSpid`) | `1028 4 1` (two nested namespaces) |
| Renderer's own seccomp-bpf filter | `Seccomp_filters` 2 (Railway's 1 + Chromium's 1) |
| `NoNewPrivs` on every Chromium child | 1 |

Setup, in this order:

1. **worker:** `MW_IMAGE_VARIANT=full`, deploy. The build downloads the
   checksum-verified browser (a few minutes longer).
2. **Shared:** `BROWSER_SCANS=local` on web, worker and beat, deploy.
3. Step 9 item 6.

To check the sandbox again (for example after Railway changes its platform),
run on the worker, for example with `railway ssh`:

```bash
python /app/docker/browser_sandbox_check.py
```

It prints `SANDBOXED` and exits 0, or says what is missing and exits 1. If it
ever fails, set `BROWSER_SCANS=off` until it is understood: the scanners
refuse to run Chromium without its sandbox anyway, so the checks would only
fail.

## Active checks stay off

`ACTIVE_SCANS_ENABLED=False` keeps the deeper checks (testssl.sh, nuclei,
exposed files) switched off for everyone, even for verified domains. It is
changed only after the written approval (the Rules of Engagement signed by
the mentor, and the hosting provider's approval for active scanning from
its network). Until then, do not change it, and do not add it with another
value to any single service.

## Later deploys

Every merge of `develop` into `main` deploys automatically after the tests
pass. Nothing else has to be done unless the Mercury Ward team announces a
new variable. If the variable list changes, the team updates this file in
the same change.

Before **2027-01-01**, check that every value of step 6 is entered in the
web service's settings: after that date Railway no longer reads
`railway.json`. Railway's replacement ("Infrastructure as Code",
`.railway/railway.ts`, applied with the Railway CLI) can be adopted later;
the Mercury Ward team can prepare that file on request.

## If a deploy fails

The pre-deploy step stops a deploy with a clear message when a setting is
missing or unsafe. Those messages (in Railway's deploy log of the web
service):

| Message contains | Fix |
| --- | --- |
| `SECRET_KEY must be set` / `too weak` / `development placeholder` | set `SECRET_KEY` to 64 random characters (step 5) |
| `ALLOWED_HOSTS must be set` / `must not contain "*"` | set `ALLOWED_HOSTS=app.mercuryward.co.uk` |
| `WEB_CSRF_TRUSTED_ORIGINS must be set` / `must start with https://` | set `WEB_CSRF_TRUSTED_ORIGINS=https://app.mercuryward.co.uk` |
| `security.W…` (from `check --deploy`) | a security setting of step 5 is missing or `False`; compare with the table |
| `public.E001` (from `check --deploy`) | `PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION=False` with `DEBUG=False`; delete the variable (default `True`) |
| `DJANGO_SUPERUSER_PASSWORD is too weak` | choose a longer password, or delete the `DJANGO_SUPERUSER_*` variables |

Without log access: the deploy stays on the previous version, and
`/healthz` keeps answering from it. Send the Mercury Ward team the
deployment's status and, if possible, the last lines of its log.

## Sources

Railway documentation, read on 2026-11-30:

- Config as Code (deprecated): https://docs.railway.com/config-as-code/reference
- Infrastructure as Code (replacement, cut-off date): https://docs.railway.com/infrastructure-as-code
- Pre-deploy command: https://docs.railway.com/guides/pre-deploy-command
- Health checks (`healthcheck.railway.app`, `PORT`, timeout): https://docs.railway.com/reference/healthchecks
- Dockerfiles (build variables need `ARG`, `RAILWAY_DOCKERFILE_PATH`): https://docs.railway.com/guides/dockerfiles
- Start command: https://docs.railway.com/guides/start-command
- Monorepo / config file path: https://docs.railway.com/deployments/monorepo
- Variables, references, sealed variables: https://docs.railway.com/guides/variables
- Railway-provided variables: https://docs.railway.com/variables/reference
- PostgreSQL: https://docs.railway.com/guides/postgresql
- Redis: https://docs.railway.com/guides/redis
- Request headers set by the edge: https://docs.railway.com/networking/public-networking/specs-and-limits
- Custom domains (CNAME + TXT, certificates): https://docs.railway.com/networking/domains/working-with-domains
- Outbound networking (SMTP only on Pro): https://docs.railway.com/networking/outbound-networking
- GitHub autodeploys and Wait for CI: https://docs.railway.com/guides/github-autodeploys
- CLI: https://docs.railway.com/guides/cli
- Restart policy: https://docs.railway.com/deployments/restart-policy
- Scaling / replicas: https://docs.railway.com/deployments/scaling

SendGrid v3 Mail Send API (the e-mail backend `apps/core/sendgrid.py`):
https://www.twilio.com/docs/sendgrid/api-reference/mail-send/mail-send
