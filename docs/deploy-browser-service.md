# Browser service on AWS EC2

For the **Iceberg administrator**. Railway cannot run Chromium with its
sandbox, so the three browser checks (privacy-trackers, privacy-consent,
privacy-data-leaks) are switched off there (`BROWSER_SCANS` unset = `off`).
This guide adds a small EC2 machine that runs only those checks for the
Railway worker, and then switches them on.

```
Railway (unchanged: one queue, one worker)            AWS EC2 (new)
  web ──▶ Redis queue ──▶ worker ──┬─ every other check runs here, as today
                                   │
                                   └─ browser check: signed HTTPS POST ──▶ Caddy (TLS)
                                      ◀── signed answer (findings) ─────      │
  worker: policy gate, redaction,                                         browser service
  saving to Postgres (as today)                                           Chromium, sandbox on
```

- **The queue does not change.** Every check is still queued on Railway and
  taken by the Railway worker. Only for the three browser checks the worker
  asks this service to load the page; it checks, redacts and stores the
  answer itself, exactly as before.
- **The service has no database, no Redis, no queue and keeps no state.** It
  answers only `POST /v1/scan` and `/healthz`.
- **Every request and every answer is signed** with a shared secret
  (`BROWSER_REMOTE_TOKEN`, HMAC-SHA256, 5 minutes, one-time nonce). Unsigned
  requests run nothing. TLS by Let's Encrypt (Caddy).
- **Chromium keeps its sandbox**; every page request goes through the app's
  SSRF guard (`scanners/netguard.py`).
- **It follows `main` on its own**: every 10 minutes it checks whether `main`
  moved **and** CI is green for that commit, then rebuilds.

A browser check takes up to a few minutes, during which it holds one of the
Railway worker's slots (`CELERY_CONCURRENCY`, default 2). If quick checks feel
slow after switching on, raise it to 3.

Time: about one hour. Cost: one `t3.small` with a 20 GB disk and an Elastic
IP. No other service or licence.

## Step 1 – The EC2 machine

AWS console → EC2 → *Launch instance*:

| Setting | Value | Why |
| --- | --- | --- |
| Region | `eu-west-2` (London) | close to the sites checked; any region works |
| AMI | Ubuntu Server 24.04 LTS, **64-bit (x86)** | Chrome for Testing has no Linux arm64 build: no Graviton (`t4g`) |
| Instance type | `t3.small` (2 vCPU, 2 GB) | two pages at a time |
| Storage | 20 GB gp3, encrypted | image builds |
| Security group, inbound | TCP **443** and **80** from anywhere; TCP **22** from *My IP* only | 443: Railway calls the service (Railway has no fixed outbound address); 80: Let's Encrypt; 22: your administration |
| Security group, outbound | all | the checked websites, GitHub, Let's Encrypt |
| IAM instance profile | **none** | nothing on the machine needs AWS access |
| Metadata (Advanced details) | IMDSv2 **required**, hop limit **1** | the containers cannot reach the instance metadata |

Then *Elastic IPs → Allocate* and *Associate* it with the instance, so the
address survives a stop and start.

## Step 2 – DNS

At the DNS provider of `mercuryward.co.uk` add an **A record**:
`browser.mercuryward.co.uk` → the Elastic IP. Wait until
`dig +short browser.mercuryward.co.uk` shows the address.

## Step 3 – The shared secret

On your own computer:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

This is `BROWSER_REMOTE_TOKEN`. It goes into the server's `.env` (step 5) and
into Railway (step 6), nowhere else. Keep it in the team's password manager.

## Step 4 – Install

On the machine (`ssh ubuntu@<Elastic IP>`):

```bash
sudo git clone https://github.com/yemrealtanay/mercury-ward.git /opt/mercury-ward
sudo sh /opt/mercury-ward/deploy/browser-service/install.sh
```

This installs Docker (Ubuntu packages) and the timer that follows `main`.

## Step 5 – Configure and start

1. Create the settings file and fill it in:

   ```bash
   cd /opt/mercury-ward/deploy/browser-service
   sudo cp browser-service.env.example .env
   sudo chmod 600 .env
   sudo nano .env
   ```

   - `BROWSER_HOST`: `browser.mercuryward.co.uk`
   - `ACME_EMAIL`: an address for certificate notices
   - `BROWSER_REMOTE_TOKEN`: the secret from step 3
   - `SECRET_KEY`: a **new** random value for this server (same command as
     step 3), not Railway's
   - `ALLOWED_HOSTS`, `WEB_CSRF_TRUSTED_ORIGINS`: the `BROWSER_HOST` name

2. Build and start (the first build takes several minutes), then switch on
   the timer:

   ```bash
   sudo sh /opt/mercury-ward/deploy/browser-service/update.sh --force
   sudo systemctl start mw-browser-update.timer
   ```

3. Check it from your own computer:

   ```bash
   curl -s https://browser.mercuryward.co.uk/healthz
   ```

   Expected: `{"status": "ok"}`. An unsigned scan request must be refused
   (`{"status": "refused"}`, HTTP 401):

   ```bash
   curl -s -X POST https://browser.mercuryward.co.uk/v1/scan -d '{}'
   ```

   Logs: `cd /opt/mercury-ward/deploy/browser-service && sudo docker compose logs --tail 50`

## Step 6 – Switch the browser checks on (Railway)

1. *Shared Variables*: `BROWSER_SCANS=remote`, referenced from **web, worker
   and beat** (`${{shared.BROWSER_SCANS}}`).
2. **worker** variables: `BROWSER_REMOTE_URL=https://browser.mercuryward.co.uk`
   and `BROWSER_REMOTE_TOKEN=<the secret>` (mark it **sealed**).
3. Deploy the staged changes.
4. `https://app.mercuryward.co.uk/ops/client-ip/` (staff,
   `DIAG_CLIENT_IP_ENABLED=True`): *Browser checks* says
   `remote (browser service at browser.mercuryward.co.uk, …)`. The web
   service has no token, so it shows `token not set` there; only the worker
   needs it.
5. On a domain you may check (for example `mercuryward.co.uk`) run
   *Trackers before consent*, *Cookie banner check* and *Visitor data shared
   with other companies*. Each must end as *Done*, with checks listed under
   "What was checked". The service log shows one line per check
   (`browserd: privacy-trackers on mercuryward.co.uk: ok in 23.4 s`).

## Later

- **Updates:** nothing to do. `mw-browser-update.timer` rebuilds after every
  green commit on `main`. Check with `systemctl list-timers mw-browser-update`
  and `journalctl -u mw-browser-update --since today`.
- **Switch off:** set `BROWSER_SCANS=off` on Railway (or delete it) and
  deploy; then stop the machine if it is not needed.
- **Service down:** the browser checks end as *Failed* with "The browser
  service could not be reached"; every other check is not affected.
- **Rotate the secret:** new value in `.env` (`sudo docker compose up -d`) and
  on Railway (deploy the worker); browser checks fail with "wrong signature"
  until both sides have it.
- **Access:** remove the port 22 rule when you do not need it, and add it back
  (from *My IP*) for maintenance. 80 and 443 must stay open.

## Sources

- Caddy, automatic HTTPS: <https://caddyserver.com/docs/automatic-https>
- AWS, instance metadata options (IMDSv2, hop limit): <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html>
- AWS, Elastic IP addresses: <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/elastic-ip-addresses-eip.html>
