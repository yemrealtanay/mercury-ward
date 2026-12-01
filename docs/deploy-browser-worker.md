# Browser worker on AWS EC2

For the **Iceberg administrator**. Railway cannot run Chromium with its
sandbox, so the three browser checks (privacy-trackers, privacy-consent,
privacy-data-leaks) are switched off there (`BROWSER_SCANS` unset = `off`).
This guide adds a small EC2 machine that runs only those checks, and then
switches them on.

```
Railway project (unchanged)                          AWS EC2 (new)
  web ── sends browser checks to queue "browser" ─┐
  worker   (takes every other check)              │
  beat                                            │   browser worker (Docker)
  Postgres ◀─┐                                    │     Chromium, sandbox on
  Redis    ◀─┤                                    │     takes queue "browser" only
             └─ Tailscale Forwarder ◀── Tailscale (WireGuard, encrypted) ──┘
                 5432, 6379                         no inbound port on the machine
```

- Postgres and Redis stay private: the machine reaches them only through
  Tailscale. Nothing is opened to the internet, on Railway or on AWS.
- The machine runs nothing else. Chromium keeps its sandbox; every page
  request goes through the app's SSRF guard (`scanners/netguard.py`).
- It follows `main` on its own: every 10 minutes it checks whether `main`
  moved **and** CI is green for that commit, then rebuilds.

Time: about one hour. Cost: one `t3.small` (on-demand, plus a 20 GB disk) and
the Tailscale Forwarder service on Railway. Tailscale's free plan is enough.

## Step 1 – Tailscale

1. Create or open the Tailscale account (tailnet) Iceberg will use.
2. *DNS* page: check that **MagicDNS** is on (default for new tailnets).
3. *Settings → Keys → Generate auth key*: **Reusable** on, a description such
   as "mercury-ward forwarder". Keep it for step 2; it is a secret.

Optional, recommended if the tailnet has other machines: limit what the two
new machines may reach (*Access controls*). Add tags to the policy and give
each auth key its tag:

```json
{
  "tagOwners": {
    "tag:mw-forwarder": ["autogroup:admin"],
    "tag:mw-browser":   ["autogroup:admin"]
  },
  "grants": [
    {"src": ["tag:mw-browser"], "dst": ["tag:mw-forwarder"], "ip": ["tcp:5432", "tcp:6379"]}
  ],
  "ssh": [
    {"action": "check", "src": ["autogroup:admin"], "dst": ["tag:mw-browser"], "users": ["ubuntu", "root"]}
  ]
}
```

Merge this with the existing policy; do not replace a policy other machines
depend on.

## Step 2 – Tailscale Forwarder on Railway

Railway's guide: <https://railway.com/guides/set-up-a-tailscale-forwarder>.

1. In the Mercury Ward project, same environment as Postgres and Redis:
   **Create → Template → "Tailscale Forwarder"**.
2. Variables:

   | Variable | Value |
   | --- | --- |
   | `TS_AUTHKEY` | the reusable key from step 1 (mark it **sealed**) |
   | `CONNECTION_MAPPING_1` | `5432:postgres.railway.internal:5432` |
   | `CONNECTION_MAPPING_2` | `6379:redis.railway.internal:6379` |

   If the database services have other names, use their private names
   (*Settings → Networking* of each service).
3. Deploy. In Tailscale's *Machines* page a machine such as
   `mercury-ward-production-tailscale-forwarder` appears. Note its full
   MagicDNS name (`….<tailnet>.ts.net`): that is `<forwarder>` below.

`postgres.railway.internal` and `redis.railway.internal` resolve only inside
Railway; the EC2 machine always uses the forwarder's name.

## Step 3 – The EC2 machine

AWS console → EC2 → *Launch instance*:

| Setting | Value | Why |
| --- | --- | --- |
| Region | `eu-west-2` (London) | close to the sites checked; any region works |
| AMI | Ubuntu Server 24.04 LTS, **64-bit (x86)** | Chrome for Testing has no Linux arm64 build: no Graviton (`t4g`) |
| Instance type | `t3.small` (2 vCPU, 2 GB) | one page at a time |
| Storage | 20 GB gp3, encrypted | image builds |
| Security group | **no inbound rule** (see note); outbound: all | reaching websites and Tailscale |
| IAM instance profile | **none** | nothing on the machine needs AWS access |
| Metadata (Advanced details) | IMDSv2 **required**, hop limit **1** | no instance credentials for a page to reach |

Note on access: for the first login you need SSH once. Either use *EC2
Instance Connect* from the console, or add a temporary inbound rule
"SSH from My IP" and **delete it** after step 4.3, when Tailscale SSH works.

## Step 4 – Install

On the machine (first login as `ubuntu`):

1. Clone and install Docker, Tailscale and the update timer:

   ```bash
   sudo git clone https://github.com/yemrealtanay/mercury-ward.git /opt/mercury-ward
   sudo sh /opt/mercury-ward/deploy/browser-worker/install.sh
   ```

2. Join the tailnet with Tailscale SSH (opens a login link; use a key tagged
   `tag:mw-browser` instead if you set up tags):

   ```bash
   sudo tailscale up --ssh --hostname mercury-ward-browser
   ```

3. From your own computer (in the same tailnet) check that
   `ssh ubuntu@mercury-ward-browser` works. Then remove the temporary SSH
   rule from the security group. From now on the machine has no open port.

4. Check that the forwarder answers (replace `<forwarder>`):

   ```bash
   nc -zv <forwarder> 5432 && nc -zv <forwarder> 6379
   ```

## Step 5 – Configure and start

1. Create the settings file:

   ```bash
   cd /opt/mercury-ward/deploy/browser-worker
   sudo cp browser-worker.env.example .env
   sudo chmod 600 .env
   sudo nano .env
   ```

   - `SECRET_KEY`: the same value as the Railway services.
   - `ALLOWED_HOSTS`, `WEB_CSRF_TRUSTED_ORIGINS`: as on Railway.
   - `DATABASE_URL`, `REDIS_URL`: the Railway passwords (Postgres and Redis
     *Variables* tab) with `<forwarder>` as the host, ports 5432 and 6379.

   These are secrets: type them on the machine, never send them in chat or
   e-mail.

2. Build and start (the first build takes several minutes), then switch on the
   timer that follows `main`:

   ```bash
   sudo sh /opt/mercury-ward/deploy/browser-worker/update.sh --force
   sudo systemctl start mw-browser-update.timer
   ```

3. Check the log. It must end with `browser@<machine hostname> ready.` and
   list the queue `browser`:

   ```bash
   cd /opt/mercury-ward/deploy/browser-worker && sudo docker compose logs --tail 50
   ```

## Step 6 – Switch the browser checks on

1. Railway → project *Shared Variables*: add `BROWSER_SCANS=queue` and
   reference it from **web, worker and beat** (`${{shared.BROWSER_SCANS}}`).
   Deploy the staged changes.
2. `https://app.mercuryward.co.uk/ops/client-ip/` (staff,
   `DIAG_CLIENT_IP_ENABLED=True`): *Browser checks* says
   `queue (browser, separate browser worker)` and *Celery workers* says
   `2 answered`.
3. On a domain you may check (for example `mercuryward.co.uk`) run
   *Trackers before consent*, *Cookie banner check* and *Visitor data shared
   with other companies*. Each must end as *Done*, with checks listed under
   "What was checked".

## Later

- **Updates:** nothing to do. `mw-browser-update.timer` rebuilds after every
  green commit on `main`. Check with `systemctl list-timers mw-browser-update`
  and `journalctl -u mw-browser-update --since today`.
- **Switch off:** set `BROWSER_SCANS=off` on Railway (or delete it), deploy,
  then `sudo docker compose down` on the machine. Browser checks still queued
  are marked failed by the housekeeping after `SCAN_STUCK_QUEUED_MINUTES`.
- **Machine down:** browser checks wait in the queue and are marked failed
  after `SCAN_STUCK_QUEUED_MINUTES` (60 by default); every other check is not
  affected.
- **Rotate a secret:** change it on Railway and in `.env`, then
  `sudo docker compose up -d` in `/opt/mercury-ward/deploy/browser-worker`.

## Sources

- Railway, Tailscale Forwarder (read 2026-12-01): <https://railway.com/guides/set-up-a-tailscale-forwarder>
- Tailscale, Linux install from the apt repository: <https://tailscale.com/kb/1031/install-linux>
- Tailscale SSH: <https://tailscale.com/kb/1193/tailscale-ssh>
- AWS, instance metadata options (IMDSv2, hop limit): <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html>
