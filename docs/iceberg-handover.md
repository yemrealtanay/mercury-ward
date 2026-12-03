# Iceberg'in canlıya almadan önce yapması gerekenler

What Iceberg does to run Mercury Ward in production. Tick each box when it is
done. The step-by-step guide for the hosting part is
[docs/deploy-railway.md](deploy-railway.md); this list links to it and adds the
legal and decision items that are not part of the deployment itself.

Status: Mercury Ward runs on Railway and is live at `https://app.mercuryward.co.uk`
(the main address, decided by the mentor; `www.mercuryward.co.uk` is redirected
to it by DNS, see section 3).
The repository Iceberg deploys is `yemrealtanay/mercury-ward`. Our team pushes
its tested `main` there as `develop`; Iceberg moves `develop` to `main`.

## 1. Railway

- [x] **web**, **worker** and **beat** services from one image
  ([Step 6 – The three services](deploy-railway.md#step-6--the-three-services)).
  — *Who: Iceberg*
- [x] Postgres and Redis ([Step 3](deploy-railway.md#step-3--add-postgres-and-redis)).
  — *Who: Iceberg*
- [x] Automatic deploys from GitHub (`yemrealtanay/mercury-ward`)
  ([Step 1](deploy-railway.md#step-1--connect-the-repository)). — *Who: Iceberg*
- [x] CI on GitHub Actions and **Wait for CI**, so nothing deploys before the
  tests pass ([Step 2](deploy-railway.md#step-2--turn-on-wait-for-ci)).
  — *Who: Iceberg*
- [ ] Browser worker: a separate service for the three browser checks
  (`BROWSER_SCANS`, [Browser checks](deploy-railway.md#browser-checks-optional-separate-server)).
  **Being looked into by the mentor (hoca araştırıyor).** — *Who: Iceberg*
- [ ] Every value that `railway.json` sets is also entered in the service
  settings (Railway stops reading `railway.json` on 2027-01-01). — *Who: Iceberg*

## 2. Environment variables

Full table: [Step 5 – Variables](deploy-railway.md#step-5--variables).
Secrets are entered as **sealed** variables and never committed.

- [x] SendGrid: enter `SENDGRID_API_KEY` in the Railway dashboard for the web
  and worker services (the key is not shared with anyone). For `MAIL_FROM`, use
  the verified sender address already used by V1. — *Who: Iceberg*
- [ ] `PUBLIC_PRIVACY_CONTACT_EMAIL`: the contact address shown on `/privacy/`.
  — *Who: Iceberg*
- [ ] `PUBLIC_LEADS_NOTIFY_EMAIL`: where the short notice about a new lead
  goes (optional; unset means no notice). — *Who: Iceberg*
- [ ] `PUBLIC_SITE_URL`: the live address the public check's e-mails link to
  (never a `….up.railway.app` name). — *Who: Iceberg*
- [ ] `DJANGO_SUPERUSER_USERNAME`, `DJANGO_SUPERUSER_PASSWORD` (sealed),
  `DJANGO_SUPERUSER_EMAIL` for the first staff account; delete all three after
  the first login ([Step 9](deploy-railway.md#step-9--first-checks-from-the-website)).
  — *Who: Iceberg*

## 3. DNS

- [ ] **CNAME** and **TXT** records for the live domain as Railway shows them
  ([Step 7](deploy-railway.md#step-7--domain-appmercurywardcouk)). — *Who: Iceberg*
- [ ] `www.mercuryward.co.uk` is redirected to `app.mercuryward.co.uk` by DNS
  (at the DNS provider); the app itself answers only on `app.mercuryward.co.uk`.
  — *Who: Iceberg*

## 4. Legal review

- [ ] The `/privacy/` text (who we are, what we keep, how long, rights, ICO).
  — *Who: Iceberg*
- [ ] Retention periods approved: **7 days** for public check requests that were
  never confirmed, **90 days** for scans, reports and confirmed requests,
  **365 days** for leads after their consent. — *Who: Iceberg*
- [ ] The consent texts of the public check form. They are versioned in
  `apps/public/forms.py` as `CONSENT_VERSION`; any change to the wording needs
  a new version. — *Who: Iceberg*
- [ ] PECR: contacting leads (people who ticked the contact box) by e-mail or
  phone is allowed only as the consent text says. — *Who: Iceberg*
- [ ] Data processing agreements with **SendGrid** and **Railway**. — *Who: Iceberg*
- [ ] ICO registration (data protection fee) for the business that runs the
  service. — *Who: Iceberg*

## 5. Decisions

- [ ] How long leads are kept (today 365 days, `PUBLIC_LEAD_RETENTION_DAYS`).
  — *Who: Iceberg*
- [ ] The scope list: which checks the service runs and on which targets
  (template list for the mentor in [docs/scanners.md](scanners.md)).
  — *Who: Iceberg*
- [ ] A test of domain ownership verification with a real TXT record
  (`_mercuryward.<hostname>`, value `mw-verify=<token>`) on a domain Iceberg
  controls. — *Who: Iceberg*
- [ ] The final delivery date. — *Who: Iceberg*

## 6. After going live

- [ ] Measure the client address with `/ops/client-ip/`
  (`DIAG_CLIENT_IP_ENABLED`), then set `WEB_TRUSTED_PROXY_HOPS` if needed and
  switch the page off again
  ([Step 10](deploy-railway.md#step-10--client-address-then-switch-the-check-page-off)).
  — *Who: Iceberg*

## For information

- The list of first names and surnames used by the `privacy-names` check is
  seed data. Before release it is replaced with a list based on ONS data
  (Open Government Licence). **This is our task, not Iceberg's**; nothing to do
  here.
