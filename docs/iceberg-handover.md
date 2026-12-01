# Iceberg'in canlıya almadan önce yapması gerekenler

What Iceberg does before Mercury Ward goes live at `https://app.mercuryward.co.uk`.
Tick each box when it is done. The step-by-step guide for the hosting part is
[docs/deploy-railway.md](deploy-railway.md); this list links to it and adds the
legal and decision items that are not part of the deployment itself.

The repository Iceberg deploys is `yemrealtanay/mercury-ward`. Our team pushes
its tested `main` there as `develop`; Iceberg moves `develop` to `main`.

## 1. Railway

- [ ] **web**, **worker** and **beat** services from one image, set up as in
  [Step 6 – The three services](deploy-railway.md#step-6--the-three-services).
  Exactly one beat. — *Who: Iceberg*
- [ ] GitHub connection to `yemrealtanay/mercury-ward`, branch `main`
  ([Step 1](deploy-railway.md#step-1--connect-the-repository)). — *Who: Iceberg*
- [ ] **Wait for CI** switched on for web, worker and beat
  ([Step 2](deploy-railway.md#step-2--turn-on-wait-for-ci)), so nothing deploys
  before the tests pass. — *Who: Iceberg*
- [ ] Postgres and Redis added ([Step 3](deploy-railway.md#step-3--add-postgres-and-redis)).
  — *Who: Iceberg*
- [ ] Every value that `railway.json` sets is also entered in the service
  settings (Railway stops reading `railway.json` on 2027-01-01). — *Who: Iceberg*

## 2. Environment variables

Full table: [Step 5 – Variables](deploy-railway.md#step-5--variables).
Secrets are entered as **sealed** variables and never committed.

- [ ] `SENDGRID_API_KEY` (sealed). — *Who: Iceberg*
- [ ] `MAIL_FROM`: a **verified sender** in SendGrid, for example
  `Mercury Ward <no-reply@mercuryward.co.uk>`. — *Who: Iceberg*
- [ ] `PUBLIC_SITE_URL=https://app.mercuryward.co.uk` (never a `….up.railway.app`
  name). — *Who: Iceberg*
- [ ] `PUBLIC_PRIVACY_CONTACT_EMAIL`: the contact address shown on `/privacy/`.
  — *Who: Iceberg*
- [ ] `PUBLIC_LEADS_NOTIFY_EMAIL` (optional): where the short notice about a new
  lead goes. — *Who: Iceberg*
- [ ] `DJANGO_SUPERUSER_USERNAME`, `DJANGO_SUPERUSER_PASSWORD` (sealed),
  `DJANGO_SUPERUSER_EMAIL` for the first staff account; delete all three after
  the first login ([Step 9](deploy-railway.md#step-9--first-checks-from-the-website)).
  — *Who: Iceberg*

## 3. DNS

- [ ] **CNAME** record for `app.mercuryward.co.uk` as Railway shows it.
  — *Who: Iceberg*
- [ ] **TXT** record Railway asks for to verify the domain. Railway needs both
  records ([Step 7](deploy-railway.md#step-7--domain-appmercurywardcouk)).
  — *Who: Iceberg*

## 4. Legal review

- [ ] The `/privacy/` text (who we are, what we keep, how long, rights, ICO).
  — *Who: Iceberg*
- [ ] The consent texts of the public check form. They are versioned in
  `apps/public/forms.py` as `CONSENT_VERSION`; any change to the wording needs
  a new version. — *Who: Iceberg*
- [ ] PECR: contacting leads (people who ticked the contact box) by e-mail or
  phone is allowed only as the consent text says. — *Who: Iceberg*
- [ ] Data processing agreements with **SendGrid** and **Railway**. — *Who: Iceberg*
- [ ] ICO registration (data protection fee) for the business that runs the
  service. — *Who: Iceberg*
- [ ] Retention periods approved: **7 days** for public check requests that were
  never confirmed, **90 days** for scans, reports and confirmed requests,
  **365 days** for leads after their consent. — *Who: Iceberg*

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
