# Known-vulnerability data (software-versions scanner)

`cve-data.json` is read by `scanners/cve_data.py` (schema in its docstring) and
used by the passive `software-versions` scanner. It is **local data**: the
scanner never fetches anything to match versions, and the target or the
software found on it is never sent to an outside service.

The file in the repository is a full `update_cve_data` export (`"seed_data":
false`): every NVD CVE with a usable version range for the CPEs in
`scanners.software_versions.PRODUCTS`, with KEV flags, plus end-of-life
branches from the vendors' own announcements. Its date is in `generated_at`;
refresh it before every release. While seed data is installed (an older
hand-made file, or a partial refresh with `--product` of such a file) every
scan says so in `checks_skipped` (`known-vulnerabilities:complete-data`).

Not matched on purpose: CVEs NVD files under a product CPE that are not in
the part the scanner sees (for IIS: the FTP and SMTP services). They are listed
with the reason in `EXCLUDED_CVES` in the command. CVEs whose NVD entry has no
usable version range (every version, or unreadable versions) are left out;
the command logs how many per CPE.

Refresh it (maintainer only, needs internet; never run by the scanner or the
worker):

```powershell
docker compose exec -T -e NVD_API_KEY=<optional key> web python manage.py update_cve_data
```

The command fetches NVD API 2.0 data for the CPEs in
`scanners.software_versions.PRODUCTS` only, plus the CISA KEV catalogue,
validates the result with the same loader and replaces this file. The
`unsupported_branches` lists are hand-maintained and kept as they are: check
each date against the vendor page in its `source` field before a release. A
branch is reported as soon as it is listed (there is no date check), so only
add a branch once its end-of-life date has passed.

Data sources and terms:

- NVD (NIST): US government work, not subject to copyright in the US. "This
  product uses data from the NVD API but is not endorsed or certified by the
  NVD."
- CISA Known Exploited Vulnerabilities Catalog: CC0 1.0.
