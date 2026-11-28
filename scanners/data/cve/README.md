# Known-vulnerability data (software-versions scanner)

`cve-data.json` is read by `scanners/cve_data.py` (schema in its docstring) and
used by the passive `software-versions` scanner. It is **local data**: the
scanner never fetches anything to match versions, and the target or the
software found on it is never sent to an outside service.

**The file in the repository is seed data** (`"seed_data": true`): a small,
hand-picked set of real CVEs per product, copied by hand from the NVD entries
(affected ranges, CVSS base score) and the CISA KEV catalogue, plus
end-of-life branches from the vendors' own announcements. It is a sample, not
complete coverage; while it is installed every scan says so in
`checks_skipped` (`known-vulnerabilities:complete-data`).

Refresh it (maintainer only, needs internet; never run by the scanner or the
worker):

```powershell
docker compose exec -T -e NVD_API_KEY=<optional key> web python manage.py update_cve_data
```

The command fetches NVD API 2.0 data for the CPEs in
`scanners.software_versions.PRODUCTS` only, plus the CISA KEV catalogue,
validates the result with the same loader and replaces this file. The
`unsupported_branches` lists are hand-maintained and kept as they are.

Data sources and terms:

- NVD (NIST): US government work, not subject to copyright in the US. "This
  product uses data from the NVD API but is not endorsed or certified by the
  NVD."
- CISA Known Exploited Vulnerabilities Catalog: CC0 1.0.
