# Consent banner data (privacy-consent scanner)

Read by `scanners/consent_data.py` (schemas in its docstring) and used by the
passive `privacy-consent` scanner to find cookie banners and the buttons it
may click. **Local data**: nothing is fetched to recognise a banner.

- `cmps.json`: consent management platforms. Per tool: the hosts its script
  is served from (to name the tool), the banner containers and the
  `reject` / `accept` / `settings` / `save` button selectors of its default
  banner. **Seed data** (`"seed_data": true`): written by hand from each
  vendor's own developer documentation and default banner markup (`source`
  per entry). Vendors change their markup; check the selectors against the
  current documentation before release. When a selector no longer matches,
  the English labels below are the fallback.
- `button_texts.json`: English button labels per role and the
  `banner_keywords` a banner-like container must contain. A label matches
  only if it is **equal** after normalisation (lower case, single spaces,
  punctuation at both ends removed); "reject all shoes" does not match
  "reject all". Each label belongs to one role only.

Rules for changes:

- Only selectors for consent buttons. The scanner clicks what these files
  call a consent button, so never add a selector or label that could match
  something else ("submit", "continue shopping", "buy", "sign in").
- Selectors: simple CSS only (ids, classes, attribute selectors,
  combinators); the loader refuses anything else.
- Labels: write them already normalised; add a test in
  `tests/test_scanner_privacy_consent.py` when adding a tricky one.

No data was copied from third-party lists (e.g. browser-extension filter
lists); the selectors are facts about each vendor's documented banner.
