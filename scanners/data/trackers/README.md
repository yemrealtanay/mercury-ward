# Tracker catalogue (privacy-trackers scanner)

`trackers.json` is read by `scanners/tracker_data.py` (schema and matching
rules in its docstring) and used by the passive `privacy-trackers` scanner. It
is **local data**: the scanner never asks an outside service to classify a
request or cookie.

**The file in the repository is seed data** (`"seed_data": true`): a
hand-written list of common analytics, advertising, session-recording, tag
manager, social and consent-banner tools. While it is installed every scan
says so in `checks_skipped` (`tracker-catalogue:complete-data`), so a tool that
is not on the list is never presented as "no tracker found"; its third-party
cookies are still counted (`privacy-trackers.unknown-third-party-cookies`).

## Sources and licence

Every entry was written by hand from the vendor's **own** documentation
(the `source` URL of each entry: cookie tables, installation guides). Host
names and cookie names are facts about those products, not copied from a
list.

**Not used:** DuckDuckGo Tracker Radar and the Disconnect tracking protection
lists. Both are licensed CC BY-NC-SA (non-commercial), which does not fit
Mercury Ward's MIT licence and commercial use. Do not copy entries, categories
or host lists from them, or from any other list whose licence is unclear.

## Adding or changing an entry

- `id`: lower-case kebab-case, unique.
- `category`: one of `analytics`, `advertising` (also marketing automation
  that identifies visitors), `session_replay`, `tag_manager`, `social`,
  `embedded` (chat widgets and embedded maps: a low "review" finding),
  `other` (consent banners only: listed in metadata, no finding, and named as
  the page's consent tool, so never use it for anything else).
- `match`: `{"host": "<domain>"}` matches that host and its subdomains;
  add `"path": "<glob>"` when one host serves several products
  (`googletagmanager.com` `/gtm.js` vs `/gtag/*`).
- `cookies`: exact names, or a prefix ending in `*`. Only names that are
  distinctive for the product; generic names (`uid`, `MUID`, `sid`) cause
  false matches.
- `source`: the vendor's documentation page (https).

`tests/test_tracker_data.py` loads the file, checks the schema and the
expected vendors, and checks false positives such as
`google-analytics-fan.example`.
