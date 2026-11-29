# Privacy notice words (privacy-notice scanner)

`notice.json` holds the words the passive `privacy-notice` scanner (S4-03)
uses. Everything is lower case English; the file is untrusted input and is
validated before any request (`scanners/privacy_notice.py`,
`NoticeDataError`): fixed keys, 1–50 entries per list, 1–60 characters each.

- `policy_links.privacy` / `policy_links.cookie`: a link on the home page is a
  privacy (or cookie) policy link if its text contains one of `texts` as whole
  words, or its path contains one of `hrefs`. "Privacy & Cookies" counts as
  both.
- `contact_links`: the same for a contact page link.
- `content_signals`: whole words looked for in the visible text of a fetched
  policy page: `personal_data`, `rights`, `regulator` (the ICO) and `cookies`.

These are simple signals, not a legal review. Adding a word makes the check
less strict (more pages count as "found"); keep entries specific. Other
languages are not covered.
