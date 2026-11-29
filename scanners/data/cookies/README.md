# Session cookie names (cookie-flags scanner)

`session_cookies.json` lists cookie names that usually hold a login or
session identifier, with the framework that uses them. The passive
`cookie-flags` scanner reports such a cookie without `HttpOnly`
(`cookie-flags.session-cookie-without-httponly`).

- `pattern`: an exact name, `<prefix>*` or `*<suffix>`; matching ignores case.
- `framework`: where the name comes from (the framework's own
  documentation of its default session cookie).

Keep the list to names that are specific to sessions. Generic names that
many sites use for other things (`id`, `token`, `user`) cause false findings.
A broken file fails the scan before any request (`CookieDataError`).
