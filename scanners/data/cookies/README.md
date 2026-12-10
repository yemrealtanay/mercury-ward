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

Sources checked on 2026-12-10 (each framework's own documentation): Django
settings (`SESSION_COOKIE_NAME`), Spring Session (`DefaultCookieSerializer`,
default `SESSION`), ASP.NET Core Identity, NextAuth.js options, TYPO3
`TYPO3_CONF_VARS` (`FE`/`BE` `cookieName`), Craft CMS "How does Craft use
cookies?", WordPress "Cookies" handbook page, WooCommerce "WooCommerce
cookies", Shopify "Cookie policy" (storefront cookies; `_secure_session_id`
is kept for older storefronts, newer ones keep the session in
`_shopify_essential`).

# Strictly necessary cookies (privacy-trackers scanner)

`necessary_cookies.json` lists cookies that a website's hosting, security or
shop platform sets so the site can work: bot protection and rate limiting
(Cloudflare), load balancing (Cloudflare, AWS, Azure App Service), CSRF
tokens and shop carts. The `privacy-trackers` scanner never counts them as
unknown third-party cookies (`privacy-trackers.unknown-third-party-cookies`),
marks them `necessary` in its cookie list and reports their number
(`necessary_cookie_count`); the business report then says how many of the
cookies are "needed for the website to work". Login and session names from
`session_cookies.json` count as necessary too (own domain only). A name in
the tracker catalogue always wins.

- `pattern`: as above (exact, `<prefix>*`, `*<suffix>`; case ignored).
- `provider`, `purpose` (`security`, `load balancing`, `shopping cart`,
  `website function`, `login`).
- `source`: the provider's own documentation page. Never copy from
  third-party cookie databases.
- `first_party_only` (optional, default `false`): `true` for generic names
  (`cart`, `cart_currency`, `localization`), in the sense of the "generic
  names" rule above. Such a cookie counts as necessary only on the site's own
  domain; the same name from a third-party domain stays an unknown
  third-party cookie.

Why: a generic name says nothing about who set it or why. On the site's own
domain `cart` is the shop's cart; on another company's domain it can hold
anything, including a tracking ID, and marking it necessary would show
something as clean that was not checked. For the same reason the login and
session names of `session_cookies.json` (`session`, `frontend`, `*_session`
...) count as necessary only on the site's own domain. Provider-specific
names (Cloudflare, AWS, Azure) count on any domain, because those services
set them on third-party domains too (for example an embedded service behind
Cloudflare).

Add a name only when the provider documents it as strictly necessary. A
broken file fails the scan before the page is loaded.
