# Encoded trailing-whitespace paths serve pages without CSP or Permissions-Policy

Status: fixed on the live site on Dec 17, 2026. The Cloudflare Worker
`cloudflare/trim-trailing-whitespace-worker.mjs` is deployed on the routes `verichar.net/*` and
`www.verichar.net/*`, and the Cloudflare proxy is on for `verichar.net` and `www.verichar.net`
(`api.verichar.net` stays DNS only). The record below describes the gap as it was before that.
Checked against live `https://verichar.net` on Thu Dec 17, 2026, about 8:05-8:15 PM CT, and
rechecked about 8:29-8:45 PM CT, with `main`
including PR #60 (`fix/404-csp-headers`). Local base: `origin/main` `78afd73`.

## What happens

`https://verichar.net/charity.html%20` returns HTTP 200 with the full `charity.html` body, but the
response has no `Content-Security-Policy` and no `Permissions-Policy` header. The `/*` headers
(HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`) are still present.

The observed behavior is that the static site finds the file after ignoring trailing
whitespace in the requested path, while header rules are matched against the requested path as
written. `/charity.html%20` therefore finds
`charity.html` yet matches none of the rules for `/charity`, `/charity.html` or `/charity/*`.

Live results (curl `--path-as-is`):

| Request | Status | Body | CSP header | Permissions-Policy |
| --- | --- | --- | --- | --- |
| `/charity.html` | 200 | charity.html | yes | yes (`camera=(self), geolocation=(self)`) |
| `/charity` | 200 | charity.html | yes | yes |
| `/charity/` | 200 | charity.html | yes | yes |
| `/charity.html?x=1` | 200 | charity.html | yes | yes |
| `/charity%2F` | 200 | charity.html | yes | yes |
| `/charity/%20` | 200 | charity.html | yes | yes (covered by `/charity/*`) |
| `/charity.html%20` | 200 | charity.html | **no** | **no** |
| `/charity.html%20%20`, `%09`, `%09%20`, `%0a`, `%0d`, `%0b`, `%0c`, `%C2%A0`, `%E3%80%80` | 200 | charity.html | **no** | **no** |
| `/charity.html%20?x=1` | 200 | charity.html | **no** | **no** |
| `/vendor.html%20` | 200 | vendor.html | **no** | **no** |
| `/index.html%20`, `/%20`, `/%09` | 200 | index.html | **no** | **no** |
| `/account.html%20`, `/donate.html%20`, `/how-it-works.html%20`, `/enterprise.html%20`, `/clinician.html%20`, `/review.html%20`, `/privacy.html%20`, `/terms.html%20`, `/hurdles.html%20`, `/verichar-whitepaper.html%20` | 200 | that page | **no** | **no** |
| `/charity.html.`, `/charity.html%2e`, `/charity.html%2ehtml`, `/charity.html/`, `/charity.html%2F`, `/charity.html%3F`, `/charity.html+`, `/charity.html%2b`, `/charity.html%2520`, `/charity.html%EF%BB%BF`, `/charity.html%7f`, `/Charity.html`, `/charity%20`, `/%20charity.html` | 404 | 404.html | no header, but 404.html has a CSP `<meta>` tag | no |
| `/charity.html%00` | 400 | Cloudflare error | n/a | n/a |
| `/charity.html%1f`, `%85` | 200 | empty body, no content-type, no `/*` headers | no | no |
| `/charity.html%C2%85`, `%E1%9A%80`, `%E2%80%80`-`%E2%80%8A`, `%E2%80%A8`, `%E2%80%A9`, `%E2%80%AF`, `%E2%81%9F` | 200 | charity.html | **no** | **no** |
| `/charity/%0a`, `/charity/index.html%0a` (and the same for other `/page/` directories) | 200 | charity.html | **no** | **no** |
| `/index`, `/index/`, `/verichar-whitepaper`, `/verichar-whitepaper/` | 200 | that page | **no** | **no** |
| `/404`, `/404.html` | 200 | 404.html | yes (PR #60) | yes |
| `/__audit-404-check__` and other unknown paths | 404 | 404.html | no header, but 404.html has a CSP `<meta>` tag | no |

So the gap covers every published page when the request ends in encoded whitespace, including the
home page at `/%20`. Directory-style URLs such as `/charity/%20` are already covered by the
`/page/*` rules, except when the trailing whitespace includes a line feed (`%0a`):
`/charity/%0a` and `/charity/index.html%0a` are served without CSP or Permissions-Policy.

Side effect: path-specific `X-Robots-Tag: noindex` rules (`/review`, `/account`, `/how-it-works`,
`/clinician`) are also skipped on these variants. Those pages still carry
`<meta name="robots" content="noindex...">`, so they stay noindex.

## Impact

- No page except `404.html` has a CSP `<meta>` tag, so the affected responses run with no CSP at
  all: no hash-based `script-src`, no `object-src 'none'`, no `base-uri` or `form-action` limits.
- A `<meta>` CSP cannot enforce `frame-ancestors`. Framing is still blocked here because
  `X-Frame-Options: DENY` is set on `/*` and is present on these responses.
- Without `Permissions-Policy`, the browser defaults apply, so the locked-down pages lose their
  camera/microphone/geolocation lockdown on these URLs.
- Exploitation needs a separate injection flaw, and a victim has to be sent the odd URL. The pages
  are the same static files, so this is a missing defense-in-depth layer, not a direct compromise.

## Why render.yaml cannot close it reliably

- Header rules are exact paths or globs. Enumerating suffixes does not work: the set of trailing
  whitespace encodings is open-ended (space, tab, CR, LF, VT, FF, NBSP, ideographic space, and
  repeats such as `%20%20` or `%09%20`), and it is unverified whether Render matches a rule path
  that contains percent-escapes or literal whitespace.
- A prefix glob such as `/charity.html*` would overlap the existing exact `/charity.html` rule.
  Render does not document how two matching rules for the same header combine, so the overlap
  could replace the page's own policy. It also would not cover the home page at `/%20`.
- Only a `/*` rule would match every variant, including `/%20`. A `/*` CSP or
  Permissions-Policy would overlap every per-page rule, and if it won, it would replace per-page
  script hashes or strip `camera=(self)` and `geolocation=(self)` from `/charity` and `/vendor`.
  That is why the generated rules deliberately never overlap (see the comments in `render.yaml`
  and `backend/scripts/update-page-security.js`).
- `render.yaml`, `render-static.yaml`, the generator and the pages are therefore unchanged.

## Why Render redirects cannot close it (rechecked)

Render's documentation for static-site redirects and rewrites
(https://render.com/docs/redirects-rewrites) says: "Render does not apply redirect or rewrite rules
to a path if a resource exists at that path. Instead, Render simply serves the resource at that
path." It also says redirect rules cannot be applied to the domain root. The affected requests do
resolve to a resource: `/charity.html%20` returns the `charity.html` body with HTTP 200. So a
redirect rule for that path, even if one could be written, would be skipped and the page would be
served as it is now. Render does not document matching of percent-encoded paths, and its wildcards
match "any string starting at that position", not "ends with". A rewrite would not help either: it
serves other content at the original path, the original path is what the header rules see, and it
is skipped when a resource exists. `render.yaml` and `render-static.yaml` are therefore unchanged.

## Fix: Cloudflare Worker (deployed)

Cloudflare sits in front of verichar.net (`server: cloudflare`), so a Worker there sees each
request before Render does. `www.verichar.net` 301-redirects to `verichar.net` and keeps the path,
including `%20`, so the apex is where the gap is reached.

Files:

- `cloudflare/trim-trailing-whitespace-worker.mjs`: the Worker.
- `cloudflare/wrangler.toml`: routes `verichar.net/*` and `www.verichar.net/*`.
- `backend/tests/encodedWhitespaceRedirect_test.js`: runs the Worker locally with a stubbed origin.

What it does, for `GET` and `HEAD` only:

1. Looks at the raw, still percent-encoded path (`new URL(request.url).pathname`).
2. Removes every percent-encoded Unicode whitespace sequence at the very end: `%09`, `%0A`, `%0B`,
   `%0C`, `%0D`, `%20`, `%C2%85`, `%C2%A0`, `%E1%9A%80`, `%E2%80%80` to `%E2%80%8A`, `%E2%80%A8`,
   `%E2%80%A9`, `%E2%80%AF`, `%E2%81%9F`, `%E3%80%80`, in any combination and any number, hex case
   ignored.
3. If anything was removed, answers `308` with an absolute `Location` on the request's own origin,
   the trimmed path copied verbatim (nothing is decoded or re-encoded) and the query string kept
   byte for byte. `Cache-Control: no-store` keeps browsers and caches from pinning the redirect.
4. Otherwise passes the request to the origin unchanged. Other methods (POST, etc.) always pass
   through.

Safety properties, covered by the tests:

- **No loop.** The target never ends in encoded whitespace, so the follow-up request passes through.
- **No open redirect.** The `Location` is always absolute on the request's own origin, and leading
  `//` is collapsed to `/`, so `//evil.example%20` goes to `https://verichar.net/evil.example`.
  Backslashes are turned into `/` by URL parsing before this step, and encoded slashes stay encoded.
- **Canonical URLs unchanged.** A path that does not end in encoded whitespace is never redirected.
- **Encoded slashes kept.** `/charity.html%2F%20` goes to `/charity.html%2F`, not `/charity.html/`.
- **Not matched:** leading whitespace (`/%20charity.html`), whitespace before the extension
  (`/charity%20.html`), double encoding (`%2520`), `+`, `%2B`, trailing dots, BOM, zero-width space,
  and `%7F`.

Because the browser then requests the canonical URL, Render applies that page's existing header
rules unchanged. Both `Content-Security-Policy` and `Permissions-Policy` are restored, including
`camera=(self), geolocation=(self)` on `/charity` and `/vendor`, and the path-specific
`X-Robots-Tag` rules apply again. No `/*` CSP or Permissions-Policy is added, and `render.yaml`,
`render-static.yaml`, the generator and the pages are unchanged. Side effect: a URL that ends in
encoded whitespace and is a 404 today (for example `/charity%20`) becomes a redirect to the trimmed
path (`/charity`), which is then served with its normal headers or as the normal 404.

A Cloudflare redirect rule could do the same thing only with a regular expression on the raw path,
and Cloudflare lists regex support for Single Redirects on Business and Enterprise plans only.
Matching on `url_decode(http.request.uri.path)` would also treat `+` as a space and decode `%2F`.
The Worker needs no regex plan feature and is tested here, so it is the prepared fix.

### `%1f` and `%85`

`/charity.html%1f` and `/charity.html%85` return HTTP 200 with an empty body, no `Content-Type` and
none of the `/*` headers. The same happens for the raw bytes `%1C`-`%1E` and `%80`-`%A0`. No page
and no script is served, so there is no document for a missing CSP to weaken, and a missing HSTS
header on an empty response does not undo HSTS the browser already stored for the host. The Worker
leaves these unchanged. If a raw `%1F` is combined with real whitespace (`%20%1F`), the response is
still empty. This is a separate oddity, not part of the CSP gap.

### Separate gap found while checking (not fixed here)

`/index`, `/index/`, `/verichar-whitepaper` and `/verichar-whitepaper/` return HTTP 200 with the
home page or white paper body but no CSP and no Permissions-Policy. They do not involve whitespace:
`render.yaml` has header rules for `/`, `/index.html` and `/verichar-whitepaper.html`, but not for
these aliases. The Worker does not change them. The fix would be exact header rules for those four
paths in `render.yaml` and `render-static.yaml`, copying the matching page's existing values. That
is left for a separate review.

Update, Dec 17, 2026: branch `fix/alias-path-security-headers` adds those exact rules for
`/index`, `/index/`, `/verichar-whitepaper` and `/verichar-whitepaper/`, generated by
`backend/scripts/update-page-security.js` with the same values as `/index.html` and
`/verichar-whitepaper.html`, in both `render.yaml` and `render-static.yaml`. They take effect
only after that change is merged and the static site is deployed. A live check of every
published page's extensionless, trailing-slash and `/page/index` forms found no other alias
that serves a page without these headers. This does not change the encoded trailing-whitespace
gap above, which still needs the Worker.

### Live result after deployment, Dec 17, 2026

The Worker was deployed and its routes attached on Dec 17, 2026. At first the routes had no
effect because the DNS records for `verichar.net` and `www.verichar.net` were DNS only, so
requests did not pass through this Cloudflare account. After the proxy was turned on for those
two records, a live check at 9:26 PM CT showed `/charity.html%20`, `/vendor.html%20`, `/%20`,
`/charity.html%09`, `/index.html%20` and `/donate.html%C2%A0` each answering 308 to the path
without the trailing whitespace. The page reached by following the redirect carried
`Content-Security-Policy` and `Permissions-Policy`.

PR #66 added Render header rules for `/index`, `/index/`, `/verichar-whitepaper` and
`/verichar-whitepaper/`, and that commit was deployed to the static site at 9:23 PM CT.
Afterward `/index` and `/verichar-whitepaper` had both headers, but `/index/` and
`/verichar-whitepaper/` still returned HTTP 200 without either header. HTML 404 responses for
missing paths, such as `/does-not-exist-xyz` and `/charity.html/`, also lacked both headers.

The deployed Worker was then updated to add `Content-Security-Policy` and `Permissions-Policy`
to those HTML responses when Render returns them without the headers:

- `/index/` gets the same policy as `/index`.
- `/verichar-whitepaper/` gets the same policy as `/verichar-whitepaper`.
- HTML responses with status 404 get the same policy as `/404.html`.

Responses that already have the headers are unchanged, and non-HTML responses are unchanged.
A live check at 9:31 PM CT showed both headers on `/index/`, `/verichar-whitepaper/`,
`/does-not-exist-xyz`, `/charity.html/`, `/donate.html/`, `/index.html/`,
`/verichar-whitepaper.html/`, `/404.html/`, `/account.html/`, `/assets/` and `/manifest.json`.

## Partial in-repo mitigation (not applied)

Adding a CSP `<meta>` tag to each page, the way `404.html` already does, would restore the CSP
on these responses whatever the URL. It cannot enforce `frame-ancestors` (X-Frame-Options covers
framing) and it cannot set `Permissions-Policy`. It was left out because it changes every page
and does not close the Permissions-Policy half of the gap.
