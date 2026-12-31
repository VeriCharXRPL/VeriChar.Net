#!/bin/sh
# Copy only the public site files for the Render static service.
# Excludes backend source, env files, tests, and repo metadata.
# Live URLs stay at the site root: sources live in web/, docs/, and assets/.
set -eu
root="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
dest="$root/site-publish"
web="$root/web"
docs="$root/docs"
assets="$root/assets"
rm -rf "$dest"
mkdir -p "$dest"
cp "$web/index.html" \
  "$web/how-it-works.html" \
  "$web/robots.txt" \
  "$web/sitemap.xml" \
  "$web/llms.txt" \
  "$docs/verichar-whitepaper-v0.9.3.md" \
  "$docs/HURDLES_AND_ANSWERS.md" \
  "$web/verichar-whitepaper.html" \
  "$docs/DONATION_RAILS.md" \
  "$docs/MAINNET_READINESS.md" \
  "$docs/SECURITY_AUDIT_SCOPE.md" \
  "$docs/PRIVACY_DATA_MAP.md" \
  "$docs/ARCHITECTURAL_STATEMENT.md" \
  "$docs/KEY_CEREMONY_PROTOCOL.md" \
  "$docs/INCIDENT_RESPONSE_RUNBOOK.md" \
  "$dest/"
cp -R "$root/assets" "$root/.well-known" "$dest/"
# Favicon, social cards, and the current white paper PDF are stored in assets/ and published
# at the site root, matching the live URLs. They are not also served from /assets/.
rm -f "$dest/assets/favicon.ico" \
  "$dest/assets/og-card-v2.png" \
  "$dest/assets/og-card-v3.png" \
  "$dest/assets/verichar-whitepaper-v0.9.3.pdf"
# The donor release kit runs in the donor's browser (donate.html). One source file serves the
# browser and the backend tests, so what donors run is exactly what CI tests. donate.html pins
# it with Subresource Integrity (sha384); backend/tests/releaseKitPage_test.js checks the hash.
cp "$root/backend/src/releaseKit.js" "$dest/assets/verichar-release-kit.js"
# Post-quantum + XRPL signature primitives (ML-KEM-768, secp256k1, Ed25519; built from pinned
# @noble packages by backend/scripts/build-pq-vendor.js) and the zero-knowledge key vault.
# Pages pin both with SRI; backend/scripts/update-page-security.js keeps the hashes current.
cp "$root/backend/src/vendor/verichar-pq.js" "$dest/assets/verichar-pq.js"
cp "$root/backend/src/keyVault.js" "$dest/assets/verichar-key-vault.js"
# Social cards, current white paper PDF, and favicon are real binaries in assets/.
# v3 is the same artwork recompressed losslessly to under 300 KB. v2 stays published for crawler caches;
# switch og:image / twitter:image URLs to v3 once the head blocks are merged.
cp "$assets/og-card-v2.png" "$dest/og-card-v2.png"
cp "$assets/og-card-v3.png" "$dest/og-card-v3.png"
# Archived drafts (v0.7–v0.9.2) are published again as Markdown so the current paper's links
# to them open the archived text. They are served from archive/whitepapers/, and copies of
# v0.7–v0.9 and of v0.9.1/v0.9.2 also sit at the site-root paths used by earlier links.
# Their PDFs stay unpublished; render.yaml still 301-redirects the old PDF URLs to the
# current PDF (Render only applies a redirect when no file exists at that path).
mkdir -p "$dest/archive/whitepapers"
cp "$root/archive/whitepapers/README.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.7.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.8.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.9.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.9.1.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.9.2.md" \
  "$dest/archive/whitepapers/"
for v in v0.7 v0.8 v0.9 v0.9.1 v0.9.2; do
  cp "$root/archive/whitepapers/verichar-whitepaper-$v.md" "$dest/verichar-whitepaper-$v.md"
done
cp "$assets/verichar-whitepaper-v0.9.3.pdf" "$dest/verichar-whitepaper-v0.9.3.pdf"
# Privacy Policy and Terms of Use: clean URLs /privacy and /terms (directory index),
# plus /privacy.html and /terms.html.
for page in privacy terms; do
  cp "$web/$page.html" "$dest/$page.html"
  mkdir -p "$dest/$page"
  cp "$web/$page.html" "$dest/$page/index.html"
done
# White paper clean URL: /whitepaper (render.yaml redirects it) plus this fallback page at
# /whitepaper/ that sends readers to the canonical /verichar-whitepaper.html.
mkdir -p "$dest/whitepaper"
cat > "$dest/whitepaper/index.html" <<'WPEOF'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>VeriChar white paper</title>
<meta name="robots" content="noindex"><link rel="canonical" href="https://verichar.net/verichar-whitepaper.html">
<meta http-equiv="refresh" content="0; url=/verichar-whitepaper.html"></head>
<body><p>The VeriChar white paper is at <a href="/verichar-whitepaper.html">/verichar-whitepaper.html</a>.</p></body></html>
WPEOF
# Hard Questions, Straight Answers: clean URL /hurdles (directory index) plus /hurdles.html.
cp "$web/hurdles.html" "$dest/hurdles.html"
mkdir -p "$dest/hurdles"
cp "$web/hurdles.html" "$dest/hurdles/index.html"
# Branded 404: Render serves /404.html (status 404) for paths that do not exist.
cp "$web/404.html" "$dest/404.html"
cp "$assets/favicon.ico" "$dest/favicon.ico"
# Enterprise portal: served at /enterprise.html and /enterprise (directory index).
cp "$web/enterprise.html" "$dest/enterprise.html"
mkdir -p "$dest/enterprise"
cp "$web/enterprise.html" "$dest/enterprise/index.html"
# Charity Portal (Testnet): served at /charity.html and /charity (directory index).
cp "$web/charity.html" "$dest/charity.html"
mkdir -p "$dest/charity"
cp "$web/charity.html" "$dest/charity/index.html"
# Vendor proof of delivery (Testnet, noindex): served at /vendor.html and /vendor (directory index).
cp "$web/vendor.html" "$dest/vendor.html"
mkdir -p "$dest/vendor"
cp "$web/vendor.html" "$dest/vendor/index.html"
# Clinician hub (Testnet, noindex): served at /clinician.html and /clinician (directory index).
cp "$web/clinician.html" "$dest/clinician.html"
mkdir -p "$dest/clinician"
cp "$web/clinician.html" "$dest/clinician/index.html"
# Donor giving and "my gifts" (Testnet, noindex): served at /donate.html and /donate (directory index).
cp "$web/donate.html" "$dest/donate.html"
mkdir -p "$dest/donate"
cp "$web/donate.html" "$dest/donate/index.html"
# Account & Privacy Settings (noindex): /account.html and /account (directory index).
cp "$web/account.html" "$dest/account.html"
mkdir -p "$dest/account"
cp "$web/account.html" "$dest/account/index.html"
# Reviewer workspace (noindex, not in the sitemap): /review.html and /review.
cp "$web/review.html" "$dest/review.html"
mkdir -p "$dest/review"
cp "$web/review.html" "$dest/review/index.html"
# VeriPro Job Connector (Testnet): served at /veripro.html and /veripro (directory index).
cp "$root/veripro/veripro.html" "$dest/veripro.html"
mkdir -p "$dest/veripro"
cp "$root/veripro/veripro.html" "$dest/veripro/index.html"
