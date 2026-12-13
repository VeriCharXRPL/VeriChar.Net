#!/bin/sh
# Copy only the public site files for the Render static service.
# Excludes backend source, env files, tests, and repo metadata.
set -eu
root="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
dest="$root/site-publish"
rm -rf "$dest"
mkdir -p "$dest"
cp "$root/index.html" \
  "$root/demo.html" \
  "$root/robots.txt" \
  "$root/sitemap.xml" \
  "$root/llms.txt" \
  "$root/verichar-whitepaper-v0.9.1.md" \
  "$root/verichar-whitepaper-v0.9.2.md" \
  "$root/verichar-whitepaper-v0.9.3.md" \
  "$root/HURDLES_AND_ANSWERS.md" \
  "$root/verichar-whitepaper.html" \
  "$root/DONATION_RAILS.md" \
  "$root/MAINNET_READINESS.md" \
  "$root/SECURITY_AUDIT_SCOPE.md" \
  "$root/PRIVACY_DATA_MAP.md" \
  "$root/LEGAL_AND_AUDIT_BRIEFING.md" \
  "$root/ARCHITECTURAL_STATEMENT.md" \
  "$root/KEY_CEREMONY_PROTOCOL.md" \
  "$root/INCIDENT_RESPONSE_RUNBOOK.md" \
  "$dest/"
cp -R "$root/assets" "$root/.well-known" "$dest/"
# The donor release kit runs in the donor's browser (donate.html). One source file serves the
# browser and the backend tests, so what donors run is exactly what CI tests. donate.html pins
# it with Subresource Integrity (sha384); backend/tests/releaseKitPage_test.js checks the hash.
cp "$root/backend/src/releaseKit.js" "$dest/assets/verichar-release-kit.js"
# Post-quantum + XRPL signature primitives (ML-KEM-768, secp256k1, Ed25519; built from pinned
# @noble packages by backend/scripts/build-pq-vendor.js) and the zero-knowledge key vault.
# Pages pin both with SRI; backend/scripts/update-page-security.js keeps the hashes current.
cp "$root/backend/src/vendor/verichar-pq.js" "$dest/assets/verichar-pq.js"
cp "$root/backend/src/keyVault.js" "$dest/assets/verichar-key-vault.js"
# Social card is stored as base64 text (GitHub MCP file tools accept UTF-8 only)
# and decoded to a binary 1200x630 PNG at publish time.
base64 -d "$root/og-card-v2.png.b64" > "$dest/og-card-v2.png"
# v3 is the same artwork recompressed losslessly to under 300 KB. v2 stays published for crawler caches;
# switch og:image / twitter:image URLs to v3 once the head blocks are merged.
base64 -d "$root/og-card-v3.png.b64" > "$dest/og-card-v3.png"
# White paper PDFs are stored as base64 text (GitHub MCP file tools accept UTF-8 only)
# and decoded at publish time. v0.9.1 and v0.9.2 stay at their original URLs so earlier outreach links keep working.
base64 -d "$root/verichar-whitepaper-v0.9.3.pdf.b64" > "$dest/verichar-whitepaper-v0.9.3.pdf"
base64 -d "$root/verichar-whitepaper-v0.9.2.pdf.b64" > "$dest/verichar-whitepaper-v0.9.2.pdf"
base64 -d "$root/verichar-whitepaper-v0.9.1.pdf.b64" > "$dest/verichar-whitepaper-v0.9.1.pdf"
# Historical drafts live in archive/whitepapers/. Copies are also placed at the
# original site-root paths so existing links to v0.7–v0.9 keep working.
mkdir -p "$dest/archive/whitepapers"
cp "$root/archive/whitepapers/README.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.7.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.8.md" \
  "$root/archive/whitepapers/verichar-whitepaper-v0.9.md" \
  "$dest/archive/whitepapers/"
base64 -d "$root/archive/whitepapers/verichar-whitepaper-v0.7.pdf.b64" > "$dest/archive/whitepapers/verichar-whitepaper-v0.7.pdf"
cp "$dest/archive/whitepapers/verichar-whitepaper-v0.7.md" "$dest/verichar-whitepaper-v0.7.md"
cp "$dest/archive/whitepapers/verichar-whitepaper-v0.7.pdf" "$dest/verichar-whitepaper-v0.7.pdf"
cp "$dest/archive/whitepapers/verichar-whitepaper-v0.8.md" "$dest/verichar-whitepaper-v0.8.md"
cp "$dest/archive/whitepapers/verichar-whitepaper-v0.9.md" "$dest/verichar-whitepaper-v0.9.md"
# Privacy Policy and Terms of Use: clean URLs /privacy and /terms (directory index),
# plus /privacy.html and /terms.html.
for page in privacy terms; do
  cp "$root/$page.html" "$dest/$page.html"
  mkdir -p "$dest/$page"
  cp "$root/$page.html" "$dest/$page/index.html"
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
cp "$root/hurdles.html" "$dest/hurdles.html"
mkdir -p "$dest/hurdles"
cp "$root/hurdles.html" "$dest/hurdles/index.html"
# Branded 404: Render serves /404.html (status 404) for paths that do not exist.
cp "$root/404.html" "$dest/404.html"
# favicon.ico is stored as base64 text (GitHub MCP file tools accept UTF-8 only)
# and decoded to a binary multi-size .ico at publish time.
base64 -d "$root/favicon.ico.b64" > "$dest/favicon.ico"
# Enterprise portal: served at /enterprise.html and /enterprise (directory index).
cp "$root/enterprise.html" "$dest/enterprise.html"
mkdir -p "$dest/enterprise"
cp "$root/enterprise.html" "$dest/enterprise/index.html"
# Charity Portal (Testnet): served at /charity.html and /charity (directory index).
cp "$root/charity.html" "$dest/charity.html"
mkdir -p "$dest/charity"
cp "$root/charity.html" "$dest/charity/index.html"
# Vendor proof of delivery (Testnet, noindex): served at /vendor.html and /vendor (directory index).
cp "$root/vendor.html" "$dest/vendor.html"
mkdir -p "$dest/vendor"
cp "$root/vendor.html" "$dest/vendor/index.html"
# Clinician hub (Testnet, noindex): served at /clinician.html and /clinician (directory index).
cp "$root/clinician.html" "$dest/clinician.html"
mkdir -p "$dest/clinician"
cp "$root/clinician.html" "$dest/clinician/index.html"
# Donor giving and "my gifts" (Testnet, noindex): served at /donate.html and /donate (directory index).
cp "$root/donate.html" "$dest/donate.html"
mkdir -p "$dest/donate"
cp "$root/donate.html" "$dest/donate/index.html"
# Account & Privacy Settings (noindex): /account.html and /account (directory index).
cp "$root/account.html" "$dest/account.html"
mkdir -p "$dest/account"
cp "$root/account.html" "$dest/account/index.html"
# Reviewer workspace (noindex, not in the sitemap): /review.html and /review.
cp "$root/review.html" "$dest/review.html"
mkdir -p "$dest/review"
cp "$root/review.html" "$dest/review/index.html"
