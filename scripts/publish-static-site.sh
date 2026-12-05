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
  "$root/verichar-whitepaper-v0.7.md" \
  "$root/verichar-whitepaper-v0.7.pdf" \
  "$root/verichar-whitepaper-v0.8.md" \
  "$root/verichar-whitepaper-v0.9.md" \
  "$root/verichar-whitepaper-v0.9.1.md" \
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
# Social card is stored as base64 text (GitHub MCP file tools accept UTF-8 only)
# and decoded to a binary 1200x630 PNG at publish time.
base64 -d "$root/og-card-v2.png.b64" > "$dest/og-card-v2.png"
# White paper v0.9.1 PDF is stored the same way and decoded at publish time.
base64 -d "$root/verichar-whitepaper-v0.9.1.pdf.b64" > "$dest/verichar-whitepaper-v0.9.1.pdf"
# Privacy Policy and Terms of Use: clean URLs /privacy and /terms (directory index),
# plus /privacy.html and /terms.html.
for page in privacy terms; do
  cp "$root/$page.html" "$dest/$page.html"
  mkdir -p "$dest/$page"
  cp "$root/$page.html" "$dest/$page/index.html"
done
# Branded 404: Render serves /404.html (status 404) for paths that do not exist.
cp "$root/404.html" "$dest/404.html"
# favicon.ico is stored as base64 text (GitHub MCP file tools accept UTF-8 only)
# and decoded to a binary multi-size .ico at publish time.
base64 -d "$root/favicon.ico.b64" > "$dest/favicon.ico"
# Enterprise portal: served at /enterprise.html and /enterprise (directory index).
cp "$root/enterprise.html" "$dest/enterprise.html"
mkdir -p "$dest/enterprise"
cp "$root/enterprise.html" "$dest/enterprise/index.html"
