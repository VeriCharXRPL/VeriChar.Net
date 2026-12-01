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
  "$root/DONATION_RAILS.md" \
  "$dest/"
cp -R "$root/assets" "$root/.well-known" "$dest/"
