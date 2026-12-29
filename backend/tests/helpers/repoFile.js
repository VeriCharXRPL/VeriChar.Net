'use strict';

// Resolve public site and documentation sources after the repo layout move:
// HTML / robots / sitemap / llms live in web/, most Markdown lives in docs/,
// and older white papers live in archive/whitepapers/.
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..', '..');

const WEB_FILES = new Set([
  '404.html', 'account.html', 'charity.html', 'clinician.html', 'how-it-works.html',
  'donate.html', 'enterprise.html', 'hurdles.html', 'index.html', 'llms.txt',
  'privacy.html', 'review.html', 'robots.txt', 'sitemap.xml', 'terms.html',
  'vendor.html', 'verichar-whitepaper.html',
]);

const MOVED_FILES = {
  'vericare.html': path.join('vericare', 'vericare.html'),
  'verinow.html': path.join('verinow', 'verinow.html'),
  'VERICARE_PLAN.md': path.join('vericare', 'VERICARE_PLAN.md'),
  'VERINOW_PLAN.md': path.join('verinow', 'VERINOW_PLAN.md'),
  'VERINOW_GTM_BRIEF.md': path.join('verinow', 'VERINOW_GTM_BRIEF.md'),
};

const ARCHIVE_WHITEPAPERS = new Set([
  'verichar-whitepaper-v0.9.1.md',
  'verichar-whitepaper-v0.9.2.md',
  'verichar-whitepaper-v0.9.1.pdf',
  'verichar-whitepaper-v0.9.2.pdf',
]);

function repoFile(rel) {
  if (path.isAbsolute(rel)) return rel;
  if (WEB_FILES.has(rel)) return path.join(ROOT, 'web', rel);
  if (MOVED_FILES[rel]) return path.join(ROOT, MOVED_FILES[rel]);
  if (ARCHIVE_WHITEPAPERS.has(rel)) return path.join(ROOT, 'archive', 'whitepapers', rel);
  if (rel.endsWith('.md') && !rel.includes('/') && !['README.md', 'LICENSE', 'LICENSING.md', 'SECURITY.md'].includes(rel)) {
    const docsPath = path.join(ROOT, 'docs', rel);
    if (fs.existsSync(docsPath)) return docsPath;
  }
  return path.join(ROOT, rel);
}

module.exports = { ROOT, repoFile, WEB_FILES };
