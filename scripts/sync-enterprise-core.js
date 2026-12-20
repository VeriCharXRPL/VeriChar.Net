#!/usr/bin/env node
'use strict';
// Copies backend/src/enterpriseCore.js verbatim into the <script id="vc-core"> block of
// enterprise.html, so the browser and the API run byte-identical policy and chooser logic.
// Run after editing enterpriseCore.js:  node scripts/sync-enterprise-core.js
// backend/tests/enterprisePortal_test.js fails if the two ever drift.
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const corePath = path.join(root, 'backend', 'src', 'enterpriseCore.js');
const pagePath = path.join(root, 'web', 'enterprise.html');
const core = fs.readFileSync(corePath, 'utf8');
if (core.includes('</script')) throw new Error('enterpriseCore.js must not contain "</script"');
const page = fs.readFileSync(pagePath, 'utf8');
const re = /(<script id="vc-core">\n)[\s\S]*?(<\/script>)/;
if (!re.test(page)) throw new Error('vc-core block not found in enterprise.html');
fs.writeFileSync(pagePath, page.replace(re, (m, open, close) => `${open}${core}${close}`));
console.log('enterprise.html vc-core synced from backend/src/enterpriseCore.js');
