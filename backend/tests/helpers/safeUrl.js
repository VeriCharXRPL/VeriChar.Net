'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const window = {};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'assets', 'verichar-safe-url.js'), 'utf8'), { window, URL });
module.exports = window.VeriCharSafeUrl;
