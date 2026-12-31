'use strict';

let data = null;
function load() {
  if (!data) {
    const raw = require('../data/census-areas.json');
    const cities = new Map();
    for (const [index, names] of Object.entries(raw.cities)) {
      for (const name of names) cities.set(name, Number(index));
    }
    data = { ...raw, cities };
  }
  return data;
}

const AREAS = Object.freeze({
  place: 'Within the {Town}, {ST} area',
  county: 'Within the {County} County, {ST} area',
  state: 'Within the {State} area',
});
const COUNTY_EQUIVALENT = / (?:Parish|Borough|Census Area|Municipality|City and Borough|Island)$/;

function normalizeArea(value) {
  let a = value;
  if (Array.isArray(a)) a = { kind: a[0], name: a[1], state: a[2] };
  if (!a || typeof a !== 'object' || !['place', 'county', 'state'].includes(a.kind)
      || typeof a.name !== 'string' || !a.name || typeof a.state !== 'string' || !a.state) return null;
  return { kind: a.kind, name: a.name, state: a.state };
}

function formatArea(value) {
  const a = normalizeArea(value);
  if (!a) return null;
  if (a.kind === 'state') return AREAS.state.replace('{State}', a.name);
  const own = a.kind === 'county' && (COUNTY_EQUIVALENT.test(a.name) || a.state === 'VI' || a.state === 'GU');
  if (own) return AREAS.place.replace('{Town}', a.name).replace('{ST}', a.state);
  return AREAS[a.kind]
    .replace(a.kind === 'place' ? '{Town}' : '{County}', a.name)
    .replace('{ST}', a.state);
}

function stateCode(region) {
  if (typeof region !== 'string') return null;
  const d = load();
  const clean = region.trim().toLowerCase();
  for (const [code, name] of Object.entries(d.states)) {
    if (code.toLowerCase() === clean || name.toLowerCase() === clean) return code;
  }
  return null;
}

function stateArea(region) {
  const code = stateCode(region);
  return code ? { kind: 'state', name: load().states[code], state: code } : null;
}

function areaForZip(postalCode, region = '') {
  const d = load();
  const raw = typeof postalCode === 'string' ? postalCode.trim() : '';
  const m = /^(\d{5})(?:-\d{4})?$/.exec(raw);
  if (m) {
    const zip = m[1];
    if (Object.hasOwn(d.zcta, zip)) return normalizeArea(d.areas[d.zcta[zip]]);
    const prefix = zip.slice(0, 3);
    if (d.zipPrefixAreas && Object.hasOwn(d.zipPrefixAreas, prefix)) {
      return normalizeArea(d.areas[d.zipPrefixAreas[prefix]]);
    }
  }
  return stateArea(region) || (m && Object.hasOwn(d.zipPrefixStates, m[1].slice(0, 3))
    ? stateArea(d.zipPrefixStates[m[1].slice(0, 3)]) : null);
}

/** One public area for a charity. Individual needs never influence this choice. */
function charityArea(value) {
  let b = value;
  if (typeof b === 'string') {
    try { b = JSON.parse(b); } catch { return null; }
  }
  if (!b || typeof b !== 'object' || Array.isArray(b)) return null;
  if (b.country && String(b.country).toUpperCase() !== 'US') return null;
  const saved = normalizeArea(b.coarseArea);
  if (saved && saved.kind !== 'state') return saved;
  // Older records may have saved only the state before finer Census data was available.
  const derived = deriveArea(b);
  if (saved && (!derived || derived.kind === 'state')) return saved;
  return derived;
}

function deriveArea(b) {
  if (typeof b.postalCode === 'string' && b.postalCode.trim()) return areaForZip(b.postalCode, b.region);
  const code = stateCode(b.region);
  if (!code) return null;
  if (typeof b.city === 'string' && b.city.trim()) {
    const d = load();
    const index = d.cities.get(code + '|' + b.city.trim().replace(/\s+/g, ' ').toLowerCase());
    if (index !== undefined) return normalizeArea(d.areas[index]);
  }
  return stateArea(code);
}

function claimedAreaFor(app) {
  if (!app) return null;
  let bio = app.public_bio || app.bio || null;
  if (typeof bio === 'string') {
    try { bio = JSON.parse(bio); } catch { return null; }
  }
  if (!bio || !bio.areaOnly) return null;
  return charityArea(bio);
}

function needArea(need, bio) {
  if (need && (need.claimed || need.vendorAddress || need.claimedByMemberId)) {
    const frozen = normalizeArea(need.claimedArea);
    if (frozen) return frozen;
  }
  return bio ? charityArea(bio) : null;
}

module.exports = { charityArea, areaForZip, normalizeArea, formatArea, claimedAreaFor, needArea };
