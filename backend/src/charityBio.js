'use strict';

/**
 * Charity bio pages (Testnet): the public "About this charity" card donors see at
 * /donate?charity=<id>, with a scannable QR code (drawn in the donor's browser) and a
 * Google Maps link. Pure functions, no I/O.
 *
 * Privacy first. A charity can choose area-only (for example a domestic violence shelter):
 * then the street address and postal code are dropped HERE, before anything is stored, so
 * they are never saved, served, or put in a map link. Only the city/area and state are kept,
 * and the map link searches that area, not a building.
 *
 * Google Maps link format (no API key, no tracking script): the documented Maps URLs search
 * action https://developers.google.com/maps/documentation/urls/get-started#search-action
 *
 * A bio holds no keys, no wallet details, and no blockchain terms: it is plain public text.
 */

const { charityArea, formatArea } = require('./charityArea');

const MAX = Object.freeze({ about: 1000, street: 160, city: 80, region: 40, postalCode: 12, country: 2, website: 200 });
const BIO_FIELDS = Object.freeze(['about', 'website', 'street', 'city', 'region', 'postalCode', 'country', 'areaOnly']);
const MAPS_SEARCH = 'https://www.google.com/maps/search/?api=1&query=';

class CharityBioError extends Error {
  constructor(code) {
    super(code);
    this.name = 'CharityBioError';
    this.code = code;
  }
}

function text(value, field, max, { required = false } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new CharityBioError('bio_' + field + '_required');
    return '';
  }
  if (typeof value !== 'string') throw new CharityBioError('invalid_bio_' + field);
  // Plain text only: no control characters, no markup.
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  if (/[<>]/.test(clean)) throw new CharityBioError('invalid_bio_' + field);
  if (clean.length > max) throw new CharityBioError('bio_' + field + '_too_long');
  if (required && !clean) throw new CharityBioError('bio_' + field + '_required');
  return clean;
}

/**
 * Validate a bio from the Charity Portal. Unknown fields are refused. With areaOnly the
 * street and postal code are discarded even if they were sent.
 * @returns {{ about: string, website: string, street: string, city: string, region: string,
 *   postalCode: string, country: string, areaOnly: boolean, updatedAt?: string }}
 */
function normalizeBio(input, { nowMs = Date.now() } = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new CharityBioError('invalid_bio');
  for (const key of Object.keys(input)) if (!BIO_FIELDS.includes(key)) throw new CharityBioError('invalid_bio_field');
  if (input.areaOnly !== undefined && typeof input.areaOnly !== 'boolean') throw new CharityBioError('invalid_bio_areaOnly');
  const areaOnly = input.areaOnly === true;
  const website = text(input.website, 'website', MAX.website);
  if (website) {
    let url;
    try { url = new URL(website); } catch { throw new CharityBioError('invalid_bio_website'); }
    if (url.protocol !== 'https:' || url.username || url.password) throw new CharityBioError('invalid_bio_website');
  }
  const country = (text(input.country, 'country', MAX.country) || 'US').toUpperCase();
  if (!/^[A-Z]{2}$/.test(country)) throw new CharityBioError('invalid_bio_country');
  return {
    about: text(input.about, 'about', MAX.about),
    website,
    street: areaOnly ? '' : text(input.street, 'street', MAX.street),
    city: text(input.city, 'city', MAX.city, { required: true }),
    region: text(input.region, 'region', MAX.region, { required: true }),
    postalCode: areaOnly ? '' : text(input.postalCode, 'postalCode', MAX.postalCode),
    country,
    areaOnly,
    updatedAt: new Date(nowMs).toISOString(),
  };
}

/** The place as shown and searched: the full address, or only the area when areaOnly. */
function placeOf(bio) {
  const area = [bio.city, bio.region].filter(Boolean).join(', ');
  if (bio.areaOnly || !bio.street) return area;
  return [bio.street, [area, bio.postalCode].filter(Boolean).join(' ')].filter(Boolean).join(', ');
}

/** Google Maps search link for the place (area-level when areaOnly), or null. */
function mapsUrl(bio) {
  const place = bio && placeOf(bio);
  return place ? MAPS_SEARCH + encodeURIComponent(place) : null;
}

/**
 * Public view of a charity bio. Never contains a street address when areaOnly is on (the
 * stored record has none, and this drops it again in case an older record does).
 */
function publicBioView({ id, name, summary, bio }) {
  const b = bio && typeof bio === 'object' ? bio : null;
  const safe = b ? { ...b, street: b.areaOnly ? '' : (b.street || ''), postalCode: b.areaOnly ? '' : (b.postalCode || '') } : null;
  return {
    id,
    name: name || '',
    summary: summary || '',
    about: safe ? safe.about || '' : '',
    website: safe ? safe.website || '' : '',
    location: safe ? {
      areaOnly: safe.areaOnly === true,
      place: placeOf(safe),
      area: [safe.city, safe.region].filter(Boolean).join(', '),
      country: safe.country || 'US',
    } : null,
    mapsUrl: safe ? mapsUrl(safe) : null,
    pagePath: '/donate?charity=' + encodeURIComponent(id),
    updatedAt: safe ? safe.updatedAt || null : null,
  };
}

/** Sanitized location fields carried with public need listings. */
function presentBio(value) {
  let b = value;
  if (typeof b === 'string') {
    try { b = JSON.parse(b); } catch { b = { areaOnly: true }; }
  }
  if (!b || typeof b !== 'object' || Array.isArray(b)) return null;
  const areaOnly = Boolean(b.areaOnly);
  const field = (key) => {
    if (typeof b[key] !== 'string') return '';
    return b[key].replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/[<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, MAX[key]);
  };
  return {
    city: field('city'),
    region: field('region'),
    postalCode: areaOnly ? '' : field('postalCode'),
    country: field('country'),
    areaOnly,
    ...(areaOnly && charityArea(b) ? { coarseArea: charityArea(b) } : {}),
  };
}

const PROTECTED_CHARITY = 'Protected charity (details after accept)';

function isProtectedCharity(value) {
  const bio = presentBio(value);
  return Boolean(bio && bio.areaOnly);
}

function protectedApplication(app) {
  return Boolean(app && isProtectedCharity(app.public_bio || app.bio || null));
}

/** Public charity identity for donors and anonymous readers. Keep only the wallet needed for key verification. */
function maskCharity(charity, bio) {
  if (!isProtectedCharity(bio)) return charity;
  const masked = { name: PROTECTED_CHARITY };
  if (Object.prototype.hasOwnProperty.call(charity, 'walletAddress')) masked.walletAddress = charity.walletAddress;
  return masked;
}

function publicNeedView(view, protectedCharity, bio = null) {
  if (!protectedCharity) return view;
  const {
    charityId, postalCode, description, scopeSummary, jurisdiction, city, address, street,
    latitude, longitude, lat, lng, lon, coordinates, location, ...rest
  } = view;
  const area = bio ? charityArea(bio) : null;
  return { ...rest, tradeCategory: view.tradeCategory || 'general_contracting', ...(area ? { area } : {}) };
}

function withoutDescription(view) {
  const { description, ...rest } = view;
  return rest;
}

module.exports = {
  presentBio, BIO_FIELDS, MAX, CharityBioError, normalizeBio, placeOf, mapsUrl, publicBioView,
  PROTECTED_CHARITY, isProtectedCharity, protectedApplication, maskCharity, publicNeedView, withoutDescription,
};
